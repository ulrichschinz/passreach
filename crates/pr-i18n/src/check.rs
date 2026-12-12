// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The repository check behind `just i18n` (ADR 0421).
//!
//! It reads `i18n/{de,en}/*.ftl` and `i18n/terms.toml` and reports every
//! violation of these rules:
//!
//! | Rule | Fails when |
//! |---|---|
//! | [`Rule::Syntax`] | a file does not parse as Fluent |
//! | [`Rule::FileSet`] | a file exists in one language only |
//! | [`Rule::Duplicate`] | an id is defined twice in one language |
//! | [`Rule::Missing`] | a message, term or attribute exists in one language only |
//! | [`Rule::Variables`] | a message uses a variable in one language but not in the other |
//! | [`Rule::Reference`] | a message refers to a message or term that does not exist |
//! | [`Rule::Exclamation`] | a message contains an exclamation mark |
//! | [`Rule::Forbidden`] | a message contains a word from a `[[forbidden]]` list |
//! | [`Rule::TermPair`] | a fixed term appears in one language of a message but its equivalent not in the other |
//! | [`Rule::TermList`] | `terms.toml` itself is malformed |

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use fluent_syntax::ast::{
    CallArguments, Entry, Expression, InlineExpression, Pattern, PatternElement,
};

use crate::Locale;

/// The rule a [`Finding`] violates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    /// Fluent syntax error.
    Syntax,
    /// The two languages have different files.
    FileSet,
    /// An id is defined more than once in one language.
    Duplicate,
    /// A key or attribute is missing in one language.
    Missing,
    /// Variables differ between the languages.
    Variables,
    /// Reference to an undefined message or term.
    Reference,
    /// Exclamation mark in a message.
    Exclamation,
    /// Forbidden word from `terms.toml`.
    Forbidden,
    /// Fixed term without its equivalent in the other language.
    TermPair,
    /// `terms.toml` is malformed.
    TermList,
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Rule::Syntax => "syntax",
            Rule::FileSet => "file-set",
            Rule::Duplicate => "duplicate",
            Rule::Missing => "missing-key",
            Rule::Variables => "variables",
            Rule::Reference => "reference",
            Rule::Exclamation => "exclamation-mark",
            Rule::Forbidden => "forbidden-word",
            Rule::TermPair => "term-pair",
            Rule::TermList => "term-list",
        })
    }
}

/// One violation, with the place it was found.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    /// File relative to the i18n root, for example `de/lock.ftl`.
    pub file: String,
    /// 1-based line, 0 if not applicable.
    pub line: usize,
    /// The violated rule.
    pub rule: Rule,
    /// What is wrong, in English.
    pub message: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}: [{}] {}",
            self.file, self.line, self.rule, self.message
        )
    }
}

/// One Fluent file to check.
#[derive(Clone, Debug)]
pub struct Source {
    /// Language directory, `de` or `en`.
    pub lang: String,
    /// File name, for example `lock.ftl`.
    pub file: String,
    /// File content.
    pub text: String,
}

impl Source {
    fn path(&self) -> String {
        format!("{}/{}", self.lang, self.file)
    }
}

#[derive(Debug, Default)]
struct TermPair {
    de: Vec<String>,
    en: Vec<String>,
}

#[derive(Debug)]
struct Forbidden {
    lang: String,
    case_sensitive: bool,
    reason: String,
    words: Vec<String>,
}

/// The parsed `terms.toml`.
#[derive(Debug, Default)]
pub struct Terms {
    pairs: Vec<TermPair>,
    forbidden: Vec<Forbidden>,
}

fn string_list(table: &toml::Table, key: &str, ctx: &str) -> Result<Vec<String>, String> {
    let list = table
        .get(key)
        .and_then(toml::Value::as_array)
        .ok_or_else(|| format!("{ctx}: `{key}` must be a list of strings"))?;
    let words: Vec<String> = list
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or_else(|| format!("{ctx}: `{key}` must contain strings only"))?;
    if words.is_empty() || words.iter().any(|w| w.trim().is_empty()) {
        return Err(format!(
            "{ctx}: `{key}` must not be empty or contain empty strings"
        ));
    }
    Ok(words)
}

fn tables<'a>(root: &'a toml::Table, key: &str) -> Result<Vec<&'a toml::Table>, String> {
    match root.get(key) {
        None => Ok(Vec::new()),
        Some(v) => v
            .as_array()
            .and_then(|a| {
                a.iter()
                    .map(toml::Value::as_table)
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| format!("`{key}` must be an array of tables ([[{key}]])")),
    }
}

impl Terms {
    /// Parses the content of `terms.toml`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let root: toml::Table = text.parse().map_err(|e| format!("not valid TOML: {e}"))?;
        for key in root.keys() {
            if key != "term" && key != "forbidden" {
                return Err(format!("unknown key `{key}` (allowed: term, forbidden)"));
            }
        }
        let mut terms = Terms::default();
        for (i, t) in tables(&root, "term")?.into_iter().enumerate() {
            let ctx = format!("term #{}", i + 1);
            terms.pairs.push(TermPair {
                de: string_list(t, "de", &ctx)?,
                en: string_list(t, "en", &ctx)?,
            });
        }
        for (i, t) in tables(&root, "forbidden")?.into_iter().enumerate() {
            let ctx = format!("forbidden #{}", i + 1);
            let lang = t
                .get("lang")
                .and_then(toml::Value::as_str)
                .unwrap_or_default();
            if !Locale::ALL.iter().any(|l| l.tag() == lang) {
                return Err(format!("{ctx}: `lang` must be \"de\" or \"en\""));
            }
            let case_sensitive = match t.get("case").and_then(toml::Value::as_str) {
                None | Some("insensitive") => false,
                Some("sensitive") => true,
                Some(other) => return Err(format!("{ctx}: unknown case `{other}`")),
            };
            let reason = t
                .get("reason")
                .and_then(toml::Value::as_str)
                .ok_or_else(|| format!("{ctx}: `reason` is required"))?
                .to_owned();
            terms.forbidden.push(Forbidden {
                lang: lang.to_owned(),
                case_sensitive,
                reason,
                words: string_list(t, "words", &ctx)?,
            });
        }
        // A forbidden word must not also be a form of a fixed term.
        for f in &terms.forbidden {
            for w in &f.words {
                let clash = terms.pairs.iter().any(|p| {
                    let forms = if f.lang == "de" { &p.de } else { &p.en };
                    forms.iter().any(|form| {
                        if f.case_sensitive {
                            form == w
                        } else {
                            form.to_lowercase() == w.to_lowercase()
                        }
                    })
                });
                if clash {
                    return Err(format!(
                        "`{w}` is both a fixed term and forbidden in {}",
                        f.lang
                    ));
                }
            }
        }
        Ok(terms)
    }
}

/// What the check learned about one message or term in one language.
#[derive(Debug, Default)]
struct Info {
    file: String,
    line: usize,
    vars: BTreeSet<String>,
    refs: BTreeSet<String>,
    attrs: BTreeSet<String>,
    /// Visible text of value, variants and attributes, one fragment per line.
    text: String,
}

fn walk_inline(e: &InlineExpression<&str>, info: &mut Info) {
    match e {
        InlineExpression::StringLiteral { value } => {
            info.text.push(' ');
            info.text.push_str(value);
            info.text.push(' ');
        }
        InlineExpression::NumberLiteral { .. } => {}
        InlineExpression::VariableReference { id } => {
            info.vars.insert(id.name.to_owned());
        }
        InlineExpression::MessageReference { id, .. } => {
            info.refs.insert(id.name.to_owned());
        }
        InlineExpression::TermReference { id, arguments, .. } => {
            info.refs.insert(format!("-{}", id.name));
            if let Some(args) = arguments {
                walk_args(args, info);
            }
        }
        InlineExpression::FunctionReference { arguments, .. } => walk_args(arguments, info),
        InlineExpression::Placeable { expression } => walk_expr(expression, info),
    }
}

fn walk_args(args: &CallArguments<&str>, info: &mut Info) {
    for p in &args.positional {
        walk_inline(p, info);
    }
    for n in &args.named {
        walk_inline(&n.value, info);
    }
}

fn walk_expr(e: &Expression<&str>, info: &mut Info) {
    match e {
        Expression::Inline(i) => walk_inline(i, info),
        Expression::Select { selector, variants } => {
            walk_inline(selector, info);
            for v in variants {
                info.text.push('\n');
                walk_pattern(&v.value, info);
            }
            info.text.push('\n');
        }
    }
}

fn walk_pattern(p: &Pattern<&str>, info: &mut Info) {
    for el in &p.elements {
        match el {
            PatternElement::TextElement { value } => info.text.push_str(value),
            PatternElement::Placeable { expression } => {
                // A placeable separates words: "{ $host }ist" has two words.
                info.text.push(' ');
                walk_expr(expression, info);
                info.text.push(' ');
            }
        }
    }
}

fn line_of(text: &str, byte: usize) -> usize {
    text.get(..byte).map_or(0, |s| s.matches('\n').count() + 1)
}

/// Finds the line where `id =` is defined (the AST carries no spans).
fn definition_line(text: &str, id: &str) -> usize {
    text.lines()
        .position(|l| {
            l.strip_prefix(id)
                .is_some_and(|rest| rest.trim_start().starts_with('='))
        })
        .map_or(0, |i| i + 1)
}

type Catalog = BTreeMap<String, Info>;

fn parse_source(src: &Source, catalog: &mut Catalog, out: &mut Vec<Finding>) {
    let resource = match fluent_syntax::parser::parse(src.text.as_str()) {
        Ok(r) => r,
        Err((r, errors)) => {
            for e in errors {
                out.push(Finding {
                    file: src.path(),
                    line: line_of(&src.text, e.slice.as_ref().map_or(e.pos.start, |s| s.start)),
                    rule: Rule::Syntax,
                    message: format!("{:?}", e.kind),
                });
            }
            r
        }
    };
    for entry in &resource.body {
        let (id, value, attributes) = match entry {
            Entry::Message(m) => (m.id.name.to_owned(), m.value.as_ref(), &m.attributes),
            Entry::Term(t) => (format!("-{}", t.id.name), Some(&t.value), &t.attributes),
            _ => continue,
        };
        let mut info = Info {
            file: src.path(),
            line: definition_line(&src.text, &id),
            ..Info::default()
        };
        if let Some(p) = value {
            walk_pattern(p, &mut info);
        }
        for a in attributes {
            info.attrs.insert(a.id.name.to_owned());
            info.text.push('\n');
            walk_pattern(&a.value, &mut info);
        }
        if let Some(first) = catalog.get(&id) {
            out.push(Finding {
                file: info.file.clone(),
                line: info.line,
                rule: Rule::Duplicate,
                message: format!("`{id}` is already defined in {}:{}", first.file, first.line),
            });
        } else {
            catalog.insert(id, info);
        }
    }
}

/// Byte ranges of whole-word matches of `word` in `hay`.
fn word_matches(hay: &str, word: &str, case_sensitive: bool) -> Vec<(usize, usize)> {
    let (hay_cmp, word_cmp) = if case_sensitive {
        (hay.to_owned(), word.to_owned())
    } else {
        (hay.to_lowercase(), word.to_lowercase())
    };
    // Lower-casing may change byte lengths; then fall back to the original.
    let (hay_cmp, word_cmp) = if hay_cmp.len() == hay.len() {
        (hay_cmp, word_cmp)
    } else {
        (hay.to_owned(), word.to_owned())
    };
    let is_word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    hay_cmp
        .match_indices(word_cmp.as_str())
        .filter(|(start, m)| {
            let end = start + m.len();
            !is_word(hay_cmp[..*start].chars().next_back())
                && !is_word(hay_cmp[end..].chars().next())
        })
        .map(|(start, m)| (start, start + m.len()))
        .collect()
}

/// Indices of the term pairs whose forms occur in `text`, longest forms first.
fn terms_present(text: &str, pairs: &[TermPair], lang: &str) -> BTreeSet<usize> {
    let mut forms: Vec<(usize, &str)> = pairs
        .iter()
        .enumerate()
        .flat_map(|(i, p)| {
            let list = if lang == "de" { &p.de } else { &p.en };
            list.iter().map(move |f| (i, f.as_str()))
        })
        .collect();
    forms.sort_by_key(|(_, f)| std::cmp::Reverse(f.len()));
    let mut masked = text.to_owned();
    let mut found = BTreeSet::new();
    for (i, form) in forms {
        let hits = word_matches(&masked, form, false);
        if !hits.is_empty() {
            found.insert(i);
        }
        for (s, e) in hits.into_iter().rev() {
            masked.replace_range(s..e, &" ".repeat(e - s));
        }
    }
    found
}

const EXCLAMATIONS: [char; 5] = ['!', '¡', '！', '‼', '❗'];

/// Runs every rule over in-memory sources.
pub fn check(sources: &[Source], terms: &Terms) -> Vec<Finding> {
    let mut out = Vec::new();
    let langs: Vec<&str> = Locale::ALL.iter().map(|l| l.tag()).collect();

    // File sets.
    let files = |lang: &str| -> BTreeSet<&str> {
        sources
            .iter()
            .filter(|s| s.lang == lang)
            .map(|s| s.file.as_str())
            .collect()
    };
    for &a in &langs {
        for &b in &langs {
            for f in files(a).difference(&files(b)) {
                out.push(Finding {
                    file: format!("{a}/{f}"),
                    line: 0,
                    rule: Rule::FileSet,
                    message: format!("file exists in {a} but not in {b}"),
                });
            }
        }
    }

    let mut catalogs: BTreeMap<&str, Catalog> = BTreeMap::new();
    for &lang in &langs {
        let catalog = catalogs.entry(lang).or_default();
        for src in sources.iter().filter(|s| s.lang == lang) {
            parse_source(src, catalog, &mut out);
        }
    }

    let empty = Catalog::new();
    let de = catalogs.get("de").unwrap_or(&empty);
    let en = catalogs.get("en").unwrap_or(&empty);

    for (lang, this, other_lang, other) in [("de", de, "en", en), ("en", en, "de", de)] {
        for (id, info) in this {
            let at = |rule, message| Finding {
                file: info.file.clone(),
                line: info.line,
                rule,
                message,
            };
            // Keys and attributes.
            match other.get(id) {
                None => out.push(at(
                    Rule::Missing,
                    format!("`{id}` is missing in {other_lang}"),
                )),
                Some(o) => {
                    for a in info.attrs.difference(&o.attrs) {
                        out.push(at(
                            Rule::Missing,
                            format!("attribute `{id}.{a}` is missing in {other_lang}"),
                        ));
                    }
                    for v in info.vars.difference(&o.vars) {
                        out.push(at(
                            Rule::Variables,
                            format!("`{id}` uses ${v} in {lang} but not in {other_lang}: unused there, or undefined here"),
                        ));
                    }
                    // Fixed terms, reported once per pair from the German side.
                    if lang == "de" {
                        let here = terms_present(&info.text, &terms.pairs, "de");
                        let there = terms_present(&o.text, &terms.pairs, "en");
                        for i in here.symmetric_difference(&there) {
                            if let Some(p) = terms.pairs.get(*i) {
                                let (has, lacks) = if here.contains(i) {
                                    ("de", "en")
                                } else {
                                    ("en", "de")
                                };
                                out.push(at(
                                    Rule::TermPair,
                                    format!(
                                        "`{id}` uses the fixed term „{}“/“{}” in {has} but not in {lacks}",
                                        p.de.first().map_or("", String::as_str),
                                        p.en.first().map_or("", String::as_str),
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
            for r in &info.refs {
                if !this.contains_key(r) {
                    out.push(at(
                        Rule::Reference,
                        format!("`{id}` refers to `{r}`, which {lang} does not define"),
                    ));
                }
            }
            if let Some(c) = info.text.chars().find(|c| EXCLAMATIONS.contains(c)) {
                out.push(at(
                    Rule::Exclamation,
                    format!("`{id}` contains `{c}`; messages use no exclamation marks"),
                ));
            }
            for f in terms.forbidden.iter().filter(|f| f.lang == lang) {
                for w in &f.words {
                    if !word_matches(&info.text, w, f.case_sensitive).is_empty() {
                        out.push(at(
                            Rule::Forbidden,
                            format!("`{id}` contains „{w}“: {}", f.reason),
                        ));
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Summary of a passing check.
#[derive(Debug, PartialEq, Eq)]
pub struct Summary {
    /// Message and term ids per language (equal when the check passes).
    pub keys: usize,
    /// Fluent files per language.
    pub files: usize,
}

/// Reads `root/terms.toml` and `root/{de,en}/*.ftl` and runs [`check`].
///
/// `Err` means the files could not be read; `Ok` carries the findings
/// (empty when everything passes) and a summary.
pub fn check_dir(root: &Path) -> Result<(Vec<Finding>, Summary), String> {
    let terms_path = root.join("terms.toml");
    let terms_text = std::fs::read_to_string(&terms_path)
        .map_err(|e| format!("{}: {e}", terms_path.display()))?;
    let terms = match Terms::parse(&terms_text) {
        Ok(t) => t,
        Err(e) => {
            let f = Finding {
                file: "terms.toml".into(),
                line: 0,
                rule: Rule::TermList,
                message: e,
            };
            return Ok((vec![f], Summary { keys: 0, files: 0 }));
        }
    };
    let mut sources = Vec::new();
    for locale in Locale::ALL {
        let dir = root.join(locale.tag());
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(".ftl"))
            .collect();
        names.sort();
        for file in names {
            let path = dir.join(&file);
            let text =
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            sources.push(Source {
                lang: locale.tag().to_owned(),
                file,
                text,
            });
        }
    }
    let findings = check(&sources, &terms);
    let files = sources.iter().filter(|s| s.lang == "en").count();
    let keys = sources
        .iter()
        .filter(|s| s.lang == "en")
        .filter_map(|s| fluent_syntax::parser::parse(s.text.as_str()).ok())
        .flat_map(|r| r.body)
        .filter(|e| matches!(e, Entry::Message(_)))
        .count();
    Ok((findings, Summary { keys, files }))
}

#[cfg(test)]
mod tests;
