// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Runner for the PassReach test vectors (work package F-06, ADR 0010).
//!
//! One Rust program checks every registered vector suite. The same program
//! runs natively, as `wasm32-wasip1` in Node and as `wasm32-wasip1` in
//! Chromium and Firefox; the drivers in `tools/vectors/js/` feed it the
//! vector files and compare the reports, which must be byte-identical.
//!
//! - A [`Suite`] names its input files, splits them into [`Case`]s and
//!   checks one case at a time. Suites are listed in [`suites::ALL`];
//!   `tools/vectors/README.md` explains how a crate registers its vectors.
//! - A [`Source`] supplies file contents: the disk natively, a [`Bundle`]
//!   (one JSON document holding every file) in WASM.
//! - [`run`] produces a [`Report`]; any failure, any unreadable file and any
//!   suite with fewer cases than it promised make the report fail.

#![forbid(unsafe_code)]

extern crate alloc;

pub mod hex;
pub mod json;
pub mod spec_manifest;
pub mod suites;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;
use json::Value;

/// `format` of a vector file in the harness's own layout.
pub const FILE_FORMAT: &str = "pr-vectors/1";
/// `format` of a bundle (all input files in one JSON document).
pub const BUNDLE_FORMAT: &str = "pr-vectors-bundle/1";
/// `format` of a report.
pub const REPORT_FORMAT: &str = "pr-vectors-report/1";

/// Supplies the contents of repository files by repository-relative path.
pub trait Source {
    /// The UTF-8 text of the file at `path`.
    ///
    /// # Errors
    /// A message if the file is missing or unreadable.
    fn read(&self, path: &str) -> Result<String, String>;

    /// Every file below the directory `dir` (which ends in `/`), recursively,
    /// as repository-relative paths in byte order.
    ///
    /// # Errors
    /// A message if the directory is missing or unreadable.
    fn list(&self, dir: &str) -> Result<Vec<String>, String>;
}

/// One test case: an id unique within its suite, and its data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    /// Unique within the suite; printable ASCII without space, quote or
    /// backslash.
    pub id: String,
    /// The case object as it appears in the vector file (suites may add
    /// members, see [`spec_manifest`]).
    pub data: Value,
}

/// A set of vectors and the code that checks them.
///
/// Implementations must be deterministic: the same files give the same
/// result on every target. No randomness, no clock, no std `HashMap` (use
/// `BTreeMap`): the WASM host stops at such calls (README, ADR 0010).
pub trait Suite: Sync {
    /// Unique name, `<crate or area>/<topic>`, e.g. `pr-sigil/sigils`.
    fn name(&self) -> &'static str;

    /// Repository-relative input paths. A path ending in `/` stands for
    /// every file below that directory.
    fn inputs(&self) -> &'static [&'static str];

    /// The fewest cases the suite must have; fewer fails the run, so a
    /// truncated or emptied file cannot pass.
    fn min_cases(&self) -> usize;

    /// Reads the inputs and splits them into cases. The default reads every
    /// input as a file in the `pr-vectors/1` layout ([`standard_cases`]).
    ///
    /// # Errors
    /// A message for an unreadable or malformed file.
    fn load(&self, source: &dyn Source) -> Result<Vec<Case>, String> {
        let mut cases = Vec::new();
        for path in self.inputs() {
            let doc = read_json(source, path)?;
            cases.extend(standard_cases(self.name(), path, &doc)?);
        }
        Ok(cases)
    }

    /// Checks one case.
    ///
    /// # Errors
    /// Why the case fails.
    fn check(&self, case: &Case) -> Result<(), String>;
}

/// Reads and parses one JSON file.
///
/// # Errors
/// A message naming the file for a read or parse error.
pub fn read_json(source: &dyn Source, path: &str) -> Result<Value, String> {
    let text = source.read(path)?;
    json::parse(&text).map_err(|e| format!("{path}: {e}"))
}

/// Splits a file in the `pr-vectors/1` layout into cases:
///
/// ```json
/// {"format": "pr-vectors/1", "suite": "<suite name>", "description": "…",
///  "cases": [{"id": "…", …}, …]}
/// ```
///
/// # Errors
/// A message for a wrong `format`, a `suite` other than `suite`, a missing
/// or empty `description`, a missing `cases` array, or a case that is not an
/// object with a valid string `id`.
pub fn standard_cases(suite: &str, path: &str, doc: &Value) -> Result<Vec<Case>, String> {
    let field = |k: &str| doc.get(k).and_then(Value::as_str);
    if field("format") != Some(FILE_FORMAT) {
        return Err(format!("{path}: \"format\" must be \"{FILE_FORMAT}\""));
    }
    if field("suite") != Some(suite) {
        return Err(format!("{path}: \"suite\" must be \"{suite}\""));
    }
    if field("description").is_none_or(str::is_empty) {
        return Err(format!("{path}: \"description\" is missing"));
    }
    let list = doc
        .get("cases")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{path}: \"cases\" must be an array"))?;
    list.iter()
        .enumerate()
        .map(|(i, c)| {
            let id = c
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{path}: case {i} has no string \"id\""))?;
            Ok(Case {
                id: id.to_string(),
                data: c.clone(),
            })
        })
        .collect()
}

fn id_is_valid(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

/// A case that did not pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// Case id.
    pub id: String,
    /// Why it failed.
    pub reason: String,
}

/// The result of one suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteReport {
    /// Suite name.
    pub name: String,
    /// Number of cases loaded (0 if loading failed).
    pub cases: usize,
    /// Cases that failed, in file order.
    pub failures: Vec<Failure>,
    /// Set if the suite could not run at all or broke a harness rule.
    pub error: Option<String>,
}

impl SuiteReport {
    /// Whether every case passed and no error occurred.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.error.is_none() && self.failures.is_empty()
    }
}

/// The result of a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// One entry per suite, in registry order.
    pub suites: Vec<SuiteReport>,
}

impl Report {
    /// Whether at least one suite ran and every suite passed.
    #[must_use]
    pub fn ok(&self) -> bool {
        !self.suites.is_empty() && self.suites.iter().all(SuiteReport::ok)
    }

    /// Total number of cases.
    #[must_use]
    pub fn cases(&self) -> usize {
        self.suites.iter().map(|s| s.cases).sum()
    }

    /// The report as canonical JSON (fixed member order, no whitespace
    /// variation), so that reports of different targets compare as bytes.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut s = String::new();
        let _ = write!(
            s,
            "{{\"format\":{},\"ok\":{},\"cases\":{},\"suites\":[",
            quote(REPORT_FORMAT),
            self.ok(),
            self.cases()
        );
        for (i, r) in self.suites.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "{{\"suite\":{},\"ok\":{},\"cases\":{},\"error\":{},\"failures\":[",
                quote(&r.name),
                r.ok(),
                r.cases,
                r.error.as_deref().map_or_else(|| "null".to_string(), quote)
            );
            for (j, f) in r.failures.iter().enumerate() {
                if j > 0 {
                    s.push(',');
                }
                let _ = write!(
                    s,
                    "{{\"id\":{},\"reason\":{}}}",
                    quote(&f.id),
                    quote(&f.reason)
                );
            }
            s.push_str("]}");
        }
        s.push_str("]}\n");
        s
    }

    /// A short human-readable summary, one line per suite and at most ten
    /// failures per suite.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut s = String::new();
        for r in &self.suites {
            let state = if r.ok() { "ok  " } else { "FAIL" };
            let _ = writeln!(s, "{state} {:<28} {:>6} cases", r.name, r.cases);
            if let Some(e) = &r.error {
                let _ = writeln!(s, "       error: {e}");
            }
            for f in r.failures.iter().take(10) {
                let _ = writeln!(s, "       {}: {}", f.id, f.reason);
            }
            if r.failures.len() > 10 {
                let _ = writeln!(s, "       … {} more failures", r.failures.len() - 10);
            }
        }
        let failed = self.suites.iter().filter(|r| !r.ok()).count();
        let _ = writeln!(
            s,
            "{} suites, {} cases, {} suites failed",
            self.suites.len(),
            self.cases(),
            failed
        );
        s
    }
}

/// JSON string literal for `s`.
#[must_use]
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Runs one suite.
#[must_use]
pub fn run_suite(suite: &dyn Suite, source: &dyn Source) -> SuiteReport {
    let mut report = SuiteReport {
        name: suite.name().to_string(),
        cases: 0,
        failures: Vec::new(),
        error: None,
    };
    let cases = match suite.load(source) {
        Ok(c) => c,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    report.cases = cases.len();
    let mut seen = BTreeMap::new();
    for c in &cases {
        if !id_is_valid(&c.id) {
            report.error = Some(format!("invalid case id {}", quote(&c.id)));
            return report;
        }
        if seen.insert(c.id.as_str(), ()).is_some() {
            report.error = Some(format!("duplicate case id {}", quote(&c.id)));
            return report;
        }
    }
    if cases.len() < suite.min_cases() {
        report.error = Some(format!(
            "{} cases, the suite requires at least {}",
            cases.len(),
            suite.min_cases()
        ));
    }
    for c in &cases {
        if let Err(reason) = suite.check(c) {
            report.failures.push(Failure {
                id: c.id.clone(),
                reason,
            });
        }
    }
    report
}

/// Runs the given suites in order.
#[must_use]
pub fn run(suites: &[&dyn Suite], source: &dyn Source) -> Report {
    Report {
        suites: suites.iter().map(|s| run_suite(*s, source)).collect(),
    }
}

/// The suites of `registry` named in `names`, in registry order; all of
/// them if `names` is empty.
///
/// # Errors
/// A message for a name that is not registered.
pub fn select<'a>(
    registry: &[&'a dyn Suite],
    names: &[String],
) -> Result<Vec<&'a dyn Suite>, String> {
    if let Some(unknown) = names
        .iter()
        .find(|n| !registry.iter().any(|s| s.name() == n.as_str()))
    {
        return Err(format!("unknown suite {}", quote(unknown)));
    }
    Ok(registry
        .iter()
        .filter(|s| names.is_empty() || names.iter().any(|n| n == s.name()))
        .copied()
        .collect())
}

/// Every file the suites read: inputs ending in `/` are expanded with
/// `source.list`. Sorted and without duplicates.
///
/// # Errors
/// A message if a directory cannot be listed.
pub fn input_files(suites: &[&dyn Suite], source: &dyn Source) -> Result<Vec<String>, String> {
    let mut files = alloc::collections::BTreeSet::new();
    for s in suites {
        for input in s.inputs() {
            if input.ends_with('/') {
                files.extend(source.list(input)?);
            } else {
                files.insert((*input).to_string());
            }
        }
    }
    Ok(files.into_iter().collect())
}

/// Checks that `path` is a plain repository-relative path: not empty, no
/// leading `/`, no `\`, no empty, `.` or `..` component.
///
/// # Errors
/// A message naming the path.
pub fn check_path(path: &str) -> Result<(), String> {
    let bad = path.is_empty()
        || path.contains('\\')
        || path
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..");
    if bad {
        Err(format!(
            "not a plain repository-relative path: {}",
            quote(path)
        ))
    } else {
        Ok(())
    }
}

/// All input files in one JSON document, the way the WASM runner receives
/// them on standard input:
/// `{"format": "pr-vectors-bundle/1", "files": {"<path>": "<text>", …}}`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bundle {
    files: BTreeMap<String, String>,
}

impl Bundle {
    /// Parses a bundle.
    ///
    /// # Errors
    /// A message for malformed JSON, a wrong `format`, or a path that is not
    /// a plain repository-relative path.
    pub fn parse(text: &str) -> Result<Self, String> {
        let doc = json::parse(text).map_err(|e| format!("bundle: {e}"))?;
        if doc.get("format").and_then(Value::as_str) != Some(BUNDLE_FORMAT) {
            return Err(format!("bundle: \"format\" must be \"{BUNDLE_FORMAT}\""));
        }
        let members = doc
            .get("files")
            .and_then(Value::as_object)
            .ok_or_else(|| String::from("bundle: \"files\" must be an object"))?;
        let mut files = BTreeMap::new();
        for (path, content) in members {
            check_path(path)?;
            let text = content
                .as_str()
                .ok_or_else(|| format!("bundle: {} is not a string", quote(path)))?;
            files.insert(path.clone(), text.to_string());
        }
        Ok(Self { files })
    }

    /// Adds a file (used by tests and by native bundle building).
    pub fn insert(&mut self, path: &str, text: &str) {
        self.files.insert(path.to_string(), text.to_string());
    }
}

impl Source for Bundle {
    fn read(&self, path: &str) -> Result<String, String> {
        self.files
            .get(path)
            .cloned()
            .ok_or_else(|| format!("{path}: not in the bundle"))
    }

    fn list(&self, dir: &str) -> Result<Vec<String>, String> {
        let found: Vec<String> = self
            .files
            .keys()
            .filter(|p| p.starts_with(dir))
            .cloned()
            .collect();
        if found.is_empty() {
            Err(format!("{dir}: no files in the bundle"))
        } else {
            Ok(found)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// A suite whose cases pass when `"pass": true`.
    struct Toy {
        min: usize,
    }

    impl Suite for Toy {
        fn name(&self) -> &'static str {
            "toy/cases"
        }
        fn inputs(&self) -> &'static [&'static str] {
            &["toy/a.json", "toy/more/"]
        }
        fn min_cases(&self) -> usize {
            self.min
        }
        fn load(&self, source: &dyn Source) -> Result<Vec<Case>, String> {
            let mut cases = Vec::new();
            for path in input_files(&[self as &dyn Suite], source)? {
                let doc = read_json(source, &path)?;
                cases.extend(standard_cases(self.name(), &path, &doc)?);
            }
            Ok(cases)
        }
        fn check(&self, case: &Case) -> Result<(), String> {
            if case.data.get("pass").and_then(Value::as_bool) == Some(true) {
                Ok(())
            } else {
                Err(String::from("pass is not true"))
            }
        }
    }

    fn file(cases: &str) -> String {
        format!(
            r#"{{"format": "pr-vectors/1", "suite": "toy/cases", "description": "d", "cases": [{cases}]}}"#
        )
    }

    fn bundle(a: &str, b: &str) -> Bundle {
        let mut bundle = Bundle::default();
        bundle.insert("toy/a.json", &file(a));
        bundle.insert("toy/more/b.json", &file(b));
        bundle
    }

    #[test]
    fn passing_run() {
        let src = bundle(
            r#"{"id": "a", "pass": true}"#,
            r#"{"id": "b", "pass": true}"#,
        );
        let report = run(&[&Toy { min: 2 }], &src);
        assert!(report.ok(), "{}", report.summary());
        assert_eq!(report.cases(), 2);
        assert_eq!(
            report.to_json(),
            "{\"format\":\"pr-vectors-report/1\",\"ok\":true,\"cases\":2,\"suites\":[{\"suite\":\"toy/cases\",\"ok\":true,\"cases\":2,\"error\":null,\"failures\":[]}]}\n"
        );
        assert!(
            report
                .summary()
                .contains("1 suites, 2 cases, 0 suites failed")
        );
    }

    #[test]
    fn failing_case_is_reported() {
        let src = bundle(
            r#"{"id": "a", "pass": true}"#,
            r#"{"id": "b", "pass": false}"#,
        );
        let report = run(&[&Toy { min: 2 }], &src);
        assert!(!report.ok());
        assert_eq!(
            report.suites[0].failures,
            vec![Failure {
                id: "b".into(),
                reason: "pass is not true".into()
            }]
        );
        assert!(
            report
                .to_json()
                .contains("\"failures\":[{\"id\":\"b\",\"reason\":\"pass is not true\"}]")
        );
        assert!(report.summary().contains("FAIL toy/cases"));
    }

    #[test]
    fn too_few_cases_fail() {
        let src = bundle(
            r#"{"id": "a", "pass": true}"#,
            r#"{"id": "b", "pass": true}"#,
        );
        let report = run(&[&Toy { min: 3 }], &src);
        assert!(!report.ok());
        assert_eq!(
            report.suites[0].error.as_deref(),
            Some("2 cases, the suite requires at least 3")
        );
    }

    #[test]
    fn harness_rules() {
        let cases = [
            (
                r#"{"id": "a", "pass": true}"#,
                r#"{"id": "a", "pass": true}"#,
                "duplicate case id \"a\"",
            ),
            (
                r#"{"id": "a b", "pass": true}"#,
                r#"{"id": "b", "pass": true}"#,
                "invalid case id \"a b\"",
            ),
            (
                r#"{"id": "", "pass": true}"#,
                r#"{"id": "b", "pass": true}"#,
                "invalid case id \"\"",
            ),
            (
                r#"{"pass": true}"#,
                r#"{"id": "b", "pass": true}"#,
                "toy/a.json: case 0 has no string \"id\"",
            ),
        ];
        for (a, b, want) in cases {
            let report = run(&[&Toy { min: 0 }], &bundle(a, b));
            assert_eq!(report.suites[0].error.as_deref(), Some(want));
            assert!(!report.ok());
        }
    }

    #[test]
    fn file_layout_is_checked() {
        let doc = |s: &str| json::parse(s).unwrap();
        let bad = [
            (
                r#"{"format": "x", "suite": "toy/cases", "description": "d", "cases": []}"#,
                "\"format\" must be",
            ),
            (
                r#"{"format": "pr-vectors/1", "suite": "other", "description": "d", "cases": []}"#,
                "\"suite\" must be",
            ),
            (
                r#"{"format": "pr-vectors/1", "suite": "toy/cases", "description": "", "cases": []}"#,
                "\"description\" is missing",
            ),
            (
                r#"{"format": "pr-vectors/1", "suite": "toy/cases", "description": "d"}"#,
                "\"cases\" must be an array",
            ),
        ];
        for (text, want) in bad {
            let e = standard_cases("toy/cases", "f.json", &doc(text)).unwrap_err();
            assert!(e.contains(want), "{e}");
        }
    }

    #[test]
    fn missing_and_malformed_files_fail_the_suite() {
        let mut src = Bundle::default();
        src.insert("toy/more/b.json", &file(r#"{"id": "b", "pass": true}"#));
        let report = run(&[&Toy { min: 0 }], &src);
        assert_eq!(
            report.suites[0].error.as_deref(),
            Some("toy/a.json: not in the bundle")
        );
        src.insert("toy/a.json", "{");
        let report = run(&[&Toy { min: 0 }], &src);
        assert!(
            report.suites[0]
                .error
                .as_deref()
                .unwrap()
                .starts_with("toy/a.json: invalid JSON")
        );
        let empty = Bundle::default();
        assert_eq!(
            empty.list("toy/more/").unwrap_err(),
            "toy/more/: no files in the bundle"
        );
    }

    #[test]
    fn empty_run_is_not_ok() {
        assert!(!run(&[], &Bundle::default()).ok());
    }

    #[test]
    fn selection() {
        let toy = Toy { min: 0 };
        let reg: [&dyn Suite; 1] = [&toy];
        assert_eq!(select(&reg, &[]).unwrap().len(), 1);
        assert_eq!(select(&reg, &["toy/cases".into()]).unwrap().len(), 1);
        assert_eq!(
            select(&reg, &["nope".into()]).err().as_deref(),
            Some("unknown suite \"nope\"")
        );
    }

    #[test]
    fn bundle_parsing() {
        let b = Bundle::parse(r#"{"format": "pr-vectors-bundle/1", "files": {"a/b.json": "{}"}}"#)
            .unwrap();
        assert_eq!(b.read("a/b.json").unwrap(), "{}");
        assert_eq!(b.list("a/").unwrap(), vec![String::from("a/b.json")]);
        let bad = [
            ("{", "bundle: invalid JSON"),
            (r#"{"format": "x", "files": {}}"#, "\"format\" must be"),
            (
                r#"{"format": "pr-vectors-bundle/1"}"#,
                "\"files\" must be an object",
            ),
            (
                r#"{"format": "pr-vectors-bundle/1", "files": {"a": 1}}"#,
                "is not a string",
            ),
            (
                r#"{"format": "pr-vectors-bundle/1", "files": {"../a": ""}}"#,
                "not a plain",
            ),
            (
                r#"{"format": "pr-vectors-bundle/1", "files": {"/a": ""}}"#,
                "not a plain",
            ),
            (
                r#"{"format": "pr-vectors-bundle/1", "files": {"a//b": ""}}"#,
                "not a plain",
            ),
            (
                r#"{"format": "pr-vectors-bundle/1", "files": {"a\\b": ""}}"#,
                "not a plain",
            ),
            (
                r#"{"format": "pr-vectors-bundle/1", "files": {"./a": ""}}"#,
                "not a plain",
            ),
            (
                r#"{"format": "pr-vectors-bundle/1", "files": {"": ""}}"#,
                "not a plain",
            ),
        ];
        for (text, want) in bad {
            let e = Bundle::parse(text).unwrap_err();
            assert!(e.contains(want), "{text}: {e}");
        }
    }

    #[test]
    fn quoting() {
        assert_eq!(
            quote("a\"b\\c\n\r\t\u{1}é"),
            "\"a\\\"b\\\\c\\n\\r\\t\\u0001é\""
        );
        // Quoted strings parse back to the original.
        let s = "x\"\\\n\u{1f}ü";
        assert_eq!(json::parse(&quote(s)).unwrap().as_str(), Some(s));
    }

    #[test]
    fn report_quotes_errors() {
        let r = Report {
            suites: vec![SuiteReport {
                name: "s".into(),
                cases: 0,
                failures: vec![],
                error: Some("bad \"x\"".into()),
            }],
        };
        let j = r.to_json();
        assert!(json::parse(&j).is_ok());
        assert!(j.contains("\"error\":\"bad \\\"x\\\"\""));
        assert!(r.summary().contains("error: bad"));
    }

    #[test]
    fn summary_truncates_long_failure_lists() {
        let r = Report {
            suites: vec![SuiteReport {
                name: "s".into(),
                cases: 12,
                failures: (0..12)
                    .map(|i| Failure {
                        id: format!("c{i}"),
                        reason: "r".into(),
                    })
                    .collect(),
                error: None,
            }],
        };
        assert!(r.summary().contains("… 2 more failures"));
    }
}
