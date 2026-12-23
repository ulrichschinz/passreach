// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A small argument parser: positionals, `--flag`, `--key value` and
//! `--key=value`. Which options take a value is fixed here.

use std::collections::BTreeMap;

/// Options that take a value.
const VALUED: &[&str] = &[
    "url",
    "limit",
    "username",
    "bitwarden",
    "passreach",
    "csv",
    "keepass",
    "map",
    "out",
    "name",
    "notes",
    "tag",
    "length",
    "words",
    "separator",
    "email",
    "domain",
    "field",
    "type",
    "data-dir",
    "device-name",
    "lost",
    "kit-file",
    "link-file",
    "seed",
    "lang",
    "revision",
    "env",
    "file",
    "format",
    "key-file",
    "lifetime",
    "delay",
    "drop",
];

/// Whether `--key` takes a value. Two names mean different things per
/// command: `conflicts resolve --number 2 --keep`, but `generate --words 4
/// --number` and `rotate --keep <device>`.
fn takes_value(key: &str, command: Option<&str>) -> bool {
    match key {
        "number" => command == Some("conflicts"),
        "keep" => command != Some("conflicts"),
        _ => VALUED.contains(&key),
    }
}

/// Parsed arguments of one command.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Args {
    /// Positional words, the command first.
    pub positional: Vec<String>,
    /// `--key value` options (the last one wins, except for `tag`).
    pub values: BTreeMap<String, Vec<String>>,
    /// `--flag`s.
    pub flags: Vec<String>,
}

impl Args {
    /// Parses `words` (without the program name).
    pub fn parse<I: IntoIterator<Item = String>>(words: I) -> Result<Self, String> {
        let mut args = Self::default();
        let mut it = words.into_iter();
        let mut only_positional = false;
        while let Some(word) = it.next() {
            if only_positional || !word.starts_with("--") || word == "-" {
                args.positional.push(word);
                continue;
            }
            if word == "--" {
                only_positional = true;
                continue;
            }
            let body = &word[2..];
            let (key, inline) = match body.split_once('=') {
                Some((k, v)) => (k.to_owned(), Some(v.to_owned())),
                None => (body.to_owned(), None),
            };
            if takes_value(&key, args.positional.first().map(String::as_str)) {
                let value = match inline {
                    Some(v) => v,
                    None => it
                        .next()
                        .ok_or_else(|| format!("option --{key} needs a value"))?,
                };
                args.values.entry(key).or_default().push(value);
            } else if inline.is_some() {
                return Err(format!("option --{key} takes no value"));
            } else {
                args.flags.push(key);
            }
        }
        Ok(args)
    }

    /// Whether `--name` was given.
    pub fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }

    /// The last value of `--name`.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.values
            .get(name)
            .and_then(|v| v.last())
            .map(String::as_str)
    }

    /// All values of `--name`.
    pub fn all(&self, name: &str) -> &[String] {
        self.values.get(name).map_or(&[], Vec::as_slice)
    }

    /// The `n`th positional after the command.
    pub fn arg(&self, n: usize) -> Option<&str> {
        self.positional.get(n + 1).map(String::as_str)
    }

    /// The positionals after the command joined by spaces (item names may
    /// be given without quotes).
    pub fn rest(&self) -> Option<String> {
        let rest = self.positional.get(1..)?;
        (!rest.is_empty()).then(|| rest.join(" "))
    }

    /// Rejects flags the command does not know.
    pub fn allow(&self, flags: &[&str], values: &[&str]) -> Result<(), String> {
        for f in &self.flags {
            if !flags.contains(&f.as_str()) && !GLOBAL_FLAGS.contains(&f.as_str()) {
                return Err(format!("unknown option --{f}"));
            }
        }
        for k in self.values.keys() {
            if !values.contains(&k.as_str()) && !GLOBAL_VALUES.contains(&k.as_str()) {
                return Err(format!("option --{k} does not apply here"));
            }
        }
        Ok(())
    }
}

/// Flags every command accepts.
pub const GLOBAL_FLAGS: &[&str] = &["fake", "empty", "help", "json"];
/// Valued options every command accepts.
pub const GLOBAL_VALUES: &[&str] = &["data-dir", "seed", "lang"];

#[cfg(test)]
mod tests {
    use super::Args;

    fn parse(s: &str) -> Args {
        Args::parse(s.split_whitespace().map(str::to_owned)).unwrap_or_default()
    }

    #[test]
    fn parses_options() {
        let a =
            parse("--fake add Bank --url=https://b.test --username me --generate --tag a --tag b");
        assert_eq!(a.positional, vec!["add", "Bank"]);
        assert!(a.flag("fake") && a.flag("generate"));
        assert_eq!(a.value("url"), Some("https://b.test"));
        assert_eq!(a.value("username"), Some("me"));
        assert_eq!(a.all("tag"), ["a", "b"]);
        assert!(a.allow(&["generate"], &["url", "username", "tag"]).is_ok());
        assert!(a.allow(&[], &["url", "username", "tag"]).is_err());
    }

    #[test]
    fn missing_value_is_an_error() {
        assert!(Args::parse(["--url".to_owned()]).is_err());
    }
}
