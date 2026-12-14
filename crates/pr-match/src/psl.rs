// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The Public Suffix List, bundled at build time (C-08).
//!
//! The list in `data/public_suffix_list.dat` comes only from
//! <https://publicsuffix.org/list/public_suffix_list.dat> (MPL-2.0);
//! `just psl-update` fetches a new copy. ICANN and private entries both
//! count (`spec/protocol.md` §13: `ts.net`, `github.io` are suffixes).

use std::collections::HashSet;
use std::sync::OnceLock;

use crate::host::is_ip_or_localhost;
use crate::punycode::encode_label;

const LIST: &str = include_str!("../data/public_suffix_list.dat");

/// The snapshot's `VERSION` line, shown in diagnostics.
pub const LIST_VERSION: &str = "2026-12-13_18-26-49_UTC";

struct Rules {
    normal: HashSet<String>,
    wildcard: HashSet<String>,
    exception: HashSet<String>,
}

fn ascii_rule(rule: &str) -> Option<String> {
    rule.split('.')
        .map(|l| encode_label(&l.to_lowercase()))
        .collect::<Option<Vec<_>>>()
        .map(|v| v.join("."))
}

fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| {
        let mut r = Rules {
            normal: HashSet::new(),
            wildcard: HashSet::new(),
            exception: HashSet::new(),
        };
        for line in LIST.lines() {
            let line = line.split_whitespace().next().unwrap_or("");
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if let Some(rest) = line.strip_prefix('!') {
                if let Some(a) = ascii_rule(rest) {
                    r.exception.insert(a);
                }
            } else if let Some(rest) = line.strip_prefix("*.") {
                if let Some(a) = ascii_rule(rest) {
                    r.wildcard.insert(a);
                }
            } else if let Some(a) = ascii_rule(line) {
                r.normal.insert(a);
            }
        }
        r
    })
}

/// Number of labels of the public suffix of `labels` (PSL algorithm with
/// the default rule `*`).
fn suffix_len(labels: &[&str]) -> usize {
    let r = rules();
    let n = labels.len();
    let mut best = 1;
    for i in 0..n {
        let cand = labels[i..].join(".");
        let len = n - i;
        if r.exception.contains(&cand) {
            return len - 1;
        }
        if r.normal.contains(&cand) {
            best = best.max(len);
        }
        if i > 0 && r.wildcard.contains(&cand) {
            best = best.max(len + 1);
        }
    }
    best
}

/// The public suffix of a normalised host, `None` for IP addresses and
/// `localhost`.
#[must_use]
pub fn public_suffix(host: &str) -> Option<String> {
    if is_ip_or_localhost(host) || host.is_empty() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = suffix_len(&labels).min(labels.len());
    Some(labels[labels.len() - n..].join("."))
}

/// The registrable domain (public suffix plus one label) of a normalised
/// host; `None` for IP addresses, `localhost` and bare suffixes.
#[must_use]
pub fn registrable_domain(host: &str) -> Option<String> {
    if is_ip_or_localhost(host) || host.is_empty() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = suffix_len(&labels);
    if labels.len() <= n {
        return None;
    }
    Some(labels[labels.len() - n - 1..].join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rd(h: &str) -> Option<String> {
        registrable_domain(h)
    }

    #[test]
    fn version_matches_file() {
        assert!(LIST.contains(&format!("// VERSION: {LIST_VERSION}")));
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(rd("login.shop.test").as_deref(), Some("shop.test"));
        assert_eq!(rd("a.b.example.co.uk").as_deref(), Some("example.co.uk"));
        assert_eq!(rd("alice.github.io").as_deref(), Some("alice.github.io"));
        assert_eq!(rd("nas.tail1.ts.net").as_deref(), Some("tail1.ts.net"));
        assert_eq!(rd("www.example.com").as_deref(), Some("example.com"));
        assert_eq!(rd("foo.unknowntld").as_deref(), Some("foo.unknowntld"));
        assert_eq!(rd("github.io"), None);
        assert_eq!(rd("co.uk"), None);
        assert_eq!(rd("test"), None);
        assert_eq!(rd("192.168.1.1"), None);
        assert_eq!(rd("localhost"), None);
        assert_eq!(rd("[::1]"), None);
    }

    #[test]
    fn wildcard_and_exception() {
        // `*.ck` with `!www.ck`.
        assert_eq!(rd("a.b.ck").as_deref(), Some("a.b.ck"));
        assert_eq!(rd("www.ck").as_deref(), Some("www.ck"));
        assert_eq!(public_suffix("x.www.ck").as_deref(), Some("ck"));
        // `*.kawasaki.jp` with `!city.kawasaki.jp`.
        assert_eq!(rd("city.kawasaki.jp").as_deref(), Some("city.kawasaki.jp"));
        assert_eq!(
            rd("foo.bar.kawasaki.jp").as_deref(),
            Some("foo.bar.kawasaki.jp")
        );
    }

    #[test]
    fn idn_rules() {
        // `公司.cn` is a suffix; hosts come as punycode.
        let host = crate::normalize_host("例子.公司.cn").unwrap_or_default();
        assert_eq!(public_suffix(&host), crate::normalize_host("公司.cn"));
    }
}
