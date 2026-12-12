// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! URL matching of the fake: `08` §6 with SCR-02 rules 1 and 2.
//!
//! The real rules live in `pr-match` (C-08) with the full Public Suffix
//! List; the fake knows a small list of suffixes that covers the sample
//! vault and the T-03 test hosts (ADR 0577).

use crate::{Classification, MatchLevel, MatchMode, MismatchReason, Origin, UriView};

/// Public suffixes the fake knows, including the private entries the spec
/// names (`ts.net`, `github.io`).
const SUFFIXES: &[&str] = &[
    "com",
    "org",
    "net",
    "de",
    "io",
    "app",
    "dev",
    "test",
    "example",
    "co.uk",
    "org.uk",
    "github.io",
    "ts.net",
];

/// Whether `host` is an IP address or `localhost` (only `exact`, `08` §6).
pub(crate) fn is_ip_or_localhost(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.starts_with('[')
        || (!host.is_empty() && host.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

/// The registrable domain (public suffix plus one label), or `None` for
/// IP addresses, `localhost` and bare suffixes.
pub(crate) fn registrable_domain(host: &str) -> Option<String> {
    if is_ip_or_localhost(host) {
        return None;
    }
    let host = host.trim_end_matches('.');
    let labels: Vec<&str> = host.split('.').collect();
    // The longest known suffix, else the last label (the default rule "*").
    let suffix_len = (1..=labels.len())
        .rev()
        .find(|&n| {
            let suffix = labels[labels.len() - n..].join(".");
            SUFFIXES.contains(&suffix.as_str())
        })
        .unwrap_or(1);
    if labels.len() <= suffix_len {
        return None;
    }
    Some(labels[labels.len() - suffix_len - 1..].join("."))
}

fn strip_www(host: &str) -> &str {
    host.strip_prefix("www.").unwrap_or(host)
}

/// The level of one URI for `page`.
fn level_of(uri: &UriView, page: &Origin) -> Option<(MatchLevel, Option<MismatchReason>, Origin)> {
    let saved = Origin::parse(&uri.uri).ok()?;
    if uri.match_mode == MatchMode::Never || uri.match_mode == MatchMode::Regex {
        // The fake has no regex engine; unknown or unsupported modes never
        // match (`spec/protocol.md` §7.1).
        return None;
    }
    let exact = saved == *page;
    let ip = is_ip_or_localhost(&saved.host) || is_ip_or_localhost(&page.host);
    let same_scheme = saved.scheme == page.scheme;
    let same_host = strip_www(&saved.host) == strip_www(&page.host);
    let saved_domain = registrable_domain(&saved.host);
    let same_domain = saved_domain.is_some() && saved_domain == registrable_domain(&page.host);
    let hit = match uri.match_mode {
        MatchMode::Exact | MatchMode::Prefix => exact,
        _ if ip => exact,
        MatchMode::Host => same_scheme && same_host && saved.port == page.port,
        MatchMode::Domain => same_scheme && same_domain && saved.port == page.port,
        MatchMode::Regex | MatchMode::Never => false,
    };
    let result = if hit {
        (MatchLevel::Hit, None)
    } else if !same_scheme && same_domain {
        // SCR-02 rule 2: an http page for an https item (and the reverse)
        // is unrelated, never "related".
        (MatchLevel::Unrelated, Some(MismatchReason::InsecureScheme))
    } else if same_host && !ip {
        // SCR-02 rule 1: same host on another port is unrelated.
        (MatchLevel::Unrelated, Some(MismatchReason::OtherPort))
    } else if same_domain && !ip {
        (MatchLevel::Related, Some(MismatchReason::OtherHost))
    } else {
        (MatchLevel::Unrelated, Some(MismatchReason::OtherHost))
    };
    Some((result.0, result.1, saved))
}

/// Display forms for a dialog: hosts, `host:port` if the hosts are equal,
/// full origins if the schemes differ (SCR-02).
fn display_pair(saved: &Origin, page: &Origin, reason: Option<MismatchReason>) -> (String, String) {
    match reason {
        Some(MismatchReason::InsecureScheme) => (saved.to_url(), page.to_url()),
        Some(MismatchReason::OtherPort) => (saved.host_port(), page.host_port()),
        _ if page.scheme != "https" => (saved.to_url(), page.to_url()),
        _ => (saved.host.clone(), page.host.clone()),
    }
}

/// Classifies an item with addresses `uris` (and the user's equivalent
/// domain groups) for `page`.
pub(crate) fn classify(
    uris: &[UriView],
    equivalent: &[Vec<String>],
    page: &Origin,
) -> Classification {
    let mut best: Option<(MatchLevel, Option<MismatchReason>, Origin, String)> = None;
    for uri in uris {
        let Some((mut level, mut reason, saved)) = level_of(uri, page) else {
            continue;
        };
        if level == MatchLevel::Unrelated && reason == Some(MismatchReason::OtherHost) {
            // Equivalent domains (`07` §1.1): related, never a hit.
            if let (Some(a), Some(b)) = (
                registrable_domain(&saved.host),
                registrable_domain(&page.host),
            ) && saved.scheme == page.scheme
                && equivalent.iter().any(|g| g.contains(&a) && g.contains(&b))
            {
                level = MatchLevel::Related;
                reason = Some(MismatchReason::OtherHost);
            }
        }
        let better = match &best {
            None => true,
            Some((l, r, _, _)) => {
                level < *l || (level == *l && *r == Some(MismatchReason::OtherHost) && reason != *r)
            }
        };
        if better {
            best = Some((level, reason, saved, uri.uri.clone()));
        }
    }
    match best {
        Some((level, reason, saved, uri)) => {
            let (saved_text, current) = display_pair(&saved, page, reason);
            Classification {
                level,
                reason,
                matched_uri: Some(uri),
                saved: Some(saved_text),
                current,
            }
        }
        None => Classification {
            level: MatchLevel::Unrelated,
            reason: Some(MismatchReason::NoAddress),
            matched_uri: None,
            saved: None,
            current: if page.scheme == "https" {
                page.host_port()
            } else {
                page.to_url()
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domains() {
        assert_eq!(
            registrable_domain("login.shop.test").as_deref(),
            Some("shop.test")
        );
        assert_eq!(
            registrable_domain("a.b.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            registrable_domain("alice.github.io").as_deref(),
            Some("alice.github.io")
        );
        assert_eq!(
            registrable_domain("nas.tail1.ts.net").as_deref(),
            Some("tail1.ts.net")
        );
        assert_eq!(
            registrable_domain("foo.unknowntld").as_deref(),
            Some("foo.unknowntld")
        );
        assert_eq!(registrable_domain("github.io"), None);
        assert_eq!(registrable_domain("test"), None);
        assert_eq!(registrable_domain("192.168.1.1"), None);
        assert_eq!(registrable_domain("localhost"), None);
        assert_eq!(registrable_domain("[::1]"), None);
    }
}
