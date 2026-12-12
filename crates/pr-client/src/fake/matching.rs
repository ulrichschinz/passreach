// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! URL and app matching of the fake: `08` §6 with SCR-02 rules 1 and 2.
//!
//! The real rules live in `pr-match` (C-08) with the full Public Suffix
//! List; the fake knows a small list of suffixes that covers the sample
//! vault and the T-03 test hosts (ADR 0577).

use crate::fake::data::ItemData;
use crate::{
    AppIdentity, AppLink, Classification, ClientError, ClientResult, InvalidReason, MatchLevel,
    MatchMode, MismatchReason, Origin, Site, UriView,
};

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

type Level = (MatchLevel, Option<MismatchReason>);

/// The level of one URI for `page` (and the page address `url`, if known).
fn level_of(uri: &UriView, page: &Origin, url: Option<&str>) -> Option<(Level, Origin)> {
    let saved = Origin::parse(&uri.uri).ok()?;
    if uri.match_mode == MatchMode::Never || uri.match_mode == MatchMode::Regex {
        // The fake has no regex engine; `never` never matches
        // (`spec/protocol.md` §7.1, ADR 0577).
        return None;
    }
    let exact = saved == *page;
    let ip = is_ip_or_localhost(saved.host()) || is_ip_or_localhost(page.host());
    let same_scheme = saved.scheme() == page.scheme();
    let same_host = strip_www(saved.host()) == strip_www(page.host());
    let saved_domain = registrable_domain(saved.host());
    let same_domain = saved_domain.is_some() && saved_domain == registrable_domain(page.host());
    let hit = match uri.match_mode {
        MatchMode::Exact => exact,
        // `prefix`: the page address starts with the stored address.
        MatchMode::Prefix => exact && url.is_some_and(|u| u.starts_with(uri.uri.as_str())),
        _ if ip => exact,
        MatchMode::Host => same_scheme && same_host && saved.port() == page.port(),
        MatchMode::Domain => same_scheme && same_domain && saved.port() == page.port(),
        MatchMode::Regex | MatchMode::Never => false,
    };
    let level = if hit {
        (MatchLevel::Hit, None)
    } else if exact {
        // Same origin, but the `prefix` rule does not hold.
        (MatchLevel::Unrelated, Some(MismatchReason::OtherPath))
    } else if !same_scheme && (same_domain || (same_host && ip)) {
        // SCR-02 rule 2: an http page for an https item is unrelated, never
        // "related". The reverse (an https page for an http item) is not a
        // hit either (`08` §6: same scheme), but the page is secure.
        if page.is_https() {
            (MatchLevel::Unrelated, Some(MismatchReason::OtherScheme))
        } else {
            (MatchLevel::Unrelated, Some(MismatchReason::InsecureScheme))
        }
    } else if same_host && !ip {
        // SCR-02 rule 1: same host on another port is unrelated.
        (MatchLevel::Unrelated, Some(MismatchReason::OtherPort))
    } else if same_domain && !ip {
        (MatchLevel::Related, Some(MismatchReason::OtherHost))
    } else {
        (MatchLevel::Unrelated, Some(MismatchReason::OtherHost))
    };
    Some((level, saved))
}

/// Display forms for a dialog: hosts, `host:port` if the hosts are equal,
/// full origins if the schemes differ or the page is not `https` (SCR-02).
fn display_pair(saved: &Origin, page: &Origin, reason: Option<MismatchReason>) -> (String, String) {
    match reason {
        Some(MismatchReason::InsecureScheme | MismatchReason::OtherScheme) => {
            (saved.to_url(), page.to_url())
        }
        Some(MismatchReason::OtherPort) => (saved.host_port(), page.host_port()),
        _ if !page.is_https() => (saved.to_url(), page.to_url()),
        _ => (saved.host().to_owned(), page.host().to_owned()),
    }
}

/// How a page is named in a dialog: the host for `https` on the default
/// port, else the full origin.
pub(crate) fn shown(o: &Origin) -> String {
    if o.is_https() && o.port().is_none() {
        o.host().to_owned()
    } else {
        o.to_url()
    }
}

/// Checks a site: a page address must belong to its origin, an app
/// identity must be well formed.
pub(crate) fn check_site(site: &Site) -> ClientResult<()> {
    match site {
        Site::Web {
            origin,
            url: Some(u),
        } if Origin::parse(u).ok().as_ref() != Some(origin) => {
            Err(ClientError::invalid("url", InvalidReason::NotAllowed))
        }
        Site::Web { .. } => Ok(()),
        Site::App { app } => app.check(),
    }
}

/// Classifies an item for a site.
pub(crate) fn classify(item: &ItemData, equivalent: &[Vec<String>], site: &Site) -> Classification {
    match site {
        Site::Web { origin, url } => classify_web(&item.uris, equivalent, origin, url.as_deref()),
        Site::App { app } => classify_app(&item.app_links, app),
    }
}

fn classify_app(links: &[AppLink], app: &AppIdentity) -> Classification {
    let same_package = links.iter().find(|l| l.package == app.package);
    let (level, reason) = match same_package {
        Some(l) if l.cert_sha256.eq_ignore_ascii_case(&app.cert_sha256) => (MatchLevel::Hit, None),
        Some(_) => (MatchLevel::Unrelated, Some(MismatchReason::OtherApp)),
        None if links.is_empty() => (MatchLevel::Unrelated, Some(MismatchReason::NoAddress)),
        None => (MatchLevel::Unrelated, Some(MismatchReason::OtherApp)),
    };
    let saved = same_package.or(links.first()).map(|l| l.package.clone());
    Classification {
        level,
        reason,
        matched_uri: same_package.map(|l| l.package.clone()),
        saved,
        current: app.package.clone(),
    }
}

/// Classifies an item with addresses `uris` (and the user's equivalent
/// domain groups) for `page`.
fn classify_web(
    uris: &[UriView],
    equivalent: &[Vec<String>],
    page: &Origin,
    url: Option<&str>,
) -> Classification {
    let mut best: Option<(Level, Origin, String)> = None;
    for uri in uris {
        let Some(((mut level, mut reason), saved)) = level_of(uri, page, url) else {
            continue;
        };
        if level == MatchLevel::Unrelated && reason == Some(MismatchReason::OtherHost) {
            // Equivalent domains (`07` §1.1): related, never a hit.
            if let (Some(a), Some(b)) = (
                registrable_domain(saved.host()),
                registrable_domain(page.host()),
            ) && saved.scheme() == page.scheme()
                && equivalent.iter().any(|g| g.contains(&a) && g.contains(&b))
            {
                level = MatchLevel::Related;
                reason = Some(MismatchReason::OtherHost);
            }
        }
        let better = match &best {
            None => true,
            Some(((l, r), _, _)) => {
                level < *l || (level == *l && *r == Some(MismatchReason::OtherHost) && reason != *r)
            }
        };
        if better {
            best = Some(((level, reason), saved, uri.uri.clone()));
        }
    }
    match best {
        Some(((level, reason), saved, uri)) => {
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
            current: if page.is_https() {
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
