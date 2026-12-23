// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! URL and app matching shared by the fake and the real client: `08` §6
//! with SCR-02 rules 1 and 2. The rules themselves (Public Suffix List,
//! host normalisation, match modes, equivalent domains) live in
//! `pr-match` (C-08); this module adapts them to the client types.

#[cfg(feature = "fake")]
use crate::fake::data::ItemData;
use crate::{
    AppIdentity, AppLink, Classification, ClientError, ClientResult, InvalidReason, MatchLevel,
    MatchMode, MismatchReason, Origin, Site, UriView,
};

/// The registrable domain (public suffix plus one label, private PSL
/// entries included), or `None` for IP addresses, `localhost` and bare
/// suffixes.
pub(crate) fn registrable_domain(host: &str) -> Option<String> {
    pr_match::normalize_host(host)
        .as_deref()
        .and_then(pr_match::registrable_domain)
}

type Level = (MatchLevel, Option<MismatchReason>);

fn mode(m: MatchMode) -> pr_match::Mode {
    match m {
        MatchMode::Host => pr_match::Mode::Host,
        MatchMode::Domain => pr_match::Mode::Domain,
        MatchMode::Exact => pr_match::Mode::Exact,
        MatchMode::Prefix => pr_match::Mode::Prefix,
        MatchMode::Regex => pr_match::Mode::Regex,
        MatchMode::Never => pr_match::Mode::Never,
    }
}

fn reason(r: pr_match::Reason) -> MismatchReason {
    match r {
        pr_match::Reason::OtherPath => MismatchReason::OtherPath,
        pr_match::Reason::OtherScheme => MismatchReason::OtherScheme,
        pr_match::Reason::InsecureScheme => MismatchReason::InsecureScheme,
        pr_match::Reason::OtherPort => MismatchReason::OtherPort,
        pr_match::Reason::OtherHost => MismatchReason::OtherHost,
    }
}

/// The level of one URI for `page` (and the page address `url`, if known).
fn level_of(
    uri: &UriView,
    page: &Origin,
    url: Option<&str>,
    equivalent: &[Vec<String>],
) -> Option<(Level, Origin)> {
    let p = pr_match::SimpleOrigin::new(page.scheme(), page.host(), page.port())?;
    let (l, r, saved) = pr_match::level(&uri.uri, mode(uri.match_mode), &p, url, equivalent)?;
    let saved = Origin::new(&saved.scheme, &saved.host, saved.port).ok()?;
    let l = match l {
        pr_match::Level::Hit => MatchLevel::Hit,
        pr_match::Level::Related => MatchLevel::Related,
        pr_match::Level::Unrelated => MatchLevel::Unrelated,
    };
    Some(((l, r.map(reason)), saved))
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
#[cfg(feature = "fake")]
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
#[cfg(feature = "fake")]
pub(crate) fn classify(item: &ItemData, equivalent: &[Vec<String>], site: &Site) -> Classification {
    match site {
        Site::Web { origin, url } => classify_web(&item.uris, equivalent, origin, url.as_deref()),
        Site::App { app } => classify_app(&item.app_links, app),
    }
}

pub(crate) fn classify_app(links: &[AppLink], app: &AppIdentity) -> Classification {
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
pub(crate) fn classify_web(
    uris: &[UriView],
    equivalent: &[Vec<String>],
    page: &Origin,
    url: Option<&str>,
) -> Classification {
    let mut best: Option<(Level, Origin, String)> = None;
    for uri in uris {
        let Some(((level, reason), saved)) = level_of(uri, page, url, equivalent) else {
            continue;
        };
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
