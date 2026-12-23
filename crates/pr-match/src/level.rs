// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Match levels (`spec/protocol.md` §13, `08` §6, SCR-02 rules 1, 2 and 7).

use crate::host::{is_ip_or_localhost, normalize_host};
use crate::psl::registrable_domain;

/// Match mode of a stored address (`spec/protocol.md` §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Same registrable domain, scheme and port.
    Domain,
    /// Same host ignoring a leading `www.`, same scheme and port (default).
    Host,
    /// Same origin and the page address starts with the stored address, up
    /// to a boundary (`/app` covers `/app/login`, not `/application`).
    Prefix,
    /// Same origin.
    Exact,
    /// The whole page address matches the stored regular expression.
    Regex,
    /// Never a match.
    Never,
}

/// Match level, best first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// "Here": fill at once.
    Hit,
    /// Same site (or an equivalent domain): fill after a confirmation.
    Related,
    /// Only via search, with a warning.
    Unrelated,
}

/// Why a stored address is not a hit; the dialogs name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Same origin, but the `prefix` path or the regex does not hold.
    OtherPath,
    /// An `https` page for an `http` item.
    OtherScheme,
    /// A plain `http` page for an `https` item (SCR-02 rule 2).
    InsecureScheme,
    /// Same host, other port (SCR-02 rule 1).
    OtherPort,
    /// Another host.
    OtherHost,
}

/// An origin `(scheme, host, port)` with a normalised host and the default
/// port removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimpleOrigin {
    /// `http` or `https` (other schemes never match).
    pub scheme: String,
    /// Normalised host ([`normalize_host`]).
    pub host: String,
    /// Port, `None` for the scheme's default.
    pub port: Option<u16>,
}

impl SimpleOrigin {
    /// Builds an origin from parts, normalising host and port.
    #[must_use]
    pub fn new(scheme: &str, host: &str, port: Option<u16>) -> Option<Self> {
        let scheme = scheme.to_ascii_lowercase();
        let default = match scheme.as_str() {
            "https" => 443,
            "http" => 80,
            _ => return None,
        };
        Some(Self {
            scheme,
            host: normalize_host(host)?,
            port: port.filter(|&p| p != default),
        })
    }

    /// Parses the origin of an address. An address without a scheme counts
    /// as `https` (what a user types into the address field).
    #[must_use]
    pub fn parse(url: &str) -> Option<Self> {
        let url = url.trim();
        let (scheme, rest) = match url.find("://") {
            Some(i) => (&url[..i], &url[i + 3..]),
            None => ("https", url),
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        if authority.contains('@') {
            return None;
        }
        let (host, port) = if authority.starts_with('[') {
            let close = authority.find(']')?;
            let after = &authority[close + 1..];
            let port = match after.strip_prefix(':') {
                Some(p) => Some(parse_port(p)?),
                None if after.is_empty() => None,
                None => return None,
            };
            (&authority[..=close], port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h, Some(parse_port(p)?)),
                None => (authority, None),
            }
        };
        Self::new(scheme, host, port)
    }

    fn is_https(&self) -> bool {
        self.scheme == "https"
    }
}

/// The host without a leading `www.`, unless what remains is a public suffix:
/// `www.github.io` is a site of its own, not another name of `github.io`.
/// A port: digits only (`u16::from_str` would also take `+8443`).
fn parse_port(s: &str) -> Option<u16> {
    s.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| s.parse().ok())
        .flatten()
}

fn strip_www(host: &str) -> &str {
    host.strip_prefix("www.")
        .filter(|rest| registrable_domain(rest).is_some())
        .unwrap_or(host)
}

/// Path, query and fragment of an address (`/` when it names none).
fn after_origin(url: &str) -> &str {
    let rest = url.find("://").map_or(url, |i| &url[i + 3..]);
    rest.find(['/', '?', '#']).map_or("/", |i| &rest[i..])
}

/// Mode `prefix`, for two addresses of the same origin: the page address
/// goes on from the stored one only at a boundary, so `/app` covers
/// `/app/login` and `/app?x`, never `/application`.
fn prefix_hit(stored: &str, url: &str) -> bool {
    let stored = after_origin(stored.trim());
    let Some(rest) = after_origin(url).strip_prefix(stored) else {
        return false;
    };
    // Inside a query only a further parameter or the fragment may follow.
    let next: &[char] = if stored.contains('#') {
        &[]
    } else if stored.contains('?') {
        &['&', '#']
    } else {
        &['/', '?', '#']
    };
    rest.is_empty()
        || stored.ends_with('/') && !stored.contains(['?', '#'])
        || rest.starts_with(next)
}

/// Whether `pattern` matches the whole of `url` (mode `regex`). The
/// pattern is anchored; an invalid or oversized pattern never matches. It
/// must be a valid expression by itself, or it could close the group that
/// anchors it: `a)|(?:x` would match every address with an `x` in it.
fn regex_hit(pattern: &str, url: &str) -> bool {
    if pattern.len() > 1024 {
        return false;
    }
    let build = |p: &str| {
        regex::RegexBuilder::new(p)
            .size_limit(1 << 20)
            .dfa_size_limit(1 << 20)
            .build()
    };
    build(pattern).is_ok() && build(&format!("^(?:{pattern})$")).is_ok_and(|r| r.is_match(url))
}

/// The small built-in list of equivalent domains (C-08): sites that sign
/// in on several registrable domains. They only ever make a page
/// "related" (fill after a confirmation naming both hosts), never a hit.
pub const BUILTIN_EQUIVALENT: &[&[&str]] = &[
    &[
        "google.com",
        "youtube.com",
        "gmail.com",
        "google.de",
        "google.co.uk",
    ],
    &[
        "microsoft.com",
        "live.com",
        "outlook.com",
        "office.com",
        "microsoftonline.com",
        "xbox.com",
        "skype.com",
    ],
    &["apple.com", "icloud.com"],
    &[
        "amazon.com",
        "amazon.de",
        "amazon.co.uk",
        "amazon.fr",
        "amazon.it",
        "amazon.es",
        "amazon.at",
    ],
    &["ebay.com", "ebay.de", "ebay.co.uk", "ebay.at"],
    &["paypal.com", "paypal.de"],
    &[
        "atlassian.com",
        "atlassian.net",
        "bitbucket.org",
        "trello.com",
    ],
];

/// [`BUILTIN_EQUIVALENT`] as owned groups, to combine with the user's.
#[must_use]
pub fn builtin_groups() -> Vec<Vec<String>> {
    BUILTIN_EQUIVALENT
        .iter()
        .map(|g| g.iter().map(|d| (*d).to_owned()).collect())
        .collect()
}

/// Whether two registrable domains are in one of the user's equivalent
/// domain groups (`07` §1.1). Group entries are normalised before comparing.
#[must_use]
pub fn equivalent(groups: &[Vec<String>], a: &str, b: &str) -> bool {
    groups.iter().any(|g| {
        let has = |d: &str| {
            g.iter().any(|e| {
                normalize_host(e)
                    .as_deref()
                    .and_then(registrable_domain)
                    .as_deref()
                    == Some(d)
            })
        };
        has(a) && has(b)
    })
}

/// The level of the stored address `stored` (mode `mode`) for the page
/// origin `page` with the full page address `url`, if known; equivalent
/// domain groups lift "other host" to related, never to a hit.
///
/// `None` if the stored address is unusable for matching (no origin, mode
/// `never`).
#[must_use]
pub fn level(
    stored: &str,
    mode: Mode,
    page: &SimpleOrigin,
    url: Option<&str>,
    groups: &[Vec<String>],
) -> Option<(Level, Option<Reason>, SimpleOrigin)> {
    if mode == Mode::Never {
        return None;
    }
    if mode == Mode::Regex {
        let hit = url.is_some_and(|u| regex_hit(stored, u));
        // Without a usable origin a regex item is only reachable by search.
        let saved =
            SimpleOrigin::parse(stored.trim_start_matches('^')).unwrap_or_else(|| page.clone());
        return Some(if hit {
            (Level::Hit, None, saved)
        } else {
            (Level::Unrelated, Some(Reason::OtherPath), saved)
        });
    }
    let saved = SimpleOrigin::parse(stored)?;
    let exact = saved == *page;
    let ip = is_ip_or_localhost(&saved.host) || is_ip_or_localhost(&page.host);
    let same_scheme = saved.scheme == page.scheme;
    let same_port = saved.port == page.port;
    let same_host = strip_www(&saved.host) == strip_www(&page.host);
    let saved_domain = registrable_domain(&saved.host);
    let page_domain = registrable_domain(&page.host);
    let same_domain = saved_domain.is_some() && saved_domain == page_domain;
    let hit = match mode {
        Mode::Exact => exact,
        Mode::Prefix => exact && url.is_some_and(|u| prefix_hit(stored, u)),
        _ if ip => exact,
        Mode::Host => same_scheme && same_host && same_port,
        Mode::Domain => same_scheme && same_domain && same_port,
        Mode::Regex | Mode::Never => false,
    };
    let (lvl, reason) = if hit {
        (Level::Hit, None)
    } else if exact {
        (Level::Unrelated, Some(Reason::OtherPath))
    } else if !same_scheme && (same_domain || same_host) {
        if page.is_https() {
            (Level::Unrelated, Some(Reason::OtherScheme))
        } else {
            (Level::Unrelated, Some(Reason::InsecureScheme))
        }
    } else if same_host && !ip {
        (Level::Unrelated, Some(Reason::OtherPort))
    } else if !ip
        && same_scheme
        && same_port
        && (same_domain
            || saved_domain
                .as_deref()
                .zip(page_domain.as_deref())
                .is_some_and(|(a, b)| equivalent(groups, a, b)))
    {
        // Same site (SCR-03 fix round 1: same scheme and port), or an
        // equivalent domain (`07` §1.1): related, never a hit.
        (Level::Related, Some(Reason::OtherHost))
    } else {
        (Level::Unrelated, Some(Reason::OtherHost))
    };
    Some((lvl, reason, saved))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(u: &str) -> SimpleOrigin {
        SimpleOrigin::parse(u).unwrap_or_else(|| panic!("page {u}"))
    }

    fn lv(stored: &str, mode: Mode, p: &str) -> (Level, Option<Reason>) {
        let (l, r, _) =
            level(stored, mode, &page(p), Some(p), &[]).unwrap_or_else(|| panic!("level {stored}"));
        (l, r)
    }

    #[test]
    fn host_mode() {
        use Level::*;
        assert_eq!(
            lv(
                "https://www.news.test",
                Mode::Host,
                "https://news.test/anmelden"
            )
            .0,
            Hit
        );
        assert_eq!(
            lv("https://a.shop.test", Mode::Host, "https://b.shop.test/"),
            (Related, Some(Reason::OtherHost))
        );
        assert_eq!(
            lv("https://shop.test", Mode::Host, "https://shop.test:8443/"),
            (Unrelated, Some(Reason::OtherPort))
        );
        assert_eq!(
            lv(
                "https://login.shop.test",
                Mode::Host,
                "http://login.shop.test/"
            ),
            (Unrelated, Some(Reason::InsecureScheme))
        );
        assert_eq!(
            lv(
                "https://a.example.com",
                Mode::Host,
                "https://b.example.com:8443/"
            ),
            (Unrelated, Some(Reason::OtherHost))
        );
        assert_eq!(
            lv("https://shop.test:443", Mode::Host, "https://shop.test/").0,
            Hit
        );
        assert_eq!(
            lv(
                "https://alice.github.io",
                Mode::Host,
                "https://bob.github.io/"
            )
            .0,
            Unrelated
        );
        assert_eq!(
            lv(
                "https://nas.tail1.ts.net",
                Mode::Domain,
                "https://tv.tail1.ts.net/"
            )
            .0,
            Hit
        );
        assert_eq!(
            lv("https://bücher.de", Mode::Host, "https://xn--bcher-kva.de/").0,
            Hit
        );
    }

    #[test]
    fn ip_and_modes() {
        use Level::*;
        assert_eq!(
            lv("http://192.168.1.1", Mode::Domain, "http://192.168.1.1/").0,
            Hit
        );
        assert_eq!(
            lv("http://192.168.1.1", Mode::Domain, "http://192.168.1.2/").0,
            Unrelated
        );
        assert_eq!(
            lv(
                "https://x.test/app",
                Mode::Prefix,
                "https://x.test/app/login"
            )
            .0,
            Hit
        );
        assert_eq!(
            lv("https://x.test/app", Mode::Prefix, "https://x.test/other"),
            (Unrelated, Some(Reason::OtherPath))
        );
        assert_eq!(
            lv("https://x.test", Mode::Exact, "https://www.x.test/").0,
            Unrelated
        );
        assert_eq!(
            lv(
                r"https://(a|b)\.x\.test/.*",
                Mode::Regex,
                "https://b.x.test/l"
            )
            .0,
            Hit
        );
        assert_eq!(
            lv(
                r"https://a\.x\.test/.*",
                Mode::Regex,
                "https://evil.test/?https://a.x.test/"
            )
            .0,
            Unrelated
        );
        assert!(
            level(
                "https://x.test",
                Mode::Never,
                &page("https://x.test"),
                None,
                &[]
            )
            .is_none()
        );
    }

    /// `www.` below a public suffix is another registrant's name.
    #[test]
    fn www_below_a_public_suffix_is_no_hit() {
        for suffix in ["github.io", "co.uk", "ts.net"] {
            let stored = format!("https://{suffix}");
            let page = format!("https://www.{suffix}/");
            assert_eq!(lv(&stored, Mode::Host, &page).0, Level::Unrelated, "{page}");
            assert_eq!(lv(&page, Mode::Host, &stored).0, Level::Unrelated, "{page}");
        }
        assert_eq!(
            lv(
                "https://www.alice.github.io",
                Mode::Host,
                "https://alice.github.io/"
            )
            .0,
            Level::Hit
        );
    }

    /// Fuzz finding match-regex-anchor-escape: a pattern that closes the
    /// anchoring group itself matched foreign addresses.
    #[test]
    fn a_regex_cannot_leave_its_anchors() {
        let hit = |pattern: &str, page: &str| lv(pattern, Mode::Regex, page).0 == Level::Hit;
        for pattern in ["a)|(?:x", "x)|(x", ")|(", "a)|(?:.*"] {
            assert!(!hit(pattern, "https://other.test/?x"), "{pattern}");
        }
        assert!(!hit("x|https://a", "https://other.test/?x"));
        assert!(hit(r"https://(a|b)\.test/.*", "https://a.test/x"));
        assert!(!hit(r"https://(a|b)\.test/", "https://a.test/x"));
        assert!(!hit(r"(?m)https://a\.test/", "https://a.test/\nx"));
    }

    /// Fuzz finding match-port-plus: `u16::from_str` takes a sign.
    #[test]
    fn a_port_has_digits_only() {
        for url in [
            "https://x.test:+8443",
            "https://[::1]:+8443",
            "x.test:-1",
            "x.test:",
        ] {
            assert_eq!(SimpleOrigin::parse(url), None, "{url}");
        }
        assert_eq!(
            SimpleOrigin::parse("https://x.test:8443").and_then(|o| o.port),
            Some(8443)
        );
    }

    #[test]
    fn prefix_ends_at_a_boundary() {
        let hit = |stored: &str, page: &str| lv(stored, Mode::Prefix, page).0 == Level::Hit;
        for page in ["", "/", "/login", "?next=1", "#top"] {
            assert!(
                hit("https://x.test/app", &format!("https://x.test/app{page}")),
                "{page}"
            );
        }
        assert!(!hit("https://x.test/app", "https://x.test/application"));
        assert!(!hit("https://x.test/app", "https://x.test/app.evil"));
        assert!(!hit("https://x.test/app/", "https://x.test/app"));
        assert!(hit("https://x.test/app/", "https://x.test/app/login"));
        // Without a path: the whole origin, however the address is written.
        assert!(hit("https://x.test", "https://x.test/anything"));
        assert!(hit("https://X.test:443/app", "https://x.test/app/login"));
        assert!(hit("https://x.test/app", "https://X.test:443/app/login"));
        assert!(!hit("https://x.test/app", "https://x.test/APP/login"));
        assert!(!hit("https://x.test", "https://x.test.evil.test/"));
        // A query goes on only with another parameter.
        assert!(hit("https://x.test/l?t=a", "https://x.test/l?t=a&s=1"));
        assert!(!hit("https://x.test/l?t=a", "https://x.test/l?t=ab"));
        assert!(!hit(
            "https://x.test/l?next=/",
            "https://x.test/l?next=/evil"
        ));
    }

    /// Look-alikes and suffix neighbours are unrelated in every mode.
    #[test]
    fn lookalikes_are_unrelated() {
        for (stored, page) in [
            ("https://paypal.com", "https://paypa1.com/"),
            ("https://paypal.com", "https://paypal.com.evil.test/"),
            ("https://paypal.com", "https://xn--pypal-4ve.com/"),
            ("https://paypal.com", "https://notpaypal.com/"),
            ("https://a.co.uk", "https://b.co.uk/"),
            ("https://nas.tail1.ts.net", "https://nas.tail2.ts.net/"),
        ] {
            for mode in [Mode::Host, Mode::Domain, Mode::Exact, Mode::Prefix] {
                assert_eq!(
                    lv(stored, mode, page).0,
                    Level::Unrelated,
                    "{stored} {page}"
                );
            }
        }
    }

    #[test]
    fn equivalent_groups() {
        let groups = vec![vec!["google.com".to_owned(), "youtube.com".to_owned()]];
        let p = page("https://accounts.youtube.com/");
        let (l, _, _) = level("https://accounts.google.com", Mode::Host, &p, None, &groups)
            .unwrap_or_else(|| panic!("level"));
        assert_eq!(l, Level::Related);
        let (l, _, _) = level("https://accounts.google.com", Mode::Host, &p, None, &[])
            .unwrap_or_else(|| panic!("level"));
        assert_eq!(l, Level::Unrelated);
    }

    #[test]
    fn builtin_groups_are_registrable_and_related_only() {
        for g in BUILTIN_EQUIVALENT {
            for d in *g {
                assert_eq!(registrable_domain(d).as_deref(), Some(*d), "{d}");
            }
        }
        let p = page("https://www.amazon.de/");
        let (l, _, _) = level(
            "https://www.amazon.com",
            Mode::Host,
            &p,
            None,
            &builtin_groups(),
        )
        .unwrap_or_else(|| panic!("level"));
        assert_eq!(l, Level::Related);
    }

    #[test]
    fn parse_origins() {
        assert_eq!(
            SimpleOrigin::parse("HTTPS://Example.COM:443/x"),
            SimpleOrigin::new("https", "example.com", None)
        );
        assert_eq!(
            SimpleOrigin::parse("example.com").map(|o| o.scheme),
            Some("https".into())
        );
        assert!(SimpleOrigin::parse("ftp://x.test").is_none());
        assert!(SimpleOrigin::parse("https://u@x.test").is_none());
        assert_eq!(
            SimpleOrigin::parse("http://[::1]:8080").and_then(|o| o.port),
            Some(8080)
        );
    }
}
