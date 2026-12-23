// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Match levels. Input: one mode byte, then lines: the stored address (or
//! pattern), the page address and an equivalent-domain group (separated by
//! commas).
//!
//! Oracles (`spec/protocol.md` §13, `08` §6): nothing panics; mode `never`
//! matches nothing; a hit needs the same scheme and port and what its mode
//! demands; a group lifts a page to "related" at most; a pattern hits only
//! an address it matches from end to end, and never if it is not a regular
//! expression by itself (it cannot escape the anchors around it).

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_match::form::{FieldHints, classify_field};
use pr_match::{Level, Mode, SimpleOrigin, is_ip_or_localhost, level, registrable_domain};

const MODES: [Mode; 6] = [
    Mode::Domain,
    Mode::Host,
    Mode::Prefix,
    Mode::Exact,
    Mode::Regex,
    Mode::Never,
];

fn www(h: &str) -> &str {
    h.strip_prefix("www.").unwrap_or(h)
}

/// The address from its path on. The origin is compared on its own: it may be
/// written in several ways (`https://X.test:443` is `https://x.test`).
fn path(url: &str) -> &str {
    let host = url.split_once("://").map_or(url, |(_, rest)| rest);
    let end = host.bytes().take_while(|b| !b"/?#".contains(b)).count();
    if end == host.len() { "/" } else { &host[end..] }
}

fn check_regex_hit(pattern: &str, url: &str) {
    match regex::Regex::new(pattern) {
        Err(_) => panic!("the pattern {pattern:?} hits {url:?} but is no regular expression"),
        // The pattern is whole by itself, so the group cannot be closed.
        Ok(_) => assert!(
            regex::Regex::new(&format!(r"\A(?:{pattern})\z"))
                .unwrap()
                .is_match(url),
            "{pattern:?} does not match all of {url:?}"
        ),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&m, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let mut lines = text.split('\n');
    let stored = lines.next().unwrap_or("");
    let url = lines.next().unwrap_or("");
    let group = lines.next().unwrap_or("");
    let _ = classify_field(&FieldHints {
        input_type: stored,
        autocomplete: url,
        words: group,
    });
    let Some(page) = SimpleOrigin::parse(url) else {
        return;
    };
    let mode = MODES[usize::from(m) % MODES.len()];
    let groups = vec![group.split(',').map(str::to_owned).collect::<Vec<_>>()];
    let plain = level(stored, mode, &page, Some(url), &[]);
    let lifted = level(stored, mode, &page, Some(url), &groups);
    let (Some((l, why, saved)), Some((with_group, _, _))) = (&plain, &lifted) else {
        assert!(plain.is_none() && lifted.is_none());
        assert!(mode != Mode::Regex);
        assert!(mode == Mode::Never || SimpleOrigin::parse(stored).is_none());
        return;
    };
    assert_ne!(mode, Mode::Never);
    assert_eq!(*l == Level::Hit, why.is_none());
    if with_group != l {
        assert_eq!((*l, *with_group), (Level::Unrelated, Level::Related));
        let domain = registrable_domain(&page.host).unwrap();
        assert!(group.split(',').any(|g| {
            pr_match::normalize_host(g)
                .and_then(|g| registrable_domain(&g))
                .as_deref()
                == Some(domain.as_str())
        }));
    }
    let related = *with_group == Level::Related;
    if *l != Level::Hit && !related {
        return;
    }
    if mode == Mode::Regex {
        assert!(!related);
        check_regex_hit(stored, url);
        return;
    }
    assert_eq!((&saved.scheme, saved.port), (&page.scheme, page.port));
    let ip = is_ip_or_localhost(&saved.host) || is_ip_or_localhost(&page.host);
    if related {
        assert!(!ip, "an IP address is never related");
        return;
    }
    let same = saved.host == page.host;
    assert!(match mode {
        Mode::Exact => same,
        Mode::Prefix => same && path(url).starts_with(path(stored.trim())),
        _ if ip => same,
        Mode::Host => www(&saved.host) == www(&page.host),
        Mode::Domain => {
            let d = registrable_domain(&saved.host);
            d.is_some() && d == registrable_domain(&page.host)
        }
        Mode::Regex | Mode::Never => false,
    });
});
