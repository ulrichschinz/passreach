// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Text as an address, a host and a Public Suffix List query.
//!
//! Oracles: nothing panics; a normalised host is stable, lower-case ASCII
//! and free of delimiters, and its Punycode labels decode (independent
//! decoder) to the labels that went in; an accepted origin prints back to
//! itself and never comes from an address with user information, a backslash
//! or a malformed port; suffix and registrable domain agree with an
//! independent implementation of the list's algorithm.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_fuzz_support::known;
use pr_match::{
    SimpleOrigin, is_ip_or_localhost, normalize_host, public_suffix, registrable_domain,
};
use pr_match_fuzz as reference;

fn check_host(text: &str) {
    let Some(h) = normalize_host(text) else {
        return;
    };
    assert_eq!(normalize_host(&h).as_deref(), Some(h.as_str()), "{text:?}");
    assert!(h.is_ascii() && !h.is_empty());
    assert!(
        !h.bytes()
            .any(|b| b.is_ascii_uppercase() || b.is_ascii_control())
    );
    if h.starts_with('[') {
        assert!(h.ends_with(']') && !h[1..h.len() - 1].contains(['[', ']']));
    } else {
        assert!(!h.contains(|c| "/@:?#[]\\% ".contains(c)), "{h:?}");
        assert!(h.split('.').all(|l| !l.is_empty()));
        let typed = text.trim();
        let typed = typed.strip_suffix('.').unwrap_or(typed);
        for (from, to) in typed.split('.').zip(h.split('.')) {
            let from = from.to_lowercase();
            if from.is_ascii() {
                assert_eq!(from, to);
            } else {
                let code = to.strip_prefix("xn--").unwrap();
                assert_eq!(reference::punycode_decode(code), Some(from));
            }
        }
    }
    check_domain(&h);
}

fn check_domain(h: &str) {
    let (suffix, domain) = (public_suffix(h), registrable_domain(h));
    if is_ip_or_localhost(h) {
        assert!(suffix.is_none() && domain.is_none());
        return;
    }
    let labels: Vec<&str> = h.split('.').collect();
    let n = reference::suffix_labels(h);
    let tail = |k: usize| labels[labels.len() - k..].join(".");
    // The default rule `*` and wildcard rules may ask for more labels than
    // the host has.
    assert_eq!(suffix, Some(tail(n.min(labels.len()))), "{h}");
    assert_eq!(domain, (labels.len() > n).then(|| tail(n + 1)), "{h}");
    // `a.1.10` has the domain `1.10`, which by itself reads as an address
    // (no browser resolves such a name).
    if let Some(d) = domain.filter(|d| !is_ip_or_localhost(d)) {
        assert_eq!(registrable_domain(&d).as_deref(), Some(d.as_str()));
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    check_host(text);
    // Not normalised: the result means nothing, but it must not panic.
    let _ = (public_suffix(text), registrable_domain(text));
    let Some(o) = SimpleOrigin::parse(text) else {
        return;
    };
    assert!(o.scheme == "https" || o.scheme == "http");
    assert_eq!(normalize_host(&o.host).as_deref(), Some(o.host.as_str()));
    assert_ne!(o.port, Some(if o.scheme == "https" { 443 } else { 80 }));
    let port = o.port.map(|p| format!(":{p}")).unwrap_or_default();
    let printed = format!("{}://{}{port}", o.scheme, o.host);
    assert_eq!(SimpleOrigin::parse(&printed), Some(o.clone()), "{printed}");
    assert_eq!(
        SimpleOrigin::parse(&format!("{printed}/x?y=https://other.test#z")),
        Some(o)
    );
    // Where a browser would see another host, the parser must refuse.
    let rest = text.trim();
    let rest = rest.split_once("://").map_or(rest, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap();
    assert!(!authority.contains(['@', '\\']), "{text:?}");
    if let Some((_, p)) = authority.rsplit_once(':').filter(|(_, p)| !p.contains(']')) {
        assert!(
            p.bytes().all(|b| b.is_ascii_digit())
                || (p.starts_with('+') && known("match-port-plus")),
            "accepted port {p:?}"
        );
    }
});
