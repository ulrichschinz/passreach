// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Host normalisation.

use crate::punycode::encode_label;

/// Normalises a host for matching: trims, drops one trailing dot, lower
/// case, IDN labels to punycode (`xn--`). Bracketed IPv6 stays as is.
/// `None` for an empty or malformed host (empty label, space, control
/// character, `/`, `@`, `:` outside brackets).
#[must_use]
pub fn normalize_host(host: &str) -> Option<String> {
    let h = host.trim();
    let h = h.strip_suffix('.').unwrap_or(h);
    if h.is_empty() {
        return None;
    }
    if h.starts_with('[') {
        let ok = h.ends_with(']')
            && h[1..h.len() - 1]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.');
        return ok.then(|| h.to_ascii_lowercase());
    }
    let mut labels = Vec::new();
    for label in h.split('.') {
        let lower = label.to_lowercase();
        if lower.is_empty()
            || lower
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || "/@:?#[]\\%".contains(c))
        {
            return None;
        }
        labels.push(encode_label(&lower)?);
    }
    Some(labels.join("."))
}

/// Whether `host` (normalised) is an IP address or `localhost`; such hosts
/// match only exactly (`08` §6).
#[must_use]
pub fn is_ip_or_localhost(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.starts_with('[')
        || (!host.is_empty() && host.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises() {
        assert_eq!(
            normalize_host("WWW.Example.COM.").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(
            normalize_host("bücher.de").as_deref(),
            Some("xn--bcher-kva.de")
        );
        assert_eq!(normalize_host("[::1]").as_deref(), Some("[::1]"));
        assert_eq!(normalize_host(""), None);
        assert_eq!(normalize_host("a..b"), None);
        assert_eq!(normalize_host("a b.c"), None);
        assert_eq!(normalize_host("user@host"), None);
    }

    #[test]
    fn ip_and_localhost() {
        assert!(is_ip_or_localhost("127.0.0.1"));
        assert!(is_ip_or_localhost("localhost"));
        assert!(is_ip_or_localhost("[::1]"));
        assert!(!is_ip_or_localhost("example.com"));
    }
}
