// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Inputs of the fixed vectors, shared by `tests/vectors.rs` and
//! `examples/render.rs`.

#![allow(dead_code, reason = "each user of this module needs a different part")]

use pr_sigil::Kind;

/// One vector input: kind, key, pixel size, and a short note.
pub struct Input {
    pub kind: Kind,
    pub key: Vec<u8>,
    pub size: u32,
    pub note: &'static str,
}

fn web(key: &str, size: u32, note: &'static str) -> Input {
    Input {
        kind: Kind::Web,
        key: key.as_bytes().to_vec(),
        size,
        note,
    }
}

/// The 20 sigil vectors (ADR 0405 explains the choice).
pub fn inputs() -> Vec<Input> {
    let long = format!("{}.example", "a".repeat(63));
    vec![
        web("example.com", 32, "plain domain"),
        web("github.com", 32, "plain domain"),
        web("wikipedia.org", 20, "compact list size"),
        web(
            "xn--bcher-kva.example",
            56,
            "IDN in A-label form (buecher with umlaut)",
        ),
        web("sparkasse.de", 32, "plain domain"),
        web("paypal.com", 32, "lookalike pair, part 1"),
        web("paypa1.com", 32, "lookalike pair, part 2"),
        web(
            "bbc.co.uk",
            96,
            "registrable domain under a multi-label suffix",
        ),
        web("192.168.0.1", 32, "IP address as given by the caller"),
        web("xn--80ak6aa92e.com", 32, "Cyrillic lookalike of apple.com"),
        web("x.io", 32, "very short domain"),
        web(&long, 32, "63-character label"),
        web("rehash7.example", 32, "rehashed once"),
        web("rehash18.example", 32, "rehashed twice"),
        web("rehash9.example", 56, "rehashed three or more times"),
        web("example.com", 512, "same sigil as vector 0, larger size"),
        Input {
            kind: Kind::App,
            key: b"com.example.app".to_vec(),
            size: 32,
            note: "app package name",
        },
        Input {
            kind: Kind::App,
            key: b"example.com".to_vec(),
            size: 32,
            note: "same key as vector 0, kind app",
        },
        Input {
            kind: Kind::Item,
            key: (0u8..16).collect(),
            size: 32,
            note: "item_id 00..0f, raw bytes",
        },
        Input {
            kind: Kind::Brand,
            key: b"passreach".to_vec(),
            size: 96,
            note: "the PassReach logo",
        },
    ]
}

/// Home seal vector seeds: dot styles 1, 2, 0, and a counting seed.
pub fn seeds() -> Vec<[u8; 32]> {
    let mut counting = [0u8; 32];
    for (i, b) in counting.iter_mut().enumerate() {
        *b = i as u8;
    }
    vec![[0u8; 32], [1u8; 32], [3u8; 32], counting]
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
