// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Reference functions for the pr-totp fuzz target, written from RFC 3986
//! and RFC 4648, not from `pr-totp`.

#![forbid(unsafe_code)]

/// Percent-encodes everything but unreserved characters.
#[must_use]
pub fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Whether every `%` starts an escape of two hex digits (RFC 3986 §2.1).
#[must_use]
pub fn escapes_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.iter().enumerate().all(|(i, &c)| {
        c != b'%'
            || b.get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    })
}

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding.
#[must_use]
pub fn base32(bytes: &[u8]) -> String {
    let bits: Vec<u8> = bytes
        .iter()
        .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1))
        .collect();
    bits.chunks(5)
        .map(|c| {
            let v = (0..5).fold(0u8, |v, i| (v << 1) | c.get(i).copied().unwrap_or(0));
            char::from(ALPHABET[usize::from(v)])
        })
        .collect()
}

/// Decodes base32 bit by bit: case-insensitive; spaces, dashes and `=` are
/// skipped, left-over bits dropped. `None` for any other character or an
/// empty result.
#[must_use]
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut bits = Vec::new();
    for c in s.bytes().filter(|c| !b" -=".contains(c)) {
        let v = ALPHABET.iter().position(|&a| a == c.to_ascii_uppercase())?;
        bits.extend((0..5).rev().map(|i| (v >> i) & 1));
    }
    let out: Vec<u8> = bits
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| c.iter().fold(0u8, |v, &b| (v << 1) | u8::from(b == 1)))
        .collect();
    (!out.is_empty()).then_some(out)
}
