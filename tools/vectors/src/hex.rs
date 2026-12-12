// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Lowercase hexadecimal, the only byte encoding in vector files.

use alloc::string::String;
use alloc::vec::Vec;

/// Decodes lowercase hex of even length. Uppercase is refused so that every
/// byte string has exactly one spelling in vector files.
///
/// # Errors
/// A message naming the problem.
pub fn decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err(String::from("hex of odd length"));
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(String::from("hex must be lowercase 0-9a-f")),
    };
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[h, l]| Ok((nibble(*h)? << 4) | nibble(*l)?))
        .collect()
}

/// Encodes bytes as lowercase hex.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0xf)]));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};

    #[test]
    fn round_trip_and_refusals() {
        assert_eq!(decode("00ff10").unwrap(), [0, 255, 16]);
        assert_eq!(encode(&[0, 255, 16]), "00ff10");
        assert_eq!(decode("").unwrap(), [] as [u8; 0]);
        assert_eq!(decode("0").unwrap_err(), "hex of odd length");
        assert_eq!(decode("FF").unwrap_err(), "hex must be lowercase 0-9a-f");
        assert_eq!(decode("0g").unwrap_err(), "hex must be lowercase 0-9a-f");
    }
}
