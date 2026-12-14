// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The Account Secret Key and its text form (`spec/protocol.md` §4.5, §9.3).
//!
//! Text: the 256 key bits followed by 4 check bits
//! `H("passreach/v1/kit-check" ‖ 0x00 ‖ ASK)[0] >> 4`, as 52 characters of
//! upper-case RFC 4648 Base32 without padding, printed as 13 groups of 4
//! separated by `-`.

use alloc::string::String;
use alloc::vec::Vec;

use pr_crypto::{labelled_hash, labels};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::TextError;

/// The RFC 4648 Base32 alphabet.
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Number of Base32 characters of the ASK text (260 bits).
pub const ASK_TEXT_CHARS: usize = 52;

fn b32_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'2'..=b'7' => Some(c - b'2' + 26),
        _ => None,
    }
}

/// Canonical unpadded upper-case Base32 of `bytes` (unused trailing bits
/// zero).
#[must_use]
pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut acc: u16 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        acc = (acc << 8) | u16::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[usize::from((acc >> bits) & 31)]));
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[usize::from((acc << (5 - bits)) & 31)]));
    }
    out
}

/// Decode canonical unpadded upper-case Base32 of exactly `N` bytes.
///
/// # Errors
/// [`TextError::Length`], [`TextError::Character`],
/// [`TextError::NonCanonical`] (unused trailing bits not zero).
pub fn base32_decode<const N: usize>(text: &str) -> Result<[u8; N], TextError> {
    let mut out = [0u8; N];
    let bits = decode_bits(text.as_bytes(), (N * 8).div_ceil(5), &mut out)?;
    if bits != 0 {
        return Err(TextError::NonCanonical);
    }
    Ok(out)
}

/// Decode `want` Base32 characters into `out`; returns the leftover bits
/// (the value of the bits beyond `out`).
fn decode_bits(text: &[u8], want: usize, out: &mut [u8]) -> Result<u32, TextError> {
    if text.len() != want {
        return Err(TextError::Length);
    }
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut i = 0;
    for &c in text {
        let v = b32_value(c).ok_or(TextError::Character)?;
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 && i < out.len() {
            bits -= 8;
            if let Some(slot) = out.get_mut(i) {
                *slot = ((acc >> bits) & 0xff) as u8;
            }
            i += 1;
            acc &= (1 << bits) - 1;
        }
    }
    Ok(acc & ((1 << bits) - 1))
}

/// The Account Secret Key: 32 random bytes, second factor of the password
/// KDF, never sent to the server. Not `Clone`; wiped on drop; `Debug`
/// hides it.
pub struct AccountSecretKey(Zeroizing<[u8; 32]>);

impl AccountSecretKey {
    /// A fresh key from the CSPRNG.
    ///
    /// # Errors
    /// [`pr_crypto::Error::Rng`].
    pub fn generate() -> Result<Self, pr_crypto::Error> {
        let mut b = Zeroizing::new([0u8; 32]);
        pr_crypto::random_bytes(&mut b[..])?;
        Ok(Self(b))
    }

    /// A key from its bytes (secure slot, key envelope, grant).
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// The key bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time comparison.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&*other.0))
    }

    /// The 4 check bits.
    fn check_bits(&self) -> u8 {
        labelled_hash(labels::KIT_CHECK, &self.0[..])[0] >> 4
    }

    /// The 52 Base32 characters without separators (kit link parameter
    /// `k`).
    #[must_use]
    pub fn to_compact(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new([0u8; 33]);
        raw[..32].copy_from_slice(&self.0[..]);
        raw[32] = self.check_bits() << 4;
        let mut s = Zeroizing::new(base32_encode(&raw[..]));
        // 33 bytes give 53 characters; the last carries only zero bits.
        s.truncate(ASK_TEXT_CHARS);
        s
    }

    /// The printed form: 13 groups of 4 characters separated by `-`.
    #[must_use]
    pub fn to_text(&self) -> Zeroizing<String> {
        let compact = self.to_compact();
        let mut out = Zeroizing::new(String::with_capacity(ASK_TEXT_CHARS + 12));
        for (i, c) in compact.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }

    /// Parse the 52 characters without separators (strict: upper case,
    /// check bits).
    ///
    /// # Errors
    /// [`TextError`].
    pub fn from_compact(text: &str) -> Result<Self, TextError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        let check = decode_bits(text.as_bytes(), ASK_TEXT_CHARS, &mut raw[..])?;
        let key = Self(raw);
        if u32::from(key.check_bits()) != check {
            return Err(TextError::Checksum);
        }
        Ok(key)
    }

    /// Parse the printed form exactly as `spec/protocol.md` §9.3 writes it:
    /// 13 groups of 4 upper-case characters separated by `-`.
    ///
    /// # Errors
    /// [`TextError`].
    pub fn from_text(text: &str) -> Result<Self, TextError> {
        let groups: Vec<&str> = text.split('-').collect();
        if groups.len() != 13 || groups.iter().any(|g| g.len() != 4) {
            return Err(TextError::Length);
        }
        let compact: Zeroizing<String> = Zeroizing::new(groups.concat());
        Self::from_compact(&compact)
    }

    /// Parse what a person typed (ADR 0665): spaces and `-` anywhere are
    /// ignored and lower case is accepted; the 52 characters and the check
    /// bits are still required, so a typo is caught.
    ///
    /// # Errors
    /// [`TextError`].
    pub fn from_typed(text: &str) -> Result<Self, TextError> {
        let compact: Zeroizing<String> = Zeroizing::new(
            text.chars()
                .filter(|c| *c != '-' && !c.is_whitespace())
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );
        Self::from_compact(&compact)
    }
}

impl core::fmt::Debug for AccountSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AccountSecretKey(..)")
    }
}
