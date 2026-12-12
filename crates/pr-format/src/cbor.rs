// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The deterministic CBOR profile of `spec/protocol.md` §2.1: a pull
//! tokenizer over a complete slice, the profile walker that validates one item
//! of any shape, and the canonical writer.
//!
//! Three layers keep strictness reviewable (ADR 0306):
//!
//! 1. [`Reader::next`] reads one head (strings with their body) and rejects
//!    truncation, non-shortest arguments, indefinite lengths, floats, simple
//!    values other than `false`/`true`/`null`, reserved bytes, every tag but
//!    24, array or map counts the rest of the input cannot hold, and invalid
//!    UTF-8. It never allocates.
//! 2. [`Reader::walk`] validates one complete item: key order and kinds,
//!    tag-24 content, the depth convention and the id-map limit.
//! 3. The schema layer (`crate::codec` and the structure modules) reads typed
//!    values from input that has already passed the walker.

use crate::error::{DecodeError, Rule};
use crate::limits::{MAX_DEPTH, MAX_ID_MAP_ENTRIES};
use alloc::vec::Vec;
use core::cmp::Ordering;

/// One CBOR data item head; strings come with their body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Token<'a> {
    /// Unsigned integer.
    Uint(u64),
    /// Negative integer `-1 - n`.
    Nint(u64),
    /// Byte string.
    Bytes(&'a [u8]),
    /// Text string (valid UTF-8).
    Text(&'a str),
    /// Definite-length array head with its element count.
    Array(u64),
    /// Definite-length map head with its pair count.
    Map(u64),
    /// Tag 24 (every other tag is rejected by the tokenizer).
    Tag24,
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
}

/// Encoded size of a head with argument `v` in shortest form.
const fn head_len(v: u64) -> usize {
    match v {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// A map key as the schema layer sees it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Key<'a> {
    /// Unsigned integer key.
    Uint(u64),
    /// 16-byte id key.
    Id(&'a [u8]),
}

/// Pull reader over one complete input slice.
///
/// The typed helpers (`uint`, `bytes`, `map`, …) are only used on input that
/// has passed [`Reader::walk`] as a whole, so they need not repeat the profile
/// checks of the walker (key order, depth, tag content); the tokenizer checks
/// run on every token anyway.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// A reader at the start of `input`.
    pub(crate) const fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    /// Big-endian argument of `n` bytes after the initial byte.
    fn arg(&self, n: usize) -> Result<u64, DecodeError> {
        let start = self.pos.checked_add(1).ok_or(DecodeError::Truncated)?;
        let end = start.checked_add(n).ok_or(DecodeError::Truncated)?;
        let bytes = self.input.get(start..end).ok_or(DecodeError::Truncated)?;
        Ok(bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
    }

    /// Read one token (profile layer 1).
    pub(crate) fn next(&mut self) -> Result<Token<'a>, DecodeError> {
        let ib = *self.input.get(self.pos).ok_or(DecodeError::Truncated)?;
        let major = ib >> 5;
        let info = ib & 0x1f;
        if (28..=30).contains(&info) {
            return Err(DecodeError::Malformed);
        }
        if major == 7 {
            let tok = match info {
                20 => Token::Bool(false),
                21 => Token::Bool(true),
                22 => Token::Null,
                25..=27 => return Err(DecodeError::Float),
                31 => return Err(DecodeError::Malformed),
                _ => return Err(DecodeError::SimpleValue),
            };
            self.pos = self.pos.saturating_add(1);
            return Ok(tok);
        }
        if info == 31 {
            return Err(if (2..=5).contains(&major) {
                DecodeError::IndefiniteLength
            } else {
                DecodeError::Malformed
            });
        }
        let (arg, hl) = match info {
            24 => (self.arg(1)?, 2usize),
            25 => (self.arg(2)?, 3),
            26 => (self.arg(4)?, 5),
            27 => (self.arg(8)?, 9),
            _ => (u64::from(info), 1),
        };
        if hl != head_len(arg) {
            return Err(DecodeError::NonShortest);
        }
        let after = self.pos.saturating_add(hl);
        let rest = self.input.len().saturating_sub(after);
        let (tok, end) = match major {
            0 => (Token::Uint(arg), after),
            1 => (Token::Nint(arg), after),
            2 | 3 => {
                let len = usize::try_from(arg).map_err(|_| DecodeError::Truncated)?;
                if len > rest {
                    return Err(DecodeError::Truncated);
                }
                let end = after.saturating_add(len);
                let body = self.input.get(after..end).ok_or(DecodeError::Truncated)?;
                if major == 2 {
                    (Token::Bytes(body), end)
                } else {
                    let s = core::str::from_utf8(body).map_err(|_| DecodeError::InvalidUtf8)?;
                    (Token::Text(s), end)
                }
            }
            // Every element needs at least one byte, every pair two: a larger
            // claim can never be met, so it is rejected before anything is
            // allocated or looped over.
            4 if arg > rest as u64 => return Err(DecodeError::LengthExceeded),
            4 => (Token::Array(arg), after),
            5 if arg > (rest / 2) as u64 => return Err(DecodeError::LengthExceeded),
            5 => (Token::Map(arg), after),
            _ if arg == 24 => (Token::Tag24, after),
            _ => return Err(DecodeError::ForbiddenTag),
        };
        self.pos = end;
        Ok(tok)
    }

    /// The next token without consuming it.
    pub(crate) fn peek(&self) -> Result<Token<'a>, DecodeError> {
        self.clone().next()
    }

    /// Fails with `TrailingBytes` unless the whole input was read.
    pub(crate) fn end(&self) -> Result<(), DecodeError> {
        if self.pos == self.input.len() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }

    /// Read a map key: an unsigned integer or a 16-byte byte string. Returns
    /// the key and its encoding.
    fn any_key(&mut self) -> Result<(Key<'a>, &'a [u8]), DecodeError> {
        let start = self.pos;
        let key = match self.next()? {
            Token::Uint(k) => Key::Uint(k),
            Token::Bytes(b) if b.len() == 16 => Key::Id(b),
            _ => return Err(DecodeError::KeyType),
        };
        let enc = self
            .input
            .get(start..self.pos)
            .ok_or(DecodeError::Truncated)?;
        Ok((key, enc))
    }

    /// Validate one item of any shape at nesting `depth` (profile layer 2,
    /// `protocol.md` §2.1 rule 8: the top level is depth 1, every array
    /// element and map key and value adds 1, tag 24 counts one level).
    /// Recursion is bounded by `MAX_DEPTH`.
    pub(crate) fn walk(&mut self, depth: u32) -> Result<(), DecodeError> {
        if depth > MAX_DEPTH {
            return Err(DecodeError::DepthExceeded);
        }
        let inner = depth.saturating_add(1);
        match self.next()? {
            Token::Uint(_)
            | Token::Nint(_)
            | Token::Bytes(_)
            | Token::Text(_)
            | Token::Bool(_)
            | Token::Null => Ok(()),
            Token::Array(n) => {
                for _ in 0..n {
                    self.walk(inner)?;
                }
                Ok(())
            }
            Token::Map(n) => {
                let mut prev: Option<&[u8]> = None;
                let mut id_keys = None;
                for _ in 0..n {
                    if inner > MAX_DEPTH {
                        return Err(DecodeError::DepthExceeded);
                    }
                    let (key, enc) = self.any_key()?;
                    let is_id = matches!(key, Key::Id(_));
                    // All keys unsigned integers, or all 16-byte ids; never mixed.
                    if *id_keys.get_or_insert(is_id) != is_id {
                        return Err(DecodeError::KeyType);
                    }
                    if is_id && n > MAX_ID_MAP_ENTRIES {
                        return Err(DecodeError::Rule(Rule::IdMapLimit));
                    }
                    if let Some(p) = prev {
                        match p.cmp(enc) {
                            Ordering::Less => {}
                            Ordering::Equal => return Err(DecodeError::DuplicateKey),
                            Ordering::Greater => return Err(DecodeError::KeyOrder),
                        }
                    }
                    prev = Some(enc);
                    self.walk(inner)?;
                }
                Ok(())
            }
            // The tag and its byte string sit at `depth`, the embedded item at
            // `depth + 1`; the content must be exactly one item.
            Token::Tag24 => {
                let content = match self.next() {
                    Ok(Token::Bytes(b)) => b,
                    Ok(_) | Err(DecodeError::Truncated) => {
                        return Err(DecodeError::EmbeddedNotBytes);
                    }
                    Err(e) => return Err(e),
                };
                let mut sub = Reader::new(content);
                sub.walk(inner)?;
                sub.end()
            }
        }
    }

    /// Validate one item and return its encoded bytes. The depth is counted
    /// from this item; the absolute depth was checked when the whole input
    /// was walked.
    pub(crate) fn raw(&mut self) -> Result<&'a [u8], DecodeError> {
        let start = self.pos;
        self.walk(1)?;
        self.input
            .get(start..self.pos)
            .ok_or(DecodeError::Truncated)
    }

    // ------------------------------------------------- typed helpers --

    /// An unsigned integer.
    pub(crate) fn uint(&mut self) -> Result<u64, DecodeError> {
        match self.next()? {
            Token::Uint(v) => Ok(v),
            _ => Err(DecodeError::WrongType),
        }
    }

    /// A byte string.
    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        match self.next()? {
            Token::Bytes(b) => Ok(b),
            _ => Err(DecodeError::WrongType),
        }
    }

    /// A text string.
    pub(crate) fn text(&mut self) -> Result<&'a str, DecodeError> {
        match self.next()? {
            Token::Text(s) => Ok(s),
            _ => Err(DecodeError::WrongType),
        }
    }

    /// An array head; returns the element count.
    pub(crate) fn array(&mut self) -> Result<u64, DecodeError> {
        match self.next()? {
            Token::Array(n) => Ok(n),
            _ => Err(DecodeError::WrongType),
        }
    }

    /// An array head with exactly `n` elements.
    pub(crate) fn array_exact(&mut self, n: u64) -> Result<(), DecodeError> {
        if self.array()? == n {
            Ok(())
        } else {
            Err(DecodeError::WrongLength)
        }
    }

    /// A map head; returns the pair count.
    pub(crate) fn map(&mut self) -> Result<u64, DecodeError> {
        match self.next()? {
            Token::Map(n) => Ok(n),
            _ => Err(DecodeError::WrongType),
        }
    }

    /// The key of an integer-keyed map, with its encoding.
    pub(crate) fn ukey(&mut self) -> Result<u64, DecodeError> {
        match self.any_key()? {
            (Key::Uint(k), _) => Ok(k),
            (Key::Id(_), _) => Err(DecodeError::WrongKeyType),
        }
    }

    /// The key of an id-keyed map.
    pub(crate) fn id_key(&mut self) -> Result<[u8; 16], DecodeError> {
        match self.any_key()? {
            (Key::Id(id), _) => <[u8; 16]>::try_from(id).map_err(|_| DecodeError::KeyType),
            (Key::Uint(_), _) => Err(DecodeError::WrongKeyType),
        }
    }

    /// `true` and consumes the token if the next item is `null`.
    pub(crate) fn null(&mut self) -> Result<bool, DecodeError> {
        if self.peek()? == Token::Null {
            self.pos = self.pos.saturating_add(1);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// `#6.24(bstr)`: returns the embedded bytes.
    pub(crate) fn embedded(&mut self) -> Result<&'a [u8], DecodeError> {
        match self.next()? {
            Token::Tag24 => self.bytes(),
            _ => Err(DecodeError::WrongType),
        }
    }

    /// `[suite, struct_type]` at the start of an outer structure.
    pub(crate) fn header(&mut self, struct_type: &str) -> Result<(), DecodeError> {
        if self.uint()? != 0 {
            return Err(DecodeError::UnsupportedSuite);
        }
        if self.text()? != struct_type {
            return Err(DecodeError::WrongStructType);
        }
        Ok(())
    }
}

/// Check that `input` is exactly one item of the deterministic profile, of
/// any shape (`spec/protocol.md` §2.1, the reference decoder
/// `spec/tools/strict_cbor.py`). Includes the id-map limit of rule 5.
///
/// # Errors
/// The first profile rule the input breaks.
pub fn validate(input: &[u8]) -> Result<(), DecodeError> {
    let mut r = Reader::new(input);
    r.walk(1)?;
    r.end()
}

/// Canonical CBOR writer: shortest heads, definite lengths.
#[derive(Debug, Default)]
pub(crate) struct Writer(Vec<u8>);

impl Writer {
    /// An empty writer.
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }

    /// Head with major type `major` and argument `v` in shortest form.
    fn head(&mut self, major: u8, v: u64) {
        let m = major << 5;
        let be = v.to_be_bytes();
        let (info, tail): (u8, &[u8]) = match v {
            0..=23 => (be[7], &[]),
            24..=0xff => (24, &be[7..]),
            0x100..=0xffff => (25, &be[6..]),
            0x1_0000..=0xffff_ffff => (26, &be[4..]),
            _ => (27, &be[..]),
        };
        self.0.push(m | info);
        self.0.extend_from_slice(tail);
    }

    /// Unsigned integer.
    pub(crate) fn uint(&mut self, v: u64) {
        self.head(0, v);
    }

    /// Integer in the CBOR range (−2^64 … 2^64 − 1); callers only pass
    /// decoded values, others are clamped to the range.
    pub(crate) fn int(&mut self, v: i128) {
        if v >= 0 {
            self.head(0, u64::try_from(v).unwrap_or(u64::MAX));
        } else {
            let n = (-1i128).saturating_sub(v);
            self.head(1, u64::try_from(n).unwrap_or(u64::MAX));
        }
    }

    /// Byte string.
    pub(crate) fn bytes(&mut self, v: &[u8]) {
        self.head(2, v.len() as u64);
        self.0.extend_from_slice(v);
    }

    /// Text string.
    pub(crate) fn text(&mut self, v: &str) {
        self.head(3, v.len() as u64);
        self.0.extend_from_slice(v.as_bytes());
    }

    /// Array head.
    pub(crate) fn array(&mut self, n: usize) {
        self.head(4, n as u64);
    }

    /// Map head.
    pub(crate) fn map(&mut self, n: usize) {
        self.head(5, n as u64);
    }

    /// `#6.24(bstr)` around already encoded bytes.
    pub(crate) fn embedded(&mut self, content: &[u8]) {
        self.head(6, 24);
        self.bytes(content);
    }

    /// `false` / `true`.
    pub(crate) fn bool(&mut self, v: bool) {
        self.0.push(if v { 0xf5 } else { 0xf4 });
    }

    /// `null`.
    pub(crate) fn null(&mut self) {
        self.0.push(0xf6);
    }

    /// `[suite, struct_type]` of an outer structure (suite 0).
    pub(crate) fn header(&mut self, struct_type: &str) {
        self.uint(0);
        self.text(struct_type);
    }

    /// Append an already encoded item.
    pub(crate) fn raw(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }

    /// The bytes written.
    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}
