//! The whole interface a backend has to provide.

use crate::error::Error;
use alloc::vec::Vec;

/// One CBOR data item head (strings come with their body).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token<'a> {
    Uint(u64),
    /// Negative integer `-1 - n`.
    Nint(u64),
    Bytes(&'a [u8]),
    Text(&'a str),
    /// Definite-length array head with element count.
    Array(u64),
    /// Definite-length map head with pair count.
    Map(u64),
    Tag(u64),
    Bool(bool),
    Null,
}

/// Pull tokenizer over a complete input slice.
///
/// Contract for `next`: reject truncated input, non-shortest arguments,
/// indefinite lengths, floats, simple values other than false/true/null,
/// reserved encodings, strings longer than the rest of the input and invalid
/// UTF-8. It must never allocate proportionally to a length claim and never
/// panic. Everything else (tags, key order, schema) is done by the caller.
pub trait Tokenizer<'a>: Sized {
    fn new(input: &'a [u8]) -> Self;
    /// Offset of the next unread byte.
    fn pos(&self) -> usize;
    fn next(&mut self) -> Result<Token<'a>, Error>;
}

/// Deterministic encoder: always shortest form, definite lengths.
pub trait Writer: Sized {
    fn new() -> Self;
    fn uint(&mut self, v: u64);
    fn bytes(&mut self, v: &[u8]);
    fn text(&mut self, v: &str);
    fn array(&mut self, n: u64);
    fn map(&mut self, n: u64);
    fn bool(&mut self, v: bool);
    fn null(&mut self);
    /// Append an already encoded, validated item.
    fn raw(&mut self, v: &[u8]);
    fn finish(self) -> Vec<u8>;
}

/// A tokenizer/writer pair.
pub trait Backend {
    type Tok<'a>: Tokenizer<'a>;
    type W: Writer;
    const NAME: &'static str;
}

/// Encoded size of a head with argument `v` in shortest form.
pub fn head_len(v: u64) -> usize {
    match v {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}
