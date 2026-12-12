//! Backend 3: `ciborium-ll` `Decoder` / `Encoder`.
//!
//! ciborium-ll reads from a `Read` and copies string bodies, and its `Header`
//! drops the encoded width. The adapter therefore pulls one header at a time
//! from a sub-slice, checks shortest form through the offset, and borrows
//! string bodies from the input slice itself.

use crate::error::Error;
use crate::token::{Backend, Token, Tokenizer, Writer, head_len};
use alloc::vec::Vec;
use ciborium_ll::{Decoder, Encoder, Header, simple};

/// Marker type for `Codec<Cib>`.
pub struct Cib;

impl Backend for Cib {
    type Tok<'a> = CibTok<'a>;
    type W = CibWriter;
    const NAME: &'static str = "ciborium-ll";
}

pub struct CibTok<'a> {
    input: &'a [u8],
    pos: usize,
}

fn shortest(hl: usize, arg: u64) -> Result<(), Error> {
    if hl == head_len(arg) {
        Ok(())
    } else {
        Err(Error::NonShortest)
    }
}

impl<'a> CibTok<'a> {
    fn body(&self, after: usize, len: usize) -> Result<&'a [u8], Error> {
        let end = after.checked_add(len).ok_or(Error::Truncated)?;
        self.input.get(after..end).ok_or(Error::Truncated)
    }
}

impl<'a> Tokenizer<'a> for CibTok<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn pos(&self) -> usize {
        self.pos
    }

    fn next(&mut self) -> Result<Token<'a>, Error> {
        let rest = self.input.get(self.pos..).ok_or(Error::Truncated)?;
        let mut d = Decoder::from(rest);
        let header = d.pull().map_err(|e| match e {
            ciborium_ll::Error::Io(_) => Error::Truncated,
            ciborium_ll::Error::Syntax(_) => Error::Malformed,
        })?;
        let hl = d.offset();
        let after = self.pos.checked_add(hl).ok_or(Error::Truncated)?;
        let (tok, end) = match header {
            Header::Positive(v) => (Token::Uint(v), after),
            Header::Negative(v) => (Token::Nint(v), after),
            Header::Tag(v) => (Token::Tag(v), after),
            Header::Array(Some(n)) => (Token::Array(n as u64), after),
            Header::Map(Some(n)) => (Token::Map(n as u64), after),
            Header::Bytes(Some(n)) => {
                let b = self.body(after, n)?;
                (Token::Bytes(b), after.saturating_add(n))
            }
            Header::Text(Some(n)) => {
                let b = self.body(after, n)?;
                let s = core::str::from_utf8(b).map_err(|_| Error::InvalidUtf8)?;
                (Token::Text(s), after.saturating_add(n))
            }
            Header::Bytes(None) | Header::Text(None) | Header::Array(None) | Header::Map(None) => {
                return Err(Error::IndefiniteLength);
            }
            Header::Float(_) => return Err(Error::Float),
            Header::Break => return Err(Error::Malformed),
            // `0xf8 xx` also arrives as `Simple`; only the one-byte forms are accepted.
            Header::Simple(simple::FALSE) if hl == 1 => (Token::Bool(false), after),
            Header::Simple(simple::TRUE) if hl == 1 => (Token::Bool(true), after),
            Header::Simple(simple::NULL) if hl == 1 => (Token::Null, after),
            Header::Simple(_) => return Err(Error::SimpleValue),
        };
        let arg = match tok {
            Token::Uint(v) | Token::Nint(v) | Token::Tag(v) | Token::Array(v) | Token::Map(v) => v,
            Token::Bytes(b) => b.len() as u64,
            Token::Text(s) => s.len() as u64,
            Token::Bool(_) | Token::Null => 0,
        };
        shortest(hl, arg)?;
        self.pos = end;
        Ok(tok)
    }
}

/// ciborium-ll's `Encoder` cannot give its writer back, so one is created per call.
pub struct CibWriter(Vec<u8>);

impl CibWriter {
    fn enc(&mut self) -> Encoder<&mut Vec<u8>> {
        Encoder::from(&mut self.0)
    }
    fn push(&mut self, h: Header) {
        // Writing to a Vec cannot fail (`Infallible`).
        let _ = self.enc().push(h);
    }
}

impl Writer for CibWriter {
    fn new() -> Self {
        Self(Vec::new())
    }
    fn uint(&mut self, v: u64) {
        self.push(Header::Positive(v))
    }
    fn bytes(&mut self, v: &[u8]) {
        let _ = self.enc().bytes(v, None);
    }
    fn text(&mut self, v: &str) {
        let _ = self.enc().text(v, None);
    }
    fn array(&mut self, n: u64) {
        // usize is at least 32 bit on all targets; lengths come from in-memory collections.
        self.push(Header::Array(Some(n as usize)))
    }
    fn map(&mut self, n: u64) {
        self.push(Header::Map(Some(n as usize)))
    }
    fn bool(&mut self, v: bool) {
        self.push(Header::Simple(if v { simple::TRUE } else { simple::FALSE }))
    }
    fn null(&mut self) {
        self.push(Header::Simple(simple::NULL))
    }
    fn raw(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v)
    }
    fn finish(self) -> Vec<u8> {
        self.0
    }
}
