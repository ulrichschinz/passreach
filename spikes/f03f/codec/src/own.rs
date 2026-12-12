//! Backend 1: hand-written tokenizer and writer, no dependencies.

use crate::error::Error;
use crate::token::{Backend, Token, Tokenizer, Writer, head_len};
use alloc::vec::Vec;

/// Marker type for `Codec<Own>`.
pub struct Own;

impl Backend for Own {
    type Tok<'a> = OwnTok<'a>;
    type W = OwnWriter;
    const NAME: &'static str = "own";
}

pub struct OwnTok<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> OwnTok<'a> {
    /// Read `n` big-endian argument bytes that follow the initial byte.
    fn arg(&self, n: usize) -> Result<u64, Error> {
        let start = self.pos.checked_add(1).ok_or(Error::Truncated)?;
        let end = start.checked_add(n).ok_or(Error::Truncated)?;
        let bytes = self.input.get(start..end).ok_or(Error::Truncated)?;
        Ok(bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
    }
}

impl<'a> Tokenizer<'a> for OwnTok<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn pos(&self) -> usize {
        self.pos
    }

    fn next(&mut self) -> Result<Token<'a>, Error> {
        let ib = *self.input.get(self.pos).ok_or(Error::Truncated)?;
        let major = ib >> 5;
        let info = ib & 0x1f;
        if (28..=30).contains(&info) {
            return Err(Error::Malformed);
        }
        if major == 7 {
            let tok = match info {
                20 => Token::Bool(false),
                21 => Token::Bool(true),
                22 => Token::Null,
                25..=27 => return Err(Error::Float),
                31 => return Err(Error::Malformed),
                _ => return Err(Error::SimpleValue),
            };
            self.pos = self.pos.checked_add(1).ok_or(Error::Truncated)?;
            return Ok(tok);
        }
        if info == 31 {
            return Err(if (2..=5).contains(&major) {
                Error::IndefiniteLength
            } else {
                Error::Malformed
            });
        }
        let (arg, hl) = match info {
            24 => (self.arg(1)?, 2usize),
            25 => (self.arg(2)?, 3),
            26 => (self.arg(4)?, 5),
            27 => (self.arg(8)?, 9),
            _ => (u64::from(info), 1),
        };
        let after = self.pos.checked_add(hl).ok_or(Error::Truncated)?;
        let shortest = hl == head_len(arg);
        let (tok, end) = match major {
            2 | 3 => {
                let len = usize::try_from(arg).map_err(|_| Error::Truncated)?;
                let end = after.checked_add(len).ok_or(Error::Truncated)?;
                let body = self.input.get(after..end).ok_or(Error::Truncated)?;
                if !shortest {
                    return Err(Error::NonShortest);
                }
                if major == 2 {
                    (Token::Bytes(body), end)
                } else {
                    let s = core::str::from_utf8(body).map_err(|_| Error::InvalidUtf8)?;
                    (Token::Text(s), end)
                }
            }
            0 => (Token::Uint(arg), after),
            1 => (Token::Nint(arg), after),
            4 => (Token::Array(arg), after),
            5 => (Token::Map(arg), after),
            _ => (Token::Tag(arg), after),
        };
        if !shortest {
            return Err(Error::NonShortest);
        }
        self.pos = end;
        Ok(tok)
    }
}

#[derive(Default)]
pub struct OwnWriter(Vec<u8>);

impl OwnWriter {
    fn head(&mut self, major: u8, v: u64) {
        let m = major << 5;
        // Each arm is entered only when the value fits, so the casts cannot truncate.
        match v {
            0..=23 => self.0.push(m | v as u8),
            24..=0xff => self.0.extend_from_slice(&[m | 24, v as u8]),
            0x100..=0xffff => {
                self.0.push(m | 25);
                self.0.extend_from_slice(&(v as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                self.0.push(m | 26);
                self.0.extend_from_slice(&(v as u32).to_be_bytes());
            }
            _ => {
                self.0.push(m | 27);
                self.0.extend_from_slice(&v.to_be_bytes());
            }
        }
    }
}

impl Writer for OwnWriter {
    fn new() -> Self {
        Self(Vec::new())
    }
    fn uint(&mut self, v: u64) {
        self.head(0, v)
    }
    fn bytes(&mut self, v: &[u8]) {
        self.head(2, v.len() as u64);
        self.0.extend_from_slice(v)
    }
    fn text(&mut self, v: &str) {
        self.head(3, v.len() as u64);
        self.0.extend_from_slice(v.as_bytes())
    }
    fn array(&mut self, n: u64) {
        self.head(4, n)
    }
    fn map(&mut self, n: u64) {
        self.head(5, n)
    }
    fn bool(&mut self, v: bool) {
        self.0.push(if v { 0xf5 } else { 0xf4 })
    }
    fn null(&mut self) {
        self.0.push(0xf6)
    }
    fn raw(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v)
    }
    fn finish(self) -> Vec<u8> {
        self.0
    }
}
