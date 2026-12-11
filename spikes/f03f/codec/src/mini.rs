//! Backend 2: `minicbor` low-level `Decoder` / `Encoder`.
//!
//! minicbor accepts non-shortest arguments and does not report the width it
//! read, so shortest form is checked through the position delta. Indefinite
//! lengths, floats and reserved bytes are visible through `datatype()`.

use crate::error::Error;
use crate::token::{head_len, Backend, Token, Tokenizer, Writer};
use alloc::vec::Vec;
use minicbor::data::Type;
use minicbor::{Decoder, Encoder};

/// Marker type for `Codec<Mini>`.
pub struct Mini;

impl Backend for Mini {
    type Tok<'a> = MiniTok<'a>;
    type W = MiniWriter;
    const NAME: &'static str = "minicbor";
}

pub struct MiniTok<'a> {
    d: Decoder<'a>,
}

fn eof(_: minicbor::decode::Error) -> Error {
    // After `datatype()` succeeded, the typed read can only fail by running out of input.
    Error::Truncated
}

fn shortest(consumed: usize, arg: u64) -> Result<(), Error> {
    if consumed == head_len(arg) {
        Ok(())
    } else {
        Err(Error::NonShortest)
    }
}

impl<'a> Tokenizer<'a> for MiniTok<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            d: Decoder::new(input),
        }
    }

    fn pos(&self) -> usize {
        self.d.position()
    }

    fn next(&mut self) -> Result<Token<'a>, Error> {
        let d = &mut self.d;
        let p = d.position();
        let ty = d.datatype().map_err(eof)?;
        let used = |d: &Decoder<'_>| d.position().saturating_sub(p);
        match ty {
            Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
                let v = d.u64().map_err(eof)?;
                shortest(used(d), v)?;
                Ok(Token::Uint(v))
            }
            Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => {
                let i = i128::from(d.int().map_err(eof)?);
                // i = -1 - n  →  n = -1 - i, always within u64 for a CBOR negative integer.
                let n = u64::try_from((-1i128).saturating_sub(i)).map_err(|_| Error::Malformed)?;
                shortest(used(d), n)?;
                Ok(Token::Nint(n))
            }
            Type::Bytes => {
                let b = d.bytes().map_err(eof)?;
                shortest(used(d).saturating_sub(b.len()), b.len() as u64)?;
                Ok(Token::Bytes(b))
            }
            Type::String => {
                let s = d.str().map_err(|e| {
                    if e.is_end_of_input() {
                        Error::Truncated
                    } else {
                        Error::InvalidUtf8
                    }
                })?;
                shortest(used(d).saturating_sub(s.len()), s.len() as u64)?;
                Ok(Token::Text(s))
            }
            Type::Array => {
                let n = d.array().map_err(eof)?.ok_or(Error::IndefiniteLength)?;
                shortest(used(d), n)?;
                Ok(Token::Array(n))
            }
            Type::Map => {
                let n = d.map().map_err(eof)?.ok_or(Error::IndefiniteLength)?;
                shortest(used(d), n)?;
                Ok(Token::Map(n))
            }
            Type::Tag => {
                let t = u64::from(d.tag().map_err(eof)?);
                shortest(used(d), t)?;
                Ok(Token::Tag(t))
            }
            Type::Bool => Ok(Token::Bool(d.bool().map_err(eof)?)),
            Type::Null => {
                d.null().map_err(eof)?;
                Ok(Token::Null)
            }
            Type::Undefined | Type::Simple => Err(Error::SimpleValue),
            Type::F16 | Type::F32 | Type::F64 => Err(Error::Float),
            Type::BytesIndef | Type::StringIndef | Type::ArrayIndef | Type::MapIndef => {
                Err(Error::IndefiniteLength)
            }
            _ => Err(Error::Malformed),
        }
    }
}

pub struct MiniWriter(Encoder<Vec<u8>>);

impl Writer for MiniWriter {
    fn new() -> Self {
        Self(Encoder::new(Vec::new()))
    }
    // Writing to a Vec cannot fail (`Infallible`), so results are dropped.
    fn uint(&mut self, v: u64) {
        let _ = self.0.u64(v);
    }
    fn bytes(&mut self, v: &[u8]) {
        let _ = self.0.bytes(v);
    }
    fn text(&mut self, v: &str) {
        let _ = self.0.str(v);
    }
    fn array(&mut self, n: u64) {
        let _ = self.0.array(n);
    }
    fn map(&mut self, n: u64) {
        let _ = self.0.map(n);
    }
    fn bool(&mut self, v: bool) {
        let _ = self.0.bool(v);
    }
    fn null(&mut self) {
        let _ = self.0.null();
    }
    fn raw(&mut self, v: &[u8]) {
        self.0.writer_mut().extend_from_slice(v)
    }
    fn finish(self) -> Vec<u8> {
        self.0.into_writer()
    }
}
