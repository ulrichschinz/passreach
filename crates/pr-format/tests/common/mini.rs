// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A second, independent profile validator built on `minicbor`'s low-level
//! `Decoder` (ADR 0306: minicbor is the differential oracle). It shares no
//! code with `pr-format`: tokens come from minicbor, shortest form is
//! recovered from the position delta (minicbor does not report it), and the
//! walker below re-implements key order, key kinds, tag 24, depth and the
//! id-map limit from `spec/protocol.md` §2.1. Used by the property tests and
//! by the `differential` fuzz target.

use minicbor::Decoder;
use minicbor::data::Type;

const MAX_DEPTH: u32 = 32;
const MAX_ID_ENTRIES: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok<'a> {
    Uint(u64),
    Nint,
    Bytes(&'a [u8]),
    Text,
    Array(u64),
    Map(u64),
    Tag(u64),
    Simple,
}

fn head_len(v: u64) -> usize {
    match v {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn shortest(consumed: usize, arg: u64) -> Option<()> {
    (consumed == head_len(arg)).then_some(())
}

fn next<'a>(d: &mut Decoder<'a>) -> Option<Tok<'a>> {
    let p = d.position();
    let ty = d.datatype().ok()?;
    let used = |d: &Decoder<'_>| d.position().saturating_sub(p);
    match ty {
        Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
            let v = d.u64().ok()?;
            shortest(used(d), v)?;
            Some(Tok::Uint(v))
        }
        Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => {
            let i = i128::from(d.int().ok()?);
            let n = u64::try_from(-1 - i).ok()?;
            shortest(used(d), n)?;
            Some(Tok::Nint)
        }
        Type::Bytes => {
            let b = d.bytes().ok()?;
            shortest(used(d) - b.len(), b.len() as u64)?;
            Some(Tok::Bytes(b))
        }
        Type::String => {
            let s = d.str().ok()?;
            shortest(used(d) - s.len(), s.len() as u64)?;
            Some(Tok::Text)
        }
        Type::Array => {
            let n = d.array().ok()??;
            shortest(used(d), n)?;
            Some(Tok::Array(n))
        }
        Type::Map => {
            let n = d.map().ok()??;
            shortest(used(d), n)?;
            Some(Tok::Map(n))
        }
        Type::Tag => {
            let t = u64::from(d.tag().ok()?);
            shortest(used(d), t)?;
            Some(Tok::Tag(t))
        }
        Type::Bool => {
            d.bool().ok()?;
            Some(Tok::Simple)
        }
        Type::Null => {
            d.null().ok()?;
            Some(Tok::Simple)
        }
        _ => None,
    }
}

fn item(input: &[u8], d: &mut Decoder<'_>, depth: u32) -> Option<()> {
    if depth > MAX_DEPTH {
        return None;
    }
    match next(d)? {
        Tok::Uint(_) | Tok::Nint | Tok::Bytes(_) | Tok::Text | Tok::Simple => Some(()),
        Tok::Array(n) => {
            if n > (input.len() - d.position()) as u64 {
                return None;
            }
            for _ in 0..n {
                item(input, d, depth + 1)?;
            }
            Some(())
        }
        Tok::Map(n) => {
            if n > ((input.len() - d.position()) / 2) as u64 {
                return None;
            }
            let mut prev: Option<&[u8]> = None;
            let mut ids: Option<bool> = None;
            for _ in 0..n {
                if depth + 1 > MAX_DEPTH {
                    return None;
                }
                let start = d.position();
                let is_id = match next(d)? {
                    Tok::Uint(_) => false,
                    Tok::Bytes(b) if b.len() == 16 => true,
                    _ => return None,
                };
                if *ids.get_or_insert(is_id) != is_id || (is_id && n > MAX_ID_ENTRIES) {
                    return None;
                }
                let key = &input[start..d.position()];
                if prev.is_some_and(|p| p >= key) {
                    return None;
                }
                prev = Some(key);
                item(input, d, depth + 1)?;
            }
            Some(())
        }
        Tok::Tag(24) => {
            let Tok::Bytes(content) = next(d)? else {
                return None;
            };
            let mut sub = Decoder::new(content);
            item(content, &mut sub, depth + 1)?;
            (sub.position() == content.len()).then_some(())
        }
        Tok::Tag(_) => None,
    }
}

/// `true` if `input` is exactly one item of the profile.
pub fn valid(input: &[u8]) -> bool {
    let mut d = Decoder::new(input);
    item(input, &mut d, 1).is_some() && d.position() == input.len()
}
