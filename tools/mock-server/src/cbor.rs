// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Minimal strict deterministic CBOR for the mock (ADR 0501).
//!
//! Implements exactly the profile of `spec/protocol.md` §2.1: shortest-form
//! integers and lengths, no indefinite lengths, no floats or simple values
//! other than `false`/`true`/`null`, only tag 24, map keys either all
//! unsigned integers or all 16-byte byte strings in ascending encoded order,
//! at most 1024 id keys, no trailing bytes, valid UTF-8, nesting depth ≤ 32.
//!
//! This module is a stopgap: `pr-format` (work package C-02) replaces it.

use std::fmt;

/// Maximum nesting depth (protocol.md §2.1 rule 8).
pub const MAX_DEPTH: usize = 32;
/// Maximum number of entries of a map keyed by ids (rule 5).
pub const MAX_ID_KEYS: usize = 1024;

/// A decoded CBOR data item of the PassReach profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// Unsigned integer (major type 0).
    Uint(u64),
    /// Negative integer `-1 - n` (major type 1), holding `n`.
    Nint(u64),
    /// Byte string.
    Bytes(Vec<u8>),
    /// UTF-8 text string.
    Text(String),
    /// Array.
    Array(Vec<Value>),
    /// Map, in encoded order.
    Map(Vec<(Value, Value)>),
    /// Tag 24: embedded CBOR. `bytes` are kept exactly as received; `inner`
    /// is their decoded value.
    Embedded {
        /// The embedded bytes, as received or as encoded.
        bytes: Vec<u8>,
        /// The decoded embedded item.
        inner: Box<Value>,
    },
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
}

/// Why a byte string is not valid CBOR of the profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid CBOR: {}", self.0)
    }
}

impl std::error::Error for DecodeError {}

/// Decodes exactly one item that fills `data` completely.
pub fn decode(data: &[u8]) -> Result<Value, DecodeError> {
    decode_at_depth(data, 1)
}

fn decode_at_depth(data: &[u8], depth: usize) -> Result<Value, DecodeError> {
    let mut d = Decoder { data, pos: 0 };
    let v = d.item(depth)?;
    if d.pos != data.len() {
        return Err(DecodeError("trailing bytes after the top-level item"));
    }
    Ok(v)
}

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn byte(&mut self) -> Result<u8, DecodeError> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or(DecodeError("unexpected end of input"))?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: u64) -> Result<&[u8], DecodeError> {
        let n = usize::try_from(n).map_err(|_| DecodeError("length too large"))?;
        let end = self
            .pos
            .checked_add(n)
            .ok_or(DecodeError("length too large"))?;
        let s = self
            .data
            .get(self.pos..end)
            .ok_or(DecodeError("unexpected end of input"))?;
        self.pos = end;
        Ok(s)
    }

    /// Reads the argument of an initial byte and enforces the shortest form.
    fn argument(&mut self, info: u8) -> Result<u64, DecodeError> {
        let (n, min) = match info {
            0..=23 => return Ok(u64::from(info)),
            24 => (1, 24),
            25 => (2, 0x100),
            26 => (4, 0x1_0000),
            27 => (8, 0x1_0000_0000),
            31 => return Err(DecodeError("indefinite length")),
            _ => return Err(DecodeError("reserved additional information")),
        };
        let mut v: u64 = 0;
        for b in self.take(n)? {
            v = (v << 8) | u64::from(*b);
        }
        if v < min {
            return Err(DecodeError("integer or length not in shortest form"));
        }
        Ok(v)
    }

    fn item(&mut self, depth: usize) -> Result<Value, DecodeError> {
        if depth > MAX_DEPTH {
            return Err(DecodeError("nesting depth above 32"));
        }
        let ib = self.byte()?;
        let major = ib >> 5;
        let info = ib & 0x1f;
        match major {
            0 => Ok(Value::Uint(self.argument(info)?)),
            1 => Ok(Value::Nint(self.argument(info)?)),
            2 => {
                let n = self.argument(info)?;
                Ok(Value::Bytes(self.take(n)?.to_vec()))
            }
            3 => {
                let n = self.argument(info)?;
                let s = self.take(n)?;
                let t = std::str::from_utf8(s).map_err(|_| DecodeError("text is not UTF-8"))?;
                Ok(Value::Text(t.to_owned()))
            }
            4 => {
                let n = self.argument(info)?;
                let mut items = Vec::new();
                for _ in 0..n {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => self.map(info, depth),
            6 => {
                let tag = self.argument(info)?;
                if tag != 24 {
                    return Err(DecodeError("tag other than 24"));
                }
                // The tag and its byte string share one depth; the embedded
                // item is one level deeper (rule 8).
                let ib = self.byte()?;
                if ib >> 5 != 2 {
                    return Err(DecodeError("tag 24 does not enclose a byte string"));
                }
                let n = self.argument(ib & 0x1f)?;
                let bytes = self.take(n)?.to_vec();
                let inner = decode_at_depth(&bytes, depth + 1)?;
                Ok(Value::Embedded {
                    bytes,
                    inner: Box::new(inner),
                })
            }
            7 => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                23 => Err(DecodeError("undefined is not allowed")),
                25..=27 => Err(DecodeError("floating-point values are not allowed")),
                31 => Err(DecodeError("indefinite length")),
                _ => Err(DecodeError("simple value is not allowed")),
            },
            _ => Err(DecodeError("unknown major type")),
        }
    }

    fn map(&mut self, info: u8, depth: usize) -> Result<Value, DecodeError> {
        let n = self.argument(info)?;
        let mut entries: Vec<(Value, Value)> = Vec::new();
        let data: &'a [u8] = self.data;
        let mut prev_key: Option<&'a [u8]> = None;
        let mut id_keys = false;
        for i in 0..n {
            let start = self.pos;
            let key = self.item(depth + 1)?;
            let end = self.pos;
            let is_id = match &key {
                Value::Uint(_) => false,
                Value::Bytes(b) if b.len() == 16 => true,
                _ => {
                    return Err(DecodeError(
                        "map key is neither an unsigned integer nor a 16-byte id",
                    ));
                }
            };
            if i == 0 {
                id_keys = is_id;
            } else if is_id != id_keys {
                return Err(DecodeError("map mixes integer and id keys"));
            }
            let enc = data
                .get(start..end)
                .ok_or(DecodeError("internal offset error"))?;
            if let Some(p) = prev_key
                && enc <= p
            {
                return Err(DecodeError("map keys not in ascending order or duplicated"));
            }
            prev_key = Some(enc);
            let value = self.item(depth + 1)?;
            entries.push((key, value));
        }
        if id_keys && entries.len() > MAX_ID_KEYS {
            return Err(DecodeError("map keyed by ids has more than 1024 entries"));
        }
        Ok(Value::Map(entries))
    }
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

/// Encodes a value deterministically. Map entries are sorted by their
/// encoded keys; embedded items are written with their stored bytes.
pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(&mut out, v);
    out
}

fn encode_into(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Uint(n) => head(out, 0, *n),
        Value::Nint(n) => head(out, 1, *n),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(t) => {
            head(out, 3, t.len() as u64);
            out.extend_from_slice(t.as_bytes());
        }
        Value::Array(items) => {
            head(out, 4, items.len() as u64);
            for i in items {
                encode_into(out, i);
            }
        }
        Value::Map(entries) => {
            let mut enc: Vec<(Vec<u8>, Vec<u8>)> = entries
                .iter()
                .map(|(k, v)| (encode(k), encode(v)))
                .collect();
            enc.sort_by(|a, b| a.0.cmp(&b.0));
            head(out, 5, enc.len() as u64);
            for (k, v) in enc {
                out.extend_from_slice(&k);
                out.extend_from_slice(&v);
            }
        }
        Value::Embedded { bytes, .. } => {
            head(out, 6, 24);
            head(out, 2, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
}

impl Value {
    /// Builds a map with integer keys.
    pub fn map<I: IntoIterator<Item = (u64, Value)>>(entries: I) -> Value {
        Value::Map(
            entries
                .into_iter()
                .map(|(k, v)| (Value::Uint(k), v))
                .collect(),
        )
    }

    /// Builds an embedded (tag 24) item from a value.
    pub fn embed(inner: Value) -> Value {
        Value::Embedded {
            bytes: encode(&inner),
            inner: Box::new(inner),
        }
    }

    /// Byte string from a slice.
    pub fn bytes(b: &[u8]) -> Value {
        Value::Bytes(b.to_vec())
    }

    /// Text from a string slice.
    pub fn text(t: &str) -> Value {
        Value::Text(t.to_owned())
    }

    /// The unsigned integer, if this is one.
    pub fn as_uint(&self) -> Option<u64> {
        match self {
            Value::Uint(n) => Some(*n),
            _ => None,
        }
    }

    /// The byte string, if this is one.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The text, if this is one.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    /// The array elements, if this is an array.
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    /// The value under integer key `k`, if this is a map that has it.
    pub fn get(&self, k: u64) -> Option<&Value> {
        match self {
            Value::Map(entries) => entries
                .iter()
                .find(|(key, _)| *key == Value::Uint(k))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    /// Element `i`, if this is an array that long.
    pub fn at(&self, i: usize) -> Option<&Value> {
        self.as_array().and_then(|a| a.get(i))
    }

    /// `true` if this is `null`.
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn roundtrip_small_values() {
        for h in [
            "00", "17", "1818", "1903e8", "20", "40", "60", "80", "a0", "f4", "f5", "f6", "a10102",
        ] {
            let b = hex(h);
            assert_eq!(encode(&decode(&b).unwrap()), b, "{h}");
        }
    }

    #[test]
    fn rejects_profile_violations() {
        for (h, why) in [
            ("1801", "non-shortest"),
            ("9fff", "indefinite"),
            ("f97e00", "float"),
            ("f7", "undefined"),
            ("c100", "tag 1"),
            ("a20100 0100", "duplicate key"),
            ("a2020001 00", "descending keys"),
            ("a1616100", "text key"),
            ("0000", "trailing"),
            ("62c328", "bad utf-8"),
            ("d81801", "tag 24 on int"),
            ("d8184201", "embedded truncated"),
            ("d818421801", "embedded non-shortest"),
        ] {
            let b = hex(&h.replace(' ', ""));
            assert!(decode(&b).is_err(), "{why}");
        }
    }

    #[test]
    fn depth_limit() {
        let mut ok = vec![0x81u8; 31];
        ok.push(0x00);
        assert!(decode(&ok).is_ok());
        let mut bad = vec![0x81u8; 32];
        bad.push(0x00);
        assert!(decode(&bad).is_err());
    }

    #[test]
    fn id_keys_sorted() {
        let mut b = vec![0xa2, 0x50];
        b.extend([1u8; 16]);
        b.push(0x00);
        b.push(0x50);
        b.extend([2u8; 16]);
        b.push(0x00);
        assert!(decode(&b).is_ok());
        let v = Value::map([(2, Value::Uint(1)), (1, Value::Null)]);
        assert_eq!(encode(&v), hex("a201f60201"));
    }
}
