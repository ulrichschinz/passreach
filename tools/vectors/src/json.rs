// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Strict JSON (RFC 8259) for vector files.
//!
//! The runner reads only files from this repository, but a vector file that
//! parses "leniently" can hide a mistake: a duplicated key silently drops a
//! field, a float silently loses digits. So this parser is stricter than
//! RFC 8259 requires (ADR 0010):
//!
//! - duplicate keys in one object are an error;
//! - numbers are integers in the `i64` range only (no fraction, no
//!   exponent); vector files carry everything else as strings;
//! - lone UTF-16 surrogates in `\u` escapes are an error;
//! - nesting deeper than [`MAX_DEPTH`] is an error;
//! - a byte order mark, or anything but whitespace after the value, is an
//!   error.
//!
//! Object members keep their order of appearance.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Deepest nesting of arrays and objects accepted.
pub const MAX_DEPTH: usize = 64;

/// A parsed JSON value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `null`
    Null,
    /// `true` or `false`
    Bool(bool),
    /// An integer (see the module documentation).
    Int(i64),
    /// A string.
    Str(String),
    /// An array.
    Array(Vec<Value>),
    /// An object; members in their order in the file, keys unique.
    Object(Vec<(String, Value)>),
}

impl Value {
    /// The member `key` of an object; `None` for a missing key or a
    /// non-object.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The string, if this is a string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The boolean, if this is a boolean.
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The integer, if this is an integer.
    #[must_use]
    pub const fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// The integer, if this is a non-negative integer.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        self.as_i64().and_then(|i| u64::try_from(i).ok())
    }

    /// The elements, if this is an array.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    /// The members, if this is an object.
    #[must_use]
    pub fn as_object(&self) -> Option<&[(String, Self)]> {
        match self {
            Self::Object(o) => Some(o),
            _ => None,
        }
    }

    /// A short name of the JSON type, for error messages.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Int(_) => "integer",
            Self::Str(_) => "string",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
        }
    }
}

/// Why a text is not accepted, with the byte offset where parsing stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
    /// Byte offset into the input.
    pub offset: usize,
    /// What is wrong.
    pub reason: &'static str,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid JSON at byte {}: {}", self.offset, self.reason)
    }
}

impl core::error::Error for JsonError {}

/// Parses one JSON text.
///
/// # Errors
/// [`JsonError`] for anything that is not a single strict JSON value (see
/// the module documentation).
pub fn parse(text: &str) -> Result<Value, JsonError> {
    let mut p = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.pos != p.bytes.len() {
        return Err(p.err("trailing content after the value"));
    }
    Ok(v)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    const fn err(&self, reason: &'static str) -> JsonError {
        JsonError {
            offset: self.pos,
            reason,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.pos += 1;
        }
    }

    fn literal(&mut self, word: &'static str, v: Value) -> Result<Value, JsonError> {
        let end = self.pos + word.len();
        if self.bytes.get(self.pos..end) == Some(word.as_bytes()) {
            self.pos = end;
            Ok(v)
        } else {
            Err(self.err("unknown literal"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        match self.peek() {
            None => Err(self.err("unexpected end of input")),
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => self.string().map(Value::Str),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(self.err("unexpected character")),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        self.pos += 1; // '{'
        let mut members: Vec<(String, Value)> = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected a string key"));
            }
            let key_at = self.pos;
            let key = self.string()?;
            if members.iter().any(|(k, _)| *k == key) {
                return Err(JsonError {
                    offset: key_at,
                    reason: "duplicate key",
                });
            }
            self.ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':'"));
            }
            self.pos += 1;
            self.ws();
            let v = self.value(depth)?;
            members.push((key, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(members));
                }
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if let Some(b'0'..=b'9') = self.peek() {
                    return Err(self.err("leading zero"));
                }
            }
            Some(b'1'..=b'9') => {
                while let Some(b'0'..=b'9') = self.peek() {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("expected a digit")),
        }
        if let Some(b'.' | b'e' | b'E') = self.peek() {
            return Err(self.err("only integers are allowed in vector files"));
        }
        let digits = core::str::from_utf8(self.bytes.get(start..self.pos).unwrap_or_default())
            .map_err(|_| self.err("invalid number"))?;
        digits
            .parse::<i64>()
            .map(Value::Int)
            .map_err(|_| JsonError {
                offset: start,
                reason: "integer out of the i64 range",
            })
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let mut v = 0u32;
        for _ in 0..4 {
            let d = match self.peek() {
                Some(c @ b'0'..=b'9') => c - b'0',
                Some(c @ b'a'..=b'f') => c - b'a' + 10,
                Some(c @ b'A'..=b'F') => c - b'A' + 10,
                _ => return Err(self.err("expected four hex digits after \\u")),
            };
            v = (v << 4) | u32::from(d);
            self.pos += 1;
        }
        Ok(v)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            // Copy the longest run without quote, backslash or control byte.
            let run_start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            // The input is a &str and the run ends at an ASCII byte or the
            // end, so the run is valid UTF-8.
            let run = self.bytes.get(run_start..self.pos).unwrap_or_default();
            out.push_str(core::str::from_utf8(run).map_err(|_| self.err("invalid UTF-8"))?);
            match self.peek() {
                None => return Err(self.err("unterminated string")),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let c = match self.peek() {
                        Some(b'"') => '"',
                        Some(b'\\') => '\\',
                        Some(b'/') => '/',
                        Some(b'b') => '\u{8}',
                        Some(b'f') => '\u{c}',
                        Some(b'n') => '\n',
                        Some(b'r') => '\r',
                        Some(b't') => '\t',
                        Some(b'u') => {
                            self.pos += 1;
                            out.push(self.unicode_escape()?);
                            continue;
                        }
                        _ => return Err(self.err("invalid escape")),
                    };
                    self.pos += 1;
                    out.push(c);
                }
                Some(_) => return Err(self.err("control character in string")),
            }
        }
    }

    /// After `\u`: one code point, joining a surrogate pair.
    fn unicode_escape(&mut self) -> Result<char, JsonError> {
        let hi = self.hex4()?;
        let cp = match hi {
            0xD800..=0xDBFF => {
                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                    return Err(self.err("lone high surrogate"));
                }
                self.pos += 2;
                let lo = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&lo) {
                    return Err(self.err("high surrogate without low surrogate"));
                }
                0x1_0000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
            }
            0xDC00..=0xDFFF => return Err(self.err("lone low surrogate")),
            other => other,
        };
        char::from_u32(cp).ok_or_else(|| self.err("invalid code point"))
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_DEPTH, Value, parse};
    use alloc::string::String;
    use alloc::vec;

    #[test]
    fn parses_every_type_and_keeps_member_order() {
        let v = parse(r#" {"b": [1, -2, 0, true, false, null], "a": "xé😀\n"} "#).unwrap();
        let o = v.as_object().unwrap();
        assert_eq!(o[0].0, "b");
        assert_eq!(o[1].0, "a");
        assert_eq!(
            v.get("b").unwrap().as_array().unwrap(),
            &[
                Value::Int(1),
                Value::Int(-2),
                Value::Int(0),
                Value::Bool(true),
                Value::Bool(false),
                Value::Null
            ]
        );
        assert_eq!(v.get("a").unwrap().as_str(), Some("xé😀\n"));
        assert_eq!(parse("[]").unwrap(), Value::Array(vec![]));
        assert_eq!(parse("{}").unwrap(), Value::Object(vec![]));
        assert_eq!(
            parse(r#""\"\\\/\b\f\r\t""#).unwrap().as_str(),
            Some("\"\\/\u{8}\u{c}\r\t")
        );
        assert_eq!(parse("\"ä😀\"").unwrap().as_str(), Some("ä😀"));
    }

    #[test]
    fn integer_bounds() {
        assert_eq!(parse("9223372036854775807").unwrap(), Value::Int(i64::MAX));
        assert_eq!(parse("-9223372036854775808").unwrap(), Value::Int(i64::MIN));
        assert_eq!(
            parse("9223372036854775808").unwrap_err().reason,
            "integer out of the i64 range"
        );
        assert_eq!(parse("-0").unwrap(), Value::Int(0));
        assert_eq!(Value::Int(-1).as_u64(), None);
        assert_eq!(Value::Int(7).as_u64(), Some(7));
    }

    #[test]
    fn rejects_what_could_hide_a_mistake() {
        let bad = [
            (r#"{"a": 1, "a": 2}"#, "duplicate key"),
            ("1.5", "only integers are allowed in vector files"),
            ("1e3", "only integers are allowed in vector files"),
            ("01", "leading zero"),
            ("-", "expected a digit"),
            (r#""\ud800""#, "lone high surrogate"),
            (r#""\ud800A""#, "lone high surrogate"),
            (r#""\ud800\u00e9""#, "high surrogate without low surrogate"),
            (r#""\udc00""#, "lone low surrogate"),
            (r#""\x""#, "invalid escape"),
            (r#""\u12""#, "expected four hex digits after \\u"),
            ("\"a\u{1}\"", "control character in string"),
            ("\"abc", "unterminated string"),
            ("\u{feff}{}", "unexpected character"),
            ("{} x", "trailing content after the value"),
            ("[1,]", "unexpected character"),
            ("[1 2]", "expected ',' or ']'"),
            (r#"{"a" 1}"#, "expected ':'"),
            (r#"{"a": 1,}"#, "expected a string key"),
            (r#"{"a": 1 "b": 2}"#, "expected ',' or '}'"),
            ("tru", "unknown literal"),
            ("nul", "unknown literal"),
            ("", "unexpected end of input"),
            ("[", "unexpected end of input"),
        ];
        for (text, reason) in bad {
            let e = parse(text).unwrap_err();
            assert_eq!(e.reason, reason, "{text:?}");
        }
        let e = parse(r#"{"a": 1, "a": 2}"#).unwrap_err();
        assert_eq!(e.offset, 9);
        assert!(e.to_string().contains("byte 9"));
    }

    #[test]
    fn depth_limit() {
        let ok = String::from("[").repeat(MAX_DEPTH) + &"]".repeat(MAX_DEPTH);
        assert!(parse(&ok).is_ok());
        let deep = String::from("[").repeat(MAX_DEPTH + 1) + &"]".repeat(MAX_DEPTH + 1);
        assert_eq!(parse(&deep).unwrap_err().reason, "nesting too deep");
        let deep_obj =
            String::from("{\"a\":").repeat(MAX_DEPTH + 1) + "1" + &"}".repeat(MAX_DEPTH + 1);
        assert_eq!(parse(&deep_obj).unwrap_err().reason, "nesting too deep");
    }

    #[test]
    fn accessors_on_wrong_types() {
        let v = parse(r#"{"s": "x", "n": 1}"#).unwrap();
        assert_eq!(v.get("missing"), None);
        assert_eq!(Value::Null.get("s"), None);
        assert_eq!(v.get("s").unwrap().as_i64(), None);
        assert_eq!(v.get("n").unwrap().as_str(), None);
        assert_eq!(v.as_array(), None);
        assert_eq!(Value::Null.as_object(), None);
        assert_eq!(Value::Null.as_bool(), None);
        let names = [
            Value::Null,
            Value::Bool(true),
            Value::Int(1),
            Value::Str(String::new()),
            Value::Array(vec![]),
            Value::Object(vec![]),
        ]
        .map(|v| v.type_name());
        assert_eq!(
            names,
            ["null", "boolean", "integer", "string", "array", "object"]
        );
    }
}
