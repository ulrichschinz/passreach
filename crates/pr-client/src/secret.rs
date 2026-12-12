// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Secret values that cross the API (ADR 0572).

use core::fmt;

use zeroize::Zeroize;

/// A secret text: a password, PIN, revealed field value or emergency-kit
/// key.
///
/// It has no `Display`, its `Debug` output hides the value, and its memory
/// is wiped when it is dropped. Read it with [`SecretString::expose`], and
/// only where the value is really needed.
#[derive(Clone, Default)]
#[cfg_attr(
    feature = "wasm",
    derive(serde::Serialize, serde::Deserialize, tsify::Tsify),
    serde(transparent)
)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a secret text.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The secret text. Callers must not log or persist it.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the text is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<hidden>)")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Secret bytes: attachment content, an export file or a PRF output.
///
/// Same rules as [`SecretString`]. In JavaScript it is a `Uint8Array`
/// (copied once across the boundary, never a `number[]`).
#[derive(Clone, Default)]
#[cfg_attr(
    feature = "wasm",
    derive(serde::Serialize, serde::Deserialize, tsify::Tsify),
    serde(transparent),
    tsify(type = "Uint8Array")
)]
pub struct SecretBytes(#[cfg_attr(feature = "wasm", serde(with = "bytes"))] Vec<u8>);

/// Byte vectors as `Uint8Array` at the WASM boundary: serialized with
/// `serialize_bytes`; deserialized from a `Uint8Array` (or, slowly, from a
/// `number[]`).
#[cfg(feature = "wasm")]
pub(crate) mod bytes {
    use core::fmt;

    use serde::de::{SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    #[allow(clippy::ptr_arg, reason = "the signature serde's `with` expects")]
    pub fn serialize<S: Serializer>(value: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        deserializer.deserialize_byte_buf(BytesVisitor)
    }

    struct BytesVisitor;

    impl<'de> Visitor<'de> for BytesVisitor {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a Uint8Array")
        }

        fn visit_bytes<E>(self, v: &[u8]) -> Result<Vec<u8>, E> {
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
            Ok(v)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(1 << 20));
            while let Some(b) = seq.next_element::<u8>()? {
                out.push(b);
            }
            Ok(out)
        }
    }
}

impl SecretBytes {
    /// Wraps secret bytes.
    pub fn new(value: impl Into<Vec<u8>>) -> Self {
        Self(value.into())
    }

    /// The secret bytes. Callers must not log or persist them.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<{} bytes hidden>)", self.0.len())
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_the_value() {
        let s = SecretString::from("hunter2");
        assert_eq!(format!("{s:?}"), "SecretString(<hidden>)");
        assert_eq!(s.expose(), "hunter2");
        assert_eq!(s.len(), 7);
        assert!(!s.is_empty());
        let b = SecretBytes::from(vec![1, 2, 3]);
        assert_eq!(format!("{b:?}"), "SecretBytes(<3 bytes hidden>)");
        assert_eq!(b.expose(), &[1, 2, 3]);
        assert_eq!(b.len(), 3);
        assert!(!b.is_empty());
        assert!(SecretString::from(String::new()).is_empty());
        assert!(SecretBytes::new(Vec::new()).is_empty());
    }
}

#[cfg(all(test, feature = "wasm"))]
mod wasm_tests {
    use serde::Deserialize;
    use serde::de::value::{BytesDeserializer, Error, SeqDeserializer, U32Deserializer};
    use serde::de::{Deserializer, IntoDeserializer, Visitor};

    use super::*;

    /// Hands an owned buffer to the visitor, as `serde-wasm-bindgen` does
    /// for a `Uint8Array`.
    struct ByteBuf(Vec<u8>);

    impl<'de> Deserializer<'de> for ByteBuf {
        type Error = Error;

        fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            visitor.visit_byte_buf(self.0)
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }
    }

    #[test]
    fn bytes_deserialize_from_every_form() {
        let from_buf = SecretBytes::deserialize(ByteBuf(vec![1, 2, 3])).unwrap();
        assert_eq!(from_buf.expose(), &[1, 2, 3]);
        let from_slice =
            SecretBytes::deserialize(BytesDeserializer::<Error>::new(&[4, 5])).unwrap();
        assert_eq!(from_slice.expose(), &[4, 5]);
        let seq: SeqDeserializer<_, Error> = SeqDeserializer::new([6u8, 7, 8].into_iter());
        assert_eq!(SecretBytes::deserialize(seq).unwrap().expose(), &[6, 7, 8]);
        let err = SecretBytes::deserialize::<U32Deserializer<Error>>(7u32.into_deserializer())
            .unwrap_err();
        assert!(err.to_string().contains("a Uint8Array"), "{err}");
    }
}
