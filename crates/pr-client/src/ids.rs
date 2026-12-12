// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Identifiers. Each is lower-case hex of a fixed number of random bytes
//! (`spec/protocol.md` §2.3), so it travels as a plain string through every
//! binding.

use core::fmt;

use crate::{ClientError, InvalidReason};

macro_rules! hex_id {
    ($(#[$meta:meta])* $name:ident, $len:literal) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[cfg_attr(
            feature = "wasm",
            derive(serde::Serialize, serde::Deserialize, tsify::Tsify),
            serde(try_from = "String", into = "String")
        )]
        pub struct $name(String);

        impl $name {
            /// Number of raw bytes.
            pub const LEN: usize = $len;

            /// The identifier of the given raw bytes.
            pub fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(to_hex(&bytes))
            }

            /// Parses the lower-case hex form.
            ///
            /// # Errors
            /// [`ClientError::InvalidInput`] if `text` is not exactly
            #[doc = concat!(stringify!($len), " bytes of lower-case hex.")]
            pub fn parse(text: &str) -> Result<Self, ClientError> {
                if text.len() == 2 * $len
                    && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    Ok(Self(text.to_owned()))
                } else {
                    Err(ClientError::InvalidInput {
                        argument: stringify!($name).to_owned(),
                        reason: InvalidReason::Malformed,
                    })
                }
            }

            /// The hex form.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// The raw bytes.
            pub fn to_bytes(&self) -> [u8; $len] {
                let mut out = [0u8; $len];
                from_hex(&self.0, &mut out);
                out
            }
        }

        impl TryFrom<String> for $name {
            type Error = ClientError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(&value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

hex_id!(
    /// An item (16 random bytes).
    ItemId,
    16
);
hex_id!(
    /// A field within an item (8 random bytes, `spec/protocol.md` §7.1).
    FieldId,
    8
);
hex_id!(
    /// A device of the account (16 random bytes).
    DeviceId,
    16
);
hex_id!(
    /// The account (16 random bytes).
    AccountId,
    16
);
hex_id!(
    /// A vault (16 random bytes).
    VaultId,
    16
);
hex_id!(
    /// An attachment of an item (16 random bytes).
    AttachmentId,
    16
);
hex_id!(
    /// A conflict entry of an item (8 bytes, derived from its content).
    ConflictId,
    8
);
hex_id!(
    /// A captured login waiting for the user's "save?" answer (8 bytes).
    PendingSaveId,
    8
);
hex_id!(
    /// A pairing session with a new device (16 bytes).
    PairingId,
    16
);

hex_id!(
    /// An import plan waiting to be applied (8 bytes).
    ImportPlanId,
    8
);
hex_id!(
    /// A single-use fill confirmation (16 random bytes). Only the client
    /// creates tokens, inside `ClientError::ConfirmationRequired`; each is
    /// bound to the item, the frame, the top-level origin, the form target,
    /// the kind and the texts the dialog showed, expires after
    /// `Confirmation::TTL_SECS` and is used up by the next `fill_payload`
    /// that carries it, whatever its outcome. The UI sends it only after
    /// the user agreed in trusted UI.
    ConfirmationToken,
    16
);

/// Lower-case hex of `bytes`.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// Decodes validated lower-case hex into `out`; stops at the shorter one.
fn from_hex(text: &str, out: &mut [u8]) {
    fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => 0,
        }
    }
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (slot, [hi, lo]) in out.iter_mut().zip(pairs) {
        *slot = (nibble(*hi) << 4) | nibble(*lo);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        let id = ItemId::from_bytes([0xab; 16]);
        assert_eq!(id.as_str(), "ab".repeat(16));
        assert_eq!(id.to_bytes(), [0xab; 16]);
        assert_eq!(ItemId::parse(id.as_str()).unwrap(), id);
        assert_eq!(id.to_string(), id.as_str());
        assert_eq!(String::from(id.clone()), id.as_str());
        assert_eq!(ItemId::try_from(id.as_str().to_owned()).unwrap(), id);
        let f = FieldId::from_bytes([0, 1, 2, 3, 4, 5, 6, 0xff]);
        assert_eq!(f.as_str(), "00010203040506ff");
        assert_eq!(f.to_bytes(), [0, 1, 2, 3, 4, 5, 6, 0xff]);
    }

    #[test]
    fn parse_rejects_bad_text() {
        assert!(ItemId::parse("AB").is_err());
        assert!(ItemId::parse(&"AB".repeat(16)).is_err());
        assert!(FieldId::parse("0001020304050g06").is_err());
        assert!(FieldId::parse("000102030405060708").is_err());
        let mut out = [0u8; 1];
        from_hex("zz", &mut out);
        assert_eq!(out, [0]);
    }
}
