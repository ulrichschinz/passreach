// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The protocol hash `H` and its derived forms (`spec/protocol.md` §1.2,
//! §2.3, §3.1; ADR 0102).

use sha2::{Digest, Sha512};

use crate::labels::HashLabel;

/// Length of `H(x)`: 32 bytes.
pub const HASH_LEN: usize = 32;
/// Length of a `key_id`: 16 bytes.
pub const KEY_ID_LEN: usize = 16;

/// `H(x) = SHA-512(x)[0..32]`. It is **not** SHA-512/256.
#[must_use]
pub fn h(data: &[u8]) -> [u8; HASH_LEN] {
    h_parts(&[data])
}

/// `H` over the concatenation of `parts`.
#[must_use]
pub(crate) fn h_parts(parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut hasher = Sha512::new();
    for p in parts {
        hasher.update(p);
    }
    let d = hasher.finalize();
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&d[..HASH_LEN]);
    out
}

/// Labelled hash `H(label ‖ 0x00 ‖ data)` (ADR 0102). `label` is a
/// registered labelled-hash label ([`HashLabel`], constants in
/// [`crate::labels`]).
#[must_use]
pub fn labelled_hash(label: HashLabel, data: &[u8]) -> [u8; HASH_LEN] {
    h_parts(&[label.as_str().as_bytes(), &[0u8], data])
}

/// `key_id = H(pub)[0..16]`: names a public key in user interfaces and logs.
/// Where a key is bound cryptographically, the full `H(pub)` is used
/// (`spec/protocol.md` §2.3).
#[must_use]
pub fn key_id(public_key: &[u8]) -> [u8; KEY_ID_LEN] {
    let full = h(public_key);
    let mut id = [0u8; KEY_ID_LEN];
    id.copy_from_slice(&full[..KEY_ID_LEN]);
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> std::vec::Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn h_is_truncated_sha512_not_sha512_256() {
        // SHA-512("abc"), FIPS 180-2 Appendix C.1, first 32 bytes.
        assert_eq!(
            h(b"abc").to_vec(),
            hex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a")
        );
        // SHA-512/256("abc") differs.
        assert_ne!(
            h(b"abc").to_vec(),
            hex("53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")
        );
    }

    #[test]
    fn labelled_hash_inserts_the_separator() {
        assert_eq!(
            labelled_hash(crate::labels::SAS, b"x"),
            h(b"passreach/v1/sas\x00x")
        );
        assert_eq!(key_id(b"pub")[..], h(b"pub")[..16]);
    }
}
