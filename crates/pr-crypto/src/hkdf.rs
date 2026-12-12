// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! HMAC-SHA-512 (RFC 2104) and HKDF-SHA-512 (RFC 5869), written here so
//! that every intermediate secret is wiped (ADR 0305 item 10).
//!
//! The `hmac` 0.13 and `hkdf` 0.13 crates leave the `key ⊕ ipad/opad`
//! buffer, the extracted PRK and the 64-byte expand block on the stack
//! (ADR 0305). This implementation keeps each of them in a zeroizing
//! buffer. The SHA-512 states are wiped by `sha2`'s `zeroize` feature.
//! Correctness is checked against RFC 4231, the Wycheproof HMAC-SHA-512 and
//! HKDF-SHA-512 vectors and a differential test against `hmac`/`hkdf`.

use alloc::vec::Vec;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::labels::HkdfLabel;

/// SHA-512 block length.
const BLOCK_LEN: usize = 128;
/// SHA-512 output length.
const OUT_LEN: usize = 64;
/// Length of the HKDF-SHA-512 pseudorandom key: 64 bytes.
pub const PRK_LEN: usize = OUT_LEN;
/// Largest HKDF-SHA-512 output: 255 blocks (RFC 5869 §2.3).
const MAX_OKM_LEN: usize = 255 * OUT_LEN;

/// Finishes a hasher into `out` without leaving a copy on the stack.
fn finish(hasher: Sha512, out: &mut [u8; OUT_LEN]) {
    let mut d = hasher.finalize();
    out.copy_from_slice(&d);
    d.as_mut_slice().zeroize();
}

/// HMAC-SHA-512 over the concatenation of `parts`, into `out`.
fn hmac_into(key: &[u8], parts: &[&[u8]], out: &mut [u8; OUT_LEN]) {
    // K0: the key padded with zeros, or its hash if longer than a block.
    let mut k0 = Zeroizing::new([0u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let mut kh = Zeroizing::new([0u8; OUT_LEN]);
        finish(Sha512::new_with_prefix(key), &mut kh);
        k0[..OUT_LEN].copy_from_slice(&kh[..]);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }

    let mut pad = Zeroizing::new([0u8; BLOCK_LEN]);
    for (p, k) in pad.iter_mut().zip(k0.iter()) {
        *p = k ^ 0x36;
    }
    let mut inner = Sha512::new_with_prefix(&pad[..]);
    for part in parts {
        inner.update(part);
    }
    let mut inner_hash = Zeroizing::new([0u8; OUT_LEN]);
    finish(inner, &mut inner_hash);

    for (p, k) in pad.iter_mut().zip(k0.iter()) {
        *p = k ^ 0x5c;
    }
    let mut outer = Sha512::new_with_prefix(&pad[..]);
    outer.update(&inner_hash[..]);
    finish(outer, out);
}

/// HMAC-SHA-512(`key`, `msg`).
#[must_use]
pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut out = Zeroizing::new([0u8; OUT_LEN]);
    hmac_into(key, &[msg], &mut out);
    out
}

/// HKDF-Extract with SHA-512. An empty `salt` is HashLen zero bytes
/// (RFC 5869 §2.2); as an HMAC key both are the same block of zeros.
pub(crate) fn extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; PRK_LEN]> {
    let mut prk = Zeroizing::new([0u8; PRK_LEN]);
    hmac_into(salt, &[ikm], &mut prk);
    prk
}

/// HKDF-Expand with SHA-512; `info` is the concatenation of `info_parts`.
/// Crate-internal (the AEAD labels) and test-only (hazmat); the public API
/// is [`hkdf_expand`] with a typed label.
///
/// # Errors
/// [`Error::InvalidInput`] if `prk` is shorter than 64 bytes, or `out` is
/// empty or longer than 255 · 64 bytes.
pub(crate) fn expand_raw(prk: &[u8], info_parts: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
    if prk.len() < PRK_LEN || out.is_empty() || out.len() > MAX_OKM_LEN {
        return Err(Error::InvalidInput);
    }
    let mut t = Zeroizing::new([0u8; OUT_LEN]);
    for (i, chunk) in out.chunks_mut(OUT_LEN).enumerate() {
        // At most 255 chunks, checked above.
        let counter = [u8::try_from(i + 1).map_err(|_| Error::InvalidInput)?];
        let prev = Zeroizing::new(*t);
        let mut parts: Vec<&[u8]> = Vec::with_capacity(info_parts.len() + 2);
        if i > 0 {
            parts.push(&prev[..]);
        }
        parts.extend_from_slice(info_parts);
        parts.push(&counter);
        hmac_into(prk, &parts, &mut t);
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
    Ok(())
}

/// HKDF-SHA-512 with an arbitrary `info`; test-only (hazmat) and tests.
#[cfg_attr(
    not(any(test, feature = "test-vectors")),
    allow(dead_code, reason = "read by the test-vectors hazmat module")
)]
pub(crate) fn hkdf_raw(
    ikm: &[u8],
    salt: &[u8],
    info_parts: &[&[u8]],
    out: &mut [u8],
) -> Result<(), Error> {
    let prk = extract(salt, ikm);
    expand_raw(&prk[..], info_parts, out)
}

/// `info = label ‖ info_rest[0] ‖ info_rest[1] ‖ …`.
fn labelled_info<'a>(label: &'a HkdfLabel, info_rest: &[&'a [u8]]) -> Vec<&'a [u8]> {
    let mut parts = Vec::with_capacity(info_rest.len() + 1);
    parts.push(label.as_str().as_bytes());
    parts.extend_from_slice(info_rest);
    parts
}

/// HKDF-SHA-512 (RFC 5869): Extract with `salt` (empty: 64 zero bytes), then
/// Expand with `info = label ‖ info_rest…` into `out`.
///
/// `spec/protocol.md` §1.2: `HKDF(ikm, salt, info, L)`. The label is typed
/// ([`HkdfLabel`], constants in [`crate::labels`]), so every `info` starts
/// with a registered HKDF label and never with an AEAD label (§3.2).
///
/// # Errors
/// [`Error::InvalidInput`] if `out` is empty or longer than 255 · 64 bytes.
pub fn hkdf(
    ikm: &[u8],
    salt: &[u8],
    label: HkdfLabel,
    info_rest: &[&[u8]],
    out: &mut [u8],
) -> Result<(), Error> {
    let prk = extract(salt, ikm);
    expand_raw(&prk[..], &labelled_info(&label, info_rest), out)
}

/// HKDF-Expand with SHA-512 and `info = label ‖ info_rest…` (protocol §4.1:
/// `K_unlock`, `K_auth`).
///
/// # Errors
/// [`Error::InvalidInput`] if `prk` is shorter than 64 bytes, or `out` is
/// empty or longer than 255 · 64 bytes.
pub fn hkdf_expand(
    prk: &[u8],
    label: HkdfLabel,
    info_rest: &[&[u8]],
    out: &mut [u8],
) -> Result<(), Error> {
    expand_raw(prk, &labelled_info(&label, info_rest), out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    fn hx(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// RFC 4231 test cases 1, 2, 6 (key longer than a block), HMAC-SHA-512.
    #[test]
    fn rfc4231() {
        assert_eq!(
            hmac_sha512(&[0x0b; 20], b"Hi There").to_vec(),
            hx(
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
            )
        );
        assert_eq!(
            hmac_sha512(b"Jefe", b"what do ya want for nothing?").to_vec(),
            hx(
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
            )
        );
        assert_eq!(
            hmac_sha512(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )
            .to_vec(),
            hx(
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
            )
        );
    }

    #[test]
    fn multi_part_info_equals_concatenation() {
        let mut a = [0u8; 100];
        let mut b = [0u8; 100];
        hkdf_raw(b"ikm", b"salt", &[b"in", b"fo"], &mut a).unwrap();
        hkdf_raw(b"ikm", b"salt", &[b"info"], &mut b).unwrap();
        assert_eq!(a, b);
        // An empty salt equals 64 zero bytes (RFC 5869 §2.2).
        hkdf_raw(b"ikm", &[], &[b"x"], &mut a).unwrap();
        hkdf_raw(b"ikm", &[0u8; 64], &[b"x"], &mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn output_length_limits() {
        let mut big = vec![0u8; 255 * 64];
        assert!(hkdf_raw(b"k", b"", &[], &mut big).is_ok());
        let mut too_big = vec![0u8; 255 * 64 + 1];
        assert_eq!(
            hkdf_raw(b"k", b"", &[], &mut too_big),
            Err(Error::InvalidInput)
        );
        assert_eq!(hkdf_raw(b"k", b"", &[], &mut []), Err(Error::InvalidInput));
        let mut out = [0u8; 32];
        assert_eq!(
            expand_raw(&[0u8; 63], &[], &mut out),
            Err(Error::InvalidInput)
        );
        assert!(expand_raw(&[0u8; 64], &[], &mut out).is_ok());
    }

    #[test]
    fn typed_label_is_the_start_of_info() {
        use crate::labels::{PW_ROOT, UNLOCK};
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        hkdf(b"ikm", b"salt", PW_ROOT, &[b"acct"], &mut a).unwrap();
        hkdf_raw(b"ikm", b"salt", &[b"passreach/v1/pw-root", b"acct"], &mut b).unwrap();
        assert_eq!(a, b);
        let prk = [5u8; 64];
        hkdf_expand(&prk, UNLOCK, &[], &mut a[..32]).unwrap();
        expand_raw(&prk, &[b"passreach/v1/unlock"], &mut b[..32]).unwrap();
        assert_eq!(a[..32], b[..32]);
        assert_eq!(
            hkdf_expand(&prk, UNLOCK, &[], &mut []),
            Err(Error::InvalidInput)
        );
    }
}
