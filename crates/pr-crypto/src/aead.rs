// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `aead_seal` / `aead_open`: XChaCha20-Poly1305 with context commitment
//! (ADR 0305, `spec/protocol.md` §3.2).
//!
//! ```text
//! h_aad  = SHA-512(aad)[0..32]
//! prk    = HMAC-SHA-512(key = 64 zero bytes, msg = key)             HKDF-Extract
//! ctx    = 0x00 ‖ nonce (24) ‖ h_aad (32)                           57 bytes
//! k_enc  = HMAC-SHA-512(prk, "passreach/v1/aead/enc"    ‖ ctx ‖ 0x01)[0..32]
//! commit = HMAC-SHA-512(prk, "passreach/v1/aead/commit" ‖ ctx ‖ 0x01)[0..32]
//! ct     = XChaCha20-Poly1305(k_enc, nonce, plaintext, aad' = h_aad ‖ commit)
//! ```
//!
//! Opening checks lengths on public values, recomputes `commit`, compares it
//! in constant time and only then runs the inner AEAD. Every failure is
//! [`Error::Decrypt`]; no plaintext is released on failure.

use alloc::vec::Vec;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::hash::h;
use crate::hkdf::{expand_raw, extract};
use crate::labels::{AEAD_COMMIT, AEAD_ENC};
use crate::{Error, SecretBytes, SymmetricKey};

/// Length of `commit`: 32 bytes.
pub const COMMIT_LEN: usize = 32;
/// Length of the nonce: 24 bytes (XChaCha20).
pub const NONCE_LEN: usize = 24;
/// Length of the Poly1305 tag at the end of `ct`: 16 bytes.
pub const TAG_LEN: usize = 16;
/// Bytes a sealed value adds to the plaintext: commit + nonce + tag = 72.
pub const AEAD_OVERHEAD: usize = COMMIT_LEN + NONCE_LEN + TAG_LEN;
/// Largest plaintext: 64 MiB (ADR 0305 "Limits").
pub const MAX_PLAINTEXT_LEN: usize = 64 * 1024 * 1024;
/// Largest associated data: 64 KiB, checked before hashing (ADR 0305 item 10,
/// value chosen in ADR 0543). Every AAD of suite 0 is a small CBOR header.
pub const MAX_AAD_LEN: usize = 64 * 1024;

/// The `struct_type` of every AAD structure of suite 0 (`spec/protocol.md`
/// §3.2, `spec/cddl/`): `RecordKeyAad`, `RecordBodyAad`, `PwEnvelopeHeader`,
/// `KeyEnvelopeHeader`, `RecoveryEnvelopeHeader`, `PairingTranscript`,
/// `LocalSealedHeader`, `PinSlotHeader`, `PrfSlotHeader`,
/// `AttachmentChunkAad`, `ExportHeader` (SCR-09). `ServerSealHeader`
/// (SCR-12) shares `local-sealed`.
pub const AAD_STRUCT_TYPES: &[&str] = &[
    "record-key",
    "record-body",
    "pw-envelope",
    "key-envelope",
    "recovery-envelope",
    "pairing-transcript",
    "local-sealed",
    "pin-slot",
    "prf-slot",
    "attachment-chunk",
    "export",
    "server-backup",
];

/// Whether `aad` starts like an AAD structure of this suite: a CBOR array
/// of at least two elements, `suite` = [`crate::SUITE_ID`], then one of
/// [`AAD_STRUCT_TYPES`] (ADR 0305 item 8, ADR 0543). Checks the prefix
/// only; the rest is the encoder's business (`pr-format`).
#[must_use]
pub fn aad_has_registered_prefix(aad: &[u8]) -> bool {
    // Array head: 0x82..=0x97 (2..=23 elements) or 0x98 n (n >= 24).
    let rest = match aad {
        [0x82..=0x97, rest @ ..] | [0x98, 24..=255, rest @ ..] => rest,
        _ => return false,
    };
    // suite: one-byte unsigned integer below 24.
    let Some((&suite, rest)) = rest.split_first() else {
        return false;
    };
    if u64::from(suite) != crate::SUITE_ID {
        return false;
    }
    // struct_type: a text string shorter than 24 bytes.
    let Some((&head, rest)) = rest.split_first() else {
        return false;
    };
    let Some(n) = head.checked_sub(0x60).filter(|n| *n < 24) else {
        return false;
    };
    rest.get(..usize::from(n))
        .is_some_and(|t| AAD_STRUCT_TYPES.iter().any(|s| s.as_bytes() == t))
}

/// Output of [`aead_seal`]: `AeadSealed = [commit, nonce, ct]` (protocol §3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AeadSealed {
    /// Commitment to (key, nonce, aad).
    pub commit: [u8; COMMIT_LEN],
    /// The nonce, drawn inside [`aead_seal`].
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext followed by the 16-byte Poly1305 tag.
    pub ct: Vec<u8>,
}

impl AeadSealed {
    /// [`aead_open`] on this value.
    ///
    /// # Errors
    /// [`Error::Decrypt`] for every failure.
    pub fn open(&self, key: &SymmetricKey, aad: &[u8]) -> Result<SecretBytes, Error> {
        aead_open(key, aad, &self.commit, &self.nonce, &self.ct)
    }
}

/// Per-message values derived from (key, nonce, aad); `k_enc` is wiped on drop.
pub(crate) struct Derived {
    pub(crate) h_aad: [u8; 32],
    #[cfg_attr(
        not(feature = "test-vectors"),
        allow(dead_code, reason = "read by the test-vectors hazmat module")
    )]
    pub(crate) prk: Zeroizing<[u8; 64]>,
    pub(crate) k_enc: Zeroizing<[u8; 32]>,
    pub(crate) commit: [u8; COMMIT_LEN],
}

impl Derived {
    fn aad_prime(&self) -> [u8; 64] {
        let mut a = [0u8; 64];
        a[..32].copy_from_slice(&self.h_aad);
        a[32..].copy_from_slice(&self.commit);
        a
    }
}

pub(crate) fn derive(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8]) -> Derived {
    #[cfg(test)]
    tests::DERIVE_CALLS.with(|c| c.set(c.get() + 1));
    let h_aad = h(aad);
    let prk = extract(&[], key);
    let mut k_enc = Zeroizing::new([0u8; 32]);
    let mut commit = [0u8; COMMIT_LEN];
    // Both lengths are 32 and the PRK is 64 bytes, so the expansions cannot fail;
    // a failure would leave zeros, which the round-trip tests would catch.
    let _ = expand_raw(
        &prk[..],
        &[AEAD_ENC.as_bytes(), &[0], nonce, &h_aad],
        &mut k_enc[..],
    );
    let _ = expand_raw(
        &prk[..],
        &[AEAD_COMMIT.as_bytes(), &[0], nonce, &h_aad],
        &mut commit,
    );
    Derived {
        h_aad,
        prk,
        k_enc,
        commit,
    }
}

/// Seals with a given nonce. Crate-internal; the public API draws the nonce.
pub(crate) fn seal_with_nonce(
    key: &SymmetricKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<AeadSealed, Error> {
    if aad.len() > MAX_AAD_LEN || plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(Error::InvalidInput);
    }
    let d = derive(key.as_bytes(), nonce, aad);
    let cipher =
        XChaCha20Poly1305::new_from_slice(&d.k_enc[..]).map_err(|_| Error::InvalidInput)?;
    let mut ct = Vec::new();
    ct.try_reserve_exact(plaintext.len() + TAG_LEN)
        .map_err(|_| Error::OutOfMemory)?;
    ct.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_inout_detached(
            <&XNonce>::from(nonce),
            &d.aad_prime(),
            ct.as_mut_slice().into(),
        )
        .map_err(|_| Error::InvalidInput);
    let tag = match tag {
        Ok(t) => t,
        Err(e) => {
            ct.zeroize();
            return Err(e);
        }
    };
    ct.extend_from_slice(&tag);
    Ok(AeadSealed {
        commit: d.commit,
        nonce: *nonce,
        ct,
    })
}

/// `aead_seal(key, aad, plaintext) -> { commit, nonce, ct }` (ADR 0305).
///
/// The 24-byte nonce is drawn here from the OS CSPRNG, fresh for every call.
/// `key` is uniformly random or a KDF output, never a password. `aad` is
/// the encoding of a closed structure beginning with `[suite, struct_type]`
/// and never contains `commit`, `nonce` or `ct` (protocol §3.2); the
/// prefix is checked here ([`aad_has_registered_prefix`]), so an AAD that
/// does not name one of the registered AAD structures cannot be sealed.
/// [`aead_open`] does not repeat the check: a foreign AAD simply does not
/// open.
///
/// # Errors
/// [`Error::InvalidInput`] if `aad` does not start with `[suite,
/// struct_type]` of a registered AAD structure, is longer than
/// [`MAX_AAD_LEN`], or `plaintext` is longer than [`MAX_PLAINTEXT_LEN`];
/// [`Error::Rng`]; [`Error::OutOfMemory`].
pub fn aead_seal(key: &SymmetricKey, aad: &[u8], plaintext: &[u8]) -> Result<AeadSealed, Error> {
    aead_seal_bounded(key, aad, plaintext, MAX_PLAINTEXT_LEN)
}

/// [`aead_seal`] with the plaintext bound of the structure being sealed
/// (`max_plaintext_len`, at most [`MAX_PLAINTEXT_LEN`]; see
/// [`crate::limits`]).
///
/// # Errors
/// As [`aead_seal`]; [`Error::InvalidInput`] also if `plaintext` is longer
/// than `max_plaintext_len`.
pub fn aead_seal_bounded(
    key: &SymmetricKey,
    aad: &[u8],
    plaintext: &[u8],
    max_plaintext_len: usize,
) -> Result<AeadSealed, Error> {
    if aad.len() > MAX_AAD_LEN
        || plaintext.len() > max_plaintext_len.min(MAX_PLAINTEXT_LEN)
        || !aad_has_registered_prefix(aad)
    {
        return Err(Error::InvalidInput);
    }
    let mut nonce = [0u8; NONCE_LEN];
    crate::rng::fill(&mut nonce)?;
    seal_with_nonce(key, &nonce, aad, plaintext)
}

/// `aead_open(key, aad, commit, nonce, ct) -> plaintext` (ADR 0305).
///
/// 1. Length checks on public values (`commit` 32, `nonce` 24,
///    16 ≤ `ct` ≤ 64 MiB + 16, `aad` ≤ [`MAX_AAD_LEN`]);
/// 2. recompute `commit'` and compare it with `commit` in constant time,
///    before `k_enc` is used;
/// 3. XChaCha20-Poly1305 decryption, which checks the tag before releasing
///    anything.
///
/// # Errors
/// [`Error::Decrypt`] for every failure, and nothing else.
pub fn aead_open(
    key: &SymmetricKey,
    aad: &[u8],
    commit: &[u8],
    nonce: &[u8],
    ct: &[u8],
) -> Result<SecretBytes, Error> {
    aead_open_bounded(key, aad, commit, nonce, ct, MAX_PLAINTEXT_LEN)
}

/// [`aead_open`] with the plaintext bound of the structure being opened
/// (`max_plaintext_len`, at most [`MAX_PLAINTEXT_LEN`]; see
/// [`crate::limits`]): a `ct` longer than `max_plaintext_len` + 16 is
/// refused before any key derivation or hashing. Callers that open a CDDL
/// structure pass its bound, so the CDDL cap holds here too (SCR-07).
///
/// # Errors
/// [`Error::Decrypt`] for every failure, and nothing else.
pub fn aead_open_bounded(
    key: &SymmetricKey,
    aad: &[u8],
    commit: &[u8],
    nonce: &[u8],
    ct: &[u8],
    max_plaintext_len: usize,
) -> Result<SecretBytes, Error> {
    if aad.len() > MAX_AAD_LEN
        || commit.len() != COMMIT_LEN
        || ct.len() < TAG_LEN
        || ct.len() - TAG_LEN > max_plaintext_len.min(MAX_PLAINTEXT_LEN)
    {
        return Err(Error::Decrypt);
    }
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::Decrypt)?;
    let d = derive(key.as_bytes(), nonce, aad);
    if !bool::from(d.commit.ct_eq(commit)) {
        return Err(Error::Decrypt);
    }
    inner_open(&d, nonce, ct)
}

fn inner_open(d: &Derived, nonce: &[u8; NONCE_LEN], ct: &[u8]) -> Result<SecretBytes, Error> {
    #[cfg(test)]
    tests::INNER_CALLS.with(|c| c.set(c.get() + 1));
    let (body, tag) = ct.split_at(ct.len() - TAG_LEN);
    let tag = <&Tag>::try_from(tag).map_err(|_| Error::Decrypt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&d.k_enc[..]).map_err(|_| Error::Decrypt)?;
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(body.len())
        .map_err(|_| Error::Decrypt)?;
    out.extend_from_slice(body);
    match cipher.decrypt_inout_detached(
        <&XNonce>::from(nonce),
        &d.aad_prime(),
        out.as_mut_slice().into(),
        tag,
    ) {
        Ok(()) => Ok(SecretBytes::from_zeroizing(out)),
        // `out` is zeroizing and is wiped when it goes out of scope.
        Err(_) => Err(Error::Decrypt),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use core::cell::Cell;
    use std::vec;

    std::thread_local! {
        /// How often the inner XChaCha20-Poly1305 decryption ran on this thread.
        pub(crate) static INNER_CALLS: Cell<u64> = const { Cell::new(0) };
        /// How often `derive` (which hashes the AAD) ran on this thread.
        pub(crate) static DERIVE_CALLS: Cell<u64> = const { Cell::new(0) };
    }

    fn derive_calls() -> u64 {
        DERIVE_CALLS.with(Cell::get)
    }

    fn inner_calls() -> u64 {
        INNER_CALLS.with(Cell::get)
    }

    fn key(b: u8) -> SymmetricKey {
        SymmetricKey::from_bytes(&[b; 32])
    }

    /// A registered AAD prefix followed by `tail`.
    fn aad(tail: &[u8]) -> Vec<u8> {
        let mut a = std::vec![0x83, 0x00, 0x6a];
        a.extend_from_slice(b"record-key");
        a.extend_from_slice(tail);
        a
    }

    #[test]
    fn aad_prefix_rule() {
        assert!(aad_has_registered_prefix(&aad(b"")));
        for t in AAD_STRUCT_TYPES {
            let mut a = std::vec![0x82, 0x00, 0x60 + u8::try_from(t.len()).unwrap()];
            a.extend_from_slice(t.as_bytes());
            assert!(aad_has_registered_prefix(&a), "{t}");
        }
        let mut long = std::vec![0x98, 30, 0x00, 0x68];
        long.extend_from_slice(b"pin-slot");
        assert!(aad_has_registered_prefix(&long));
        for bad in [
            &b""[..],
            b"aad",
            &[0x80, 0x00, 0x6a],                   // empty array head
            &[0x98, 23, 0x00],                     // non-shortest array head, cut
            &[0x83, 0x01, 0x6a],                   // suite 1
            &[0x83, 0x00],                         // no struct_type
            &[0x83, 0x00, 0x6b, b'r', b'e', b'c'], // truncated text
            &[0x83, 0x00, 0x66, b'r', b'e', b'c', b'o', b'r', b'd'], // "record"
            &[0x83, 0x00, 0x78, 10],               // two-byte text head
            &[0xa1, 0x00, 0x60],                   // a map
        ] {
            assert!(!aad_has_registered_prefix(bad), "{bad:02x?}");
        }
        // Wrong array heads followed by a complete `0, "record-key"`, so that
        // only the head decides (C-01 critique round 2, m3): zero and one
        // element, a non-shortest 0x98 head for 2..=23, and a map.
        let record_key = [
            0x00, 0x6a, 0x72, 0x65, 0x63, 0x6f, 0x72, 0x64, 0x2d, 0x6b, 0x65, 0x79,
        ];
        let mut good = std::vec![0x82];
        good.extend_from_slice(&record_key);
        assert!(aad_has_registered_prefix(&good));
        for bad_head in [
            &[0x80][..],
            &[0x81],
            &[0x98, 0],
            &[0x98, 2],
            &[0x98, 23],
            &[0xa1],
        ] {
            let mut a = bad_head.to_vec();
            a.extend_from_slice(&record_key);
            assert!(!aad_has_registered_prefix(&a), "{a:02x?}");
            // also with stray bytes after the struct_type
            a.extend_from_slice(b"stray");
            assert!(!aad_has_registered_prefix(&a), "{a:02x?}");
        }
        let mut long_ok = std::vec![0x98, 24];
        long_ok.extend_from_slice(&record_key);
        assert!(aad_has_registered_prefix(&long_ok));
        let k = key(9);
        assert_eq!(
            aead_seal(&k, b"not cbor", b"x").unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(aead_seal(&k, b"", b"x").unwrap_err(), Error::InvalidInput);
        assert_eq!(
            aead_seal(&k, &[0x82, 0x01, 0x6a], b"x").unwrap_err(),
            Error::InvalidInput
        );
        // A complete registered struct_type with suite 1: `[1, "record-key"]`
        // = 82 01 6a 7265636f72642d6b6579 must be refused for the suite alone.
        let suite1 = [
            0x82, 0x01, 0x6a, 0x72, 0x65, 0x63, 0x6f, 0x72, 0x64, 0x2d, 0x6b, 0x65, 0x79,
        ];
        assert!(!aad_has_registered_prefix(&suite1));
        assert_eq!(
            aead_seal(&k, &suite1, b"x").unwrap_err(),
            Error::InvalidInput
        );
        let mut suite0 = suite1;
        suite0[1] = 0x00;
        assert!(aad_has_registered_prefix(&suite0));
        assert!(aead_seal(&k, &suite0, b"x").is_ok());
    }

    #[test]
    fn aad_cap_is_checked_before_hashing() {
        let k = key(10);
        let s = aead_seal(&k, &aad(b""), b"abc").unwrap();
        let mut big = aad(b"");
        big.resize(MAX_AAD_LEN + 1, 0);
        let before = derive_calls();
        assert_eq!(
            aead_open(&k, &big, &s.commit, &s.nonce, &s.ct).unwrap_err(),
            Error::Decrypt
        );
        assert_eq!(aead_seal(&k, &big, b"x").unwrap_err(), Error::InvalidInput);
        assert_eq!(derive_calls(), before, "the AAD must not be hashed");
        // At the cap it is hashed.
        big.truncate(MAX_AAD_LEN);
        assert_eq!(
            aead_open(&k, &big, &s.commit, &s.nonce, &s.ct).unwrap_err(),
            Error::Decrypt
        );
        assert_eq!(derive_calls(), before + 1);
    }

    #[test]
    fn bounded_seal_and_open() {
        let k = key(11);
        let a = aad(b"");
        let s = aead_seal_bounded(&k, &a, &[1; 32], crate::limits::SEALED_KEY).unwrap();
        assert_eq!(s.ct.len(), 48);
        assert_eq!(
            aead_seal_bounded(&k, &a, &[1; 33], crate::limits::SEALED_KEY).unwrap_err(),
            Error::InvalidInput
        );
        let open = |max| aead_open_bounded(&k, &a, &s.commit, &s.nonce, &s.ct, max);
        assert_eq!(open(32).unwrap().expose(), &[1; 32]);
        let before = derive_calls();
        assert_eq!(open(31).unwrap_err(), Error::Decrypt);
        assert_eq!(derive_calls(), before, "refused before any derivation");
        // A bound above the primitive's is clamped to it.
        assert_eq!(open(usize::MAX).unwrap().expose(), &[1; 32]);
        let big = vec![0u8; MAX_PLAINTEXT_LEN + 1];
        assert_eq!(
            aead_seal_bounded(&k, &a, &big, usize::MAX).unwrap_err(),
            Error::InvalidInput
        );
    }

    #[test]
    fn round_trip_and_sizes() {
        let k = key(1);
        for len in [0usize, 1, 15, 16, 17, 64, 1000] {
            let pt = vec![0x5a; len];
            let s = aead_seal(&k, &aad(b"aad"), &pt).unwrap();
            assert_eq!(s.ct.len(), len + TAG_LEN);
            assert_eq!(s.open(&k, &aad(b"aad")).unwrap().expose(), &pt[..]);
        }
    }

    #[test]
    fn fresh_nonce_and_commit_every_call() {
        let k = key(2);
        let a = aead_seal(&k, &aad(b""), b"x").unwrap();
        let b = aead_seal(&k, &aad(b""), b"x").unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.commit, b.commit);
        assert_ne!(a.ct, b.ct);
    }

    #[test]
    fn wrong_key_fails_before_the_inner_aead() {
        let s = aead_seal(&key(3), &aad(b"aad"), b"secret").unwrap();
        let before = inner_calls();
        assert_eq!(s.open(&key(4), &aad(b"aad")).unwrap_err(), Error::Decrypt);
        assert_eq!(s.open(&key(3), &aad(b"other")).unwrap_err(), Error::Decrypt);
        assert_eq!(
            inner_calls(),
            before,
            "commit mismatch must stop before decryption"
        );
        // A tag failure does reach the inner AEAD.
        let mut bad = s.clone();
        bad.ct[0] ^= 1;
        assert_eq!(bad.open(&key(3), &aad(b"aad")).unwrap_err(), Error::Decrypt);
        assert_eq!(inner_calls(), before + 1);
    }

    #[test]
    fn length_checks_are_one_error() {
        let k = key(5);
        let a = aad(b"");
        let s = aead_seal(&k, &a, b"abc").unwrap();
        assert_eq!(
            aead_open(&k, &a, &s.commit[..31], &s.nonce, &s.ct).unwrap_err(),
            Error::Decrypt
        );
        assert_eq!(
            aead_open(&k, &a, &s.commit, &s.nonce[..23], &s.ct).unwrap_err(),
            Error::Decrypt
        );
        assert_eq!(
            aead_open(&k, &a, &s.commit, &s.nonce, &s.ct[..15]).unwrap_err(),
            Error::Decrypt
        );
        let big_aad = vec![0u8; MAX_AAD_LEN + 1];
        assert_eq!(
            aead_open(&k, &big_aad, &s.commit, &s.nonce, &s.ct).unwrap_err(),
            Error::Decrypt
        );
    }

    #[test]
    fn oversized_inputs_are_errors_not_panics() {
        let k = key(6);
        let big_aad = vec![0u8; MAX_AAD_LEN + 1];
        assert_eq!(
            aead_seal(&k, &big_aad, b"").unwrap_err(),
            Error::InvalidInput
        );
        let mut max_aad = aad(b"");
        max_aad.resize(MAX_AAD_LEN, 0);
        assert!(aead_seal(&k, &max_aad, b"").is_ok());
        let big = vec![0u8; MAX_PLAINTEXT_LEN + 1];
        assert_eq!(
            aead_seal(&k, &aad(b""), &big).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            seal_with_nonce(&k, &[0; 24], b"", &big).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            seal_with_nonce(&k, &[0; 24], &big_aad, b"").unwrap_err(),
            Error::InvalidInput
        );
    }

    #[test]
    fn rng_failure_is_an_error() {
        let k = key(7);
        let r = crate::rng::fail::with_failing_rng(|| aead_seal(&k, &aad(b""), b"x"));
        assert_eq!(r.unwrap_err(), Error::Rng);
    }

    #[test]
    fn every_byte_flip_is_decrypt() {
        let k = key(8);
        let header = aad(b"header");
        let s = aead_seal(&k, &header, b"0123456789abcdef!").unwrap();
        for i in 0..COMMIT_LEN {
            let mut b = s.clone();
            b.commit[i] ^= 0x80;
            assert_eq!(b.open(&k, &header).unwrap_err(), Error::Decrypt);
        }
        for i in 0..NONCE_LEN {
            let mut b = s.clone();
            b.nonce[i] ^= 0x01;
            assert_eq!(b.open(&k, &header).unwrap_err(), Error::Decrypt);
        }
        for i in 0..s.ct.len() {
            let mut b = s.clone();
            b.ct[i] ^= 0x40;
            assert_eq!(b.open(&k, &header).unwrap_err(), Error::Decrypt);
        }
        for i in 0..header.len() {
            let mut a = header.clone();
            a[i] ^= 1;
            assert_eq!(s.open(&k, &a).unwrap_err(), Error::Decrypt);
        }
    }
}
