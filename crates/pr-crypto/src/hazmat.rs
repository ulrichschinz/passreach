// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! **Test-only** entry points (feature `test-vectors`, ADR 0541).
//!
//! Everything here bypasses a guarantee of the public API on purpose:
//! caller-chosen nonces and randomness (known-answer vectors), RFC-level
//! signature verification that accepts high-S (official vectors,
//! Wycheproof), and direct access to the component primitives (ACVP,
//! Wycheproof, differential tests, fuzzing, timing tests). A production
//! crate never enables the feature; `just crypto-feature-gate` checks the
//! dependency graph of every production crate.

use alloc::vec::Vec;
use zeroize::Zeroizing;

use crate::aead::{NONCE_LEN, derive, seal_with_nonce};
use crate::kem::{hybrid, mlkem};
use crate::sig::{RFC_SIGNATURE_MAX_LEN, m_prime_rfc};
use crate::{
    AeadSealed, Error, KEM_CT_LEN, KemPrivateKey, KemPublicKey, KemSharedSecret, SealedTo,
    SecretBytes, SigningKey, SymmetricKey, VerifyingKey,
};

pub use crate::kem::hpke_kem::{HpkeEncappedKey, HpkePrivateKey, HpkePublicKey, KEM_ID, PrKem};

// --- AEAD -----------------------------------------------------------------------

/// `aead_seal` with a caller-chosen nonce.
///
/// # Errors
/// As [`crate::aead_seal`] without [`Error::Rng`].
pub fn aead_seal_with_nonce(
    key: &SymmetricKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<AeadSealed, Error> {
    seal_with_nonce(key, nonce, aad, plaintext)
}

/// Intermediate values of `aead_seal`: `(h_aad, prk, k_enc, commit)`.
#[must_use]
pub fn aead_intermediates(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> ([u8; 32], [u8; 64], [u8; 32], [u8; 32]) {
    let d = derive(key, nonce, aad);
    (d.h_aad, *d.prk, *d.k_enc, d.commit)
}

/// HKDF-SHA-512 with an arbitrary `info` (Wycheproof, differential tests).
/// Production code uses [`crate::hkdf`] with a typed label.
///
/// # Errors
/// As [`crate::hkdf`].
pub fn hkdf_raw(
    ikm: &[u8],
    salt: &[u8],
    info_parts: &[&[u8]],
    out: &mut [u8],
) -> Result<(), Error> {
    crate::hkdf::hkdf_raw(ikm, salt, info_parts, out)
}

/// HKDF-Expand with an arbitrary `info`; see [`hkdf_raw`].
///
/// # Errors
/// As [`crate::hkdf_expand`].
pub fn hkdf_expand_raw(prk: &[u8], info_parts: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
    crate::hkdf::expand_raw(prk, info_parts, out)
}

// --- hybrid KEM and seal_to -----------------------------------------------------

/// `seal_to` with caller-chosen `info` bytes and encapsulation randomness
/// `m (32) ‖ seed_E (48)`.
///
/// # Errors
/// As [`crate::seal_to`].
pub fn seal_to_with_randomness(
    recipient: &KemPublicKey,
    info: &[u8],
    plaintext: &[u8],
    randomness: &[u8; 80],
) -> Result<SealedTo, Error> {
    crate::kem::seal_to_raw(recipient, info, plaintext, randomness)
}

/// `open_from` with caller-chosen `info` bytes.
///
/// # Errors
/// [`Error::Decrypt`].
pub fn open_from_info_bytes(
    recipient: &KemPrivateKey,
    info: &[u8],
    kem_ct: &[u8],
    sealed: &[u8],
) -> Result<SecretBytes, Error> {
    crate::kem::open_from_raw(recipient, info, kem_ct, sealed)
}

/// `kem_encap` with caller-chosen randomness `m ‖ seed_E`.
///
/// # Errors
/// As [`crate::kem_encap`].
pub fn kem_encap_with_randomness(
    recipient: &KemPublicKey,
    randomness: &[u8; 80],
) -> Result<(KemSharedSecret, [u8; KEM_CT_LEN]), Error> {
    crate::kem::encap_with_randomness(recipient, randomness)
}

/// `SHAKE256(seed, 112) = seed_PQ (64) ‖ seed_T (48)`.
#[must_use]
pub fn hybrid_expand_seed(seed: &[u8; 32]) -> ([u8; 64], [u8; 48]) {
    let (pq, t) = hybrid::expand_raw(seed);
    (*pq, *t)
}

/// `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)` (hpke-pq-05 §4).
#[must_use]
pub fn hpke_derive_seed(ikm: &[u8]) -> [u8; 32] {
    *crate::kem::hpke_kem::derive_seed(ikm)
}

/// Hybrid public key bytes without the `KemPublicKey` validation (for
/// parser fuzzing and negative tests).
///
/// # Errors
/// [`Error::InvalidKey`] if the P-384 part of the seed is invalid.
pub fn hybrid_public_key(seed: &[u8; 32]) -> Result<[u8; 1665], Error> {
    hybrid::public_key(seed)
}

/// Hybrid encapsulation on raw public key bytes (validates them).
///
/// # Errors
/// [`Error::InvalidKey`] or [`Error::Rng`].
pub fn hybrid_encaps_raw(
    ek: &[u8],
    randomness: &[u8; 80],
) -> Result<([u8; 1665], [u8; 32]), Error> {
    let (ct, ss) = hybrid::encaps_derand(ek, randomness)?;
    Ok((ct, *ss))
}

/// Hybrid decapsulation from a raw seed.
///
/// # Errors
/// [`Error::Decrypt`].
pub fn hybrid_decaps_raw(seed: &[u8; 32], ct: &[u8]) -> Result<[u8; 32], Error> {
    Ok(*hybrid::decaps(seed, ct)?)
}

// --- ML-KEM-1024 component (ACVP, Wycheproof, differential, timing) -------------

/// Why an ML-KEM input was rejected (Wycheproof asks for the kind, ADR 0301).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlKemReject {
    /// The input has the wrong length.
    Length,
    /// The FIPS 203 key check failed.
    KeyCheck,
}

/// ML-KEM-1024 `KeyGen_internal(d, z)`: `(ek, dk)` with `dk` the 3168-byte
/// expanded decapsulation key.
#[must_use]
pub fn mlkem_keygen(d_z: &[u8; 64]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let kp = libcrux_ml_kem::mlkem1024::generate_key_pair(*d_z);
    (kp.pk().to_vec(), Zeroizing::new(kp.sk().to_vec()))
}

/// ML-KEM-1024 `Encaps_internal(ek, m)` after the FIPS 203 key check.
///
/// # Errors
/// [`MlKemReject`].
pub fn mlkem_encaps(ek: &[u8], m: &[u8; 32]) -> Result<([u8; 1568], [u8; 32]), MlKemReject> {
    let ek: &[u8; mlkem::EK_LEN] = ek.try_into().map_err(|_| MlKemReject::Length)?;
    let (ct, ss) = mlkem::encaps(ek, m).ok_or(MlKemReject::KeyCheck)?;
    Ok((ct, *ss))
}

/// ML-KEM-1024 `Decaps` with an expanded 3168-byte `dk`, after the FIPS 203
/// decapsulation-key check (FIPS 203 §7.3 hash check, libcrux
/// `validate_private_key`).
///
/// # Errors
/// [`MlKemReject`].
pub fn mlkem_decaps_expanded(dk: &[u8], ct: &[u8]) -> Result<[u8; 32], MlKemReject> {
    use libcrux_ml_kem::mlkem1024::{MlKem1024Ciphertext, MlKem1024PrivateKey};
    let dk: &[u8; 3168] = dk.try_into().map_err(|_| MlKemReject::Length)?;
    let ct: &[u8; mlkem::CT_LEN] = ct.try_into().map_err(|_| MlKemReject::Length)?;
    let dk = MlKem1024PrivateKey::from(dk);
    let ct = MlKem1024Ciphertext::from(ct);
    if !libcrux_ml_kem::mlkem1024::validate_private_key(&dk, &ct) {
        return Err(MlKemReject::KeyCheck);
    }
    Ok(libcrux_ml_kem::mlkem1024::decapsulate(&dk, &ct))
}

/// ML-KEM-1024 `Decaps` with the key expanded from `d ‖ z` (the production
/// path inside the hybrid KEM).
///
/// # Errors
/// [`MlKemReject::Length`].
pub fn mlkem_decaps_seed(d_z: &[u8; 64], ct: &[u8]) -> Result<[u8; 32], MlKemReject> {
    let ct: &[u8; mlkem::CT_LEN] = ct.try_into().map_err(|_| MlKemReject::Length)?;
    Ok(*mlkem::decaps(d_z, ct))
}

/// FIPS 203 §7.2 encapsulation key check.
#[must_use]
pub fn mlkem_validate_ek(ek: &[u8]) -> bool {
    ek.try_into().is_ok_and(mlkem::validate_ek)
}

// --- signatures -------------------------------------------------------------------

/// PassReach `sign` with caller-chosen label bytes and randomness `rnd`
/// (32 for ML-DSA ‖ 48 for the RFC 6979 additional data).
///
/// # Errors
/// [`Error::InvalidInput`] for a bad label; [`Error::Signing`].
pub fn sign_with_rnd(
    key: &SigningKey,
    label: &[u8],
    msg: &[u8],
    rnd: &[u8; 80],
) -> Result<Vec<u8>, Error> {
    key.sign_bytes_label(label, msg, rnd)
}

/// PassReach `verify` with arbitrary label bytes.
///
/// # Errors
/// [`Error::BadSignature`].
pub fn verify_label_bytes(
    key: &VerifyingKey,
    label: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    key.verify_bytes_label(label, msg, sig)
}

/// RFC 10073 `Composite-ML-DSA.Sign(sk, M, ctx)` with fixed `rnd`
/// (low-S output).
///
/// # Errors
/// [`Error::InvalidInput`] if `ctx` is longer than 255 bytes; [`Error::Signing`].
pub fn sign_rfc(key: &SigningKey, m: &[u8], ctx: &[u8], rnd: &[u8; 80]) -> Result<Vec<u8>, Error> {
    let mp = m_prime_rfc(&[m], ctx).ok_or(Error::InvalidInput)?;
    key.sign_m_prime(&mp, rnd, RFC_SIGNATURE_MAX_LEN)
}

/// RFC 10073 `Composite-ML-DSA.Verify(pk, M, s, ctx)`. Canonical DER is
/// still required; `allow_high_s` accepts `s > n/2` as the RFC does.
#[must_use]
pub fn verify_rfc(
    key: &VerifyingKey,
    m: &[u8],
    ctx: &[u8],
    sig: &[u8],
    allow_high_s: bool,
) -> bool {
    m_prime_rfc(&[m], ctx)
        .is_some_and(|mp| key.check_m_prime(&mp, sig, RFC_SIGNATURE_MAX_LEN, !allow_high_s))
}

/// RFC 10073 §4.2 private key `mldsaSeed (32) ‖ ECPrivateKey DER (64)`.
///
/// # Errors
/// [`Error::InvalidKey`].
pub fn signing_key_from_rfc(sk: &[u8]) -> Result<SigningKey, Error> {
    const HEAD: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
    const TAIL: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    if sk.len() != 32 + HEAD.len() + 48 + TAIL.len() {
        return Err(Error::InvalidKey);
    }
    let (seed, rest) = sk.split_at(32);
    let (head, rest) = rest.split_at(HEAD.len());
    let (d, tail) = rest.split_at(48);
    if head != HEAD || tail != TAIL {
        return Err(Error::InvalidKey);
    }
    let mut seeds = Zeroizing::new([0u8; 80]);
    seeds[..32].copy_from_slice(seed);
    seeds[32..].copy_from_slice(d);
    SigningKey::from_seed_bytes(&seeds)
}

/// The ECDSA-P-384/SHA-384 component check on its own (Wycheproof):
/// uncompressed public point, canonical DER, optional low-S rule.
#[must_use]
pub fn ecdsa_p384_verify(public_point: &[u8], msg: &[u8], der: &[u8], allow_high_s: bool) -> bool {
    hybrid::parse_point(public_point).is_some_and(|pk| {
        let vk = p384::ecdsa::VerifyingKey::from(&pk);
        crate::sig::ecdsa_check(&vk, msg, der, !allow_high_s)
    })
}

/// P-384 ECDH as used by the hybrid KEM: strict uncompressed point parse,
/// `x` coordinate of `[sk]P`.
#[must_use]
pub fn p384_ecdh(sk: &[u8], public_point: &[u8]) -> Option<[u8; 48]> {
    let sk = p384::SecretKey::from_slice(sk).ok()?;
    let pk = hybrid::parse_point(public_point)?;
    let shared = p384::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    let mut out = [0u8; 48];
    out.copy_from_slice(shared.raw_secret_bytes());
    Some(out)
}

// --- Argon2 -----------------------------------------------------------------------

/// Argon2 variant for [`argon2`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Argon2Variant {
    /// Argon2d.
    D,
    /// Argon2i.
    I,
    /// Argon2id.
    Id,
}

/// Argon2 v1.3 with every RFC 9106 input free (vectors, differential test),
/// with the crate's own wiped block memory.
///
/// # Errors
/// [`Error::KdfParams`], [`Error::InvalidInput`], [`Error::OutOfMemory`].
#[allow(clippy::too_many_arguments, reason = "mirrors the RFC 9106 input list")]
pub fn argon2(
    variant: Argon2Variant,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
    out: &mut [u8],
) -> Result<(), Error> {
    let v = match variant {
        Argon2Variant::D => crate::argon::Variant::D,
        Argon2Variant::I => crate::argon::Variant::I,
        Argon2Variant::Id => crate::argon::Variant::Id,
    };
    crate::argon::argon2_raw(v, password, salt, secret, ad, m_kib, t, p, out)
}
