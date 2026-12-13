// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Composite signature RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` with the
//! PassReach profile (ADR 0302, protocol §3.4).
//!
//! ```text
//! M        = label ‖ 0x00 ‖ msg
//! M'       = "CompositeAlgorithmSignatures2025" ‖ "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
//!            ‖ 0x0C ‖ "passreach/v1" ‖ SHA-512(M)                       142 bytes
//! rnd      = 80 bytes from the CSPRNG
//! mldsaSig = ML-DSA-87.Sign(sk, M', ctx = Label, rnd[0..32])  hedged, pure    4627 bytes
//! ecSig    = DER(r, s), RFC 6979 with k' = rnd[32..80] over SHA-384(M'), low-S
//! sig      = mldsaSig ‖ ecSig; verified before it is returned
//! ```
//!
//! Verification is stricter than the RFC in encoding only: 4635 ≤ len ≤ 4730,
//! canonical DER with no trailing bytes, `s ≤ (n−1)/2`, uncompressed
//! on-curve public point. One error value.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use ecdsa::elliptic_curve::scalar::IsHigh;
use ecdsa::signature::hazmat::PrehashVerifier;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa87};
use sha2::{Digest, Sha384, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::fixed_rng::FixedRng;
use crate::hash::{HASH_LEN, KEY_ID_LEN, h, key_id};

/// RFC 10073 §2.2 prefix.
pub(crate) const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 §6 label of `id-MLDSA87-ECDSA-P384-SHA512`.
pub(crate) const RFC_LABEL: &[u8; 33] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
/// The PassReach application context `ctx` (ADR 0302 decision 2).
pub(crate) const PASSREACH_CTX: &[u8; 12] = b"passreach/v1";

const MLDSA_SEED_LEN: usize = 32;
const P384_SEED_LEN: usize = 48;
const MLDSA_PK_LEN: usize = 2592;
const MLDSA_SIG_LEN: usize = 4627;
const P384_PK_LEN: usize = 97;
/// Length of the stored signing key: ML-DSA seed ξ (32) ‖ P-384 scalar (48).
pub const SIGNING_SEED_LEN: usize = MLDSA_SEED_LEN + P384_SEED_LEN;
/// Length of a verifying key: ML-DSA-87 pk (2592) ‖ `0x04 ‖ X ‖ Y` (97).
pub const VERIFYING_KEY_LEN: usize = MLDSA_PK_LEN + P384_PK_LEN;
/// Shortest PassReach signature: 4627 + 8.
pub const SIGNATURE_MIN_LEN: usize = MLDSA_SIG_LEN + 8;
/// Longest PassReach signature: 4627 + 103 (low-S, ADR 0107).
pub const SIGNATURE_MAX_LEN: usize = MLDSA_SIG_LEN + 103;
/// Longest RFC 10073 signature (high-S allowed): 4731.
#[cfg_attr(
    not(feature = "test-vectors"),
    allow(dead_code, reason = "read by the test-vectors hazmat module")
)]
pub(crate) const RFC_SIGNATURE_MAX_LEN: usize = MLDSA_SIG_LEN + 104;
/// Length of `M'` with the 12-byte PassReach ctx.
const M_PRIME_LEN: usize = 32 + 33 + 1 + 12 + 64;
/// P-384 key seeds [`SigningKey::generate`] draws before it gives up.
const GENERATE_ATTEMPTS: usize = 8;

/// A registered signature label (`spec/labels.md`, "Used as: signature
/// label"). The constants live in [`crate::labels`]; the type keeps HKDF
/// and hash labels out of signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureLabel(&'static str);

impl SignatureLabel {
    pub(crate) const fn registered(label: &'static str) -> Self {
        Self(label)
    }

    /// The label string.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        self.0
    }
}

/// Label rule of ADR 0302 step 0: 1…255 bytes in `0x21..=0x7e`.
pub(crate) fn label_ok(label: &[u8]) -> bool {
    !label.is_empty() && label.len() <= 255 && label.iter().all(|b| (0x21..=0x7e).contains(b))
}

/// `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)` for an arbitrary ctx.
#[cfg_attr(
    not(feature = "test-vectors"),
    allow(dead_code, reason = "read by the test-vectors hazmat module")
)]
pub(crate) fn m_prime_rfc(m_parts: &[&[u8]], ctx: &[u8]) -> Option<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len()).ok()?;
    let mut ph = Sha512::new();
    for p in m_parts {
        ph.update(p);
    }
    let ph = ph.finalize();
    let mut m = Vec::with_capacity(PREFIX.len() + RFC_LABEL.len() + 1 + ctx.len() + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(RFC_LABEL);
    m.push(ctx_len);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&ph);
    Some(m)
}

/// `M'` of the PassReach profile: `M = label ‖ 0x00 ‖ msg`, ctx "passreach/v1".
pub(crate) fn m_prime(label: &[u8], msg: &[u8]) -> [u8; M_PRIME_LEN] {
    let mut ph = Sha512::new();
    ph.update(label);
    ph.update([0u8]);
    ph.update(msg);
    let ph = ph.finalize();
    let mut m = [0u8; M_PRIME_LEN];
    let mut w = 0;
    for part in [
        &PREFIX[..],
        &RFC_LABEL[..],
        &[12u8][..],
        &PASSREACH_CTX[..],
        &ph[..],
    ] {
        m[w..w + part.len()].copy_from_slice(part);
        w += part.len();
    }
    m
}

/// The ECDSA half: canonical DER `Ecdsa-Sig-Value`, `s` low if `low_s`,
/// valid over `SHA-384(m_prime)`.
pub(crate) fn ecdsa_check(
    vk: &p384::ecdsa::VerifyingKey,
    m_prime: &[u8],
    der: &[u8],
    low_s: bool,
) -> bool {
    if der.len() < 8 || der.len() > 104 {
        return false;
    }
    let Ok(sig) = p384::ecdsa::Signature::from_der(der) else {
        return false;
    };
    let canonical = sig.to_der().as_bytes() == der;
    let s_ok = !low_s || !bool::from(sig.s().is_high());
    canonical && s_ok && vk.verify_prehash(&Sha384::digest(m_prime), &sig).is_ok()
}

/// A composite verifying key (`IK_sig_pub`, `DK_sig_pub`, `SRV_sig_pub`).
#[derive(Clone)]
pub struct VerifyingKey {
    mldsa: ml_dsa::VerifyingKey<MlDsa87>,
    ec: p384::ecdsa::VerifyingKey,
    bytes: Box<[u8; VERIFYING_KEY_LEN]>,
}

impl VerifyingKey {
    /// Imports a public key: exactly 2689 bytes, byte 2592 is `0x04`, the
    /// P-384 point is on the curve.
    ///
    /// # Errors
    /// [`Error::InvalidKey`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let arr: &[u8; VERIFYING_KEY_LEN] = bytes.try_into().map_err(|_| Error::InvalidKey)?;
        let (m, e) = arr.split_at(MLDSA_PK_LEN);
        if e.first() != Some(&0x04) {
            return Err(Error::InvalidKey);
        }
        let enc = EncodedVerifyingKey::<MlDsa87>::try_from(m).map_err(|_| Error::InvalidKey)?;
        let mldsa = ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc);
        let ec = p384::ecdsa::VerifyingKey::from_sec1_bytes(e).map_err(|_| Error::InvalidKey)?;
        Ok(Self {
            mldsa,
            ec,
            bytes: Box::new(*arr),
        })
    }

    /// The 2689 bytes `mldsaPK ‖ 0x04 ‖ X ‖ Y`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; VERIFYING_KEY_LEN] {
        &self.bytes
    }

    /// `H(pub)`, the full hash (e.g. `server_id = H(srv_sig_pub)`).
    #[must_use]
    pub fn key_hash(&self) -> [u8; HASH_LEN] {
        h(&self.bytes[..])
    }

    /// `key_id = SHA-512(pub)[0..16]`.
    #[must_use]
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        key_id(&self.bytes[..])
    }

    /// Both components over a given `M'`; `max_len` and `low_s` select the
    /// PassReach profile or the RFC level.
    pub(crate) fn check_m_prime(
        &self,
        m_prime: &[u8],
        sig: &[u8],
        max_len: usize,
        low_s: bool,
    ) -> bool {
        if sig.len() < SIGNATURE_MIN_LEN || sig.len() > max_len {
            return false;
        }
        let (mldsa_sig, ec_sig) = sig.split_at(MLDSA_SIG_LEN);
        let mldsa_ok = EncodedSignature::<MlDsa87>::try_from(mldsa_sig)
            .ok()
            .and_then(|enc| ml_dsa::Signature::<MlDsa87>::decode(&enc))
            .is_some_and(|s| self.mldsa.verify_with_context(m_prime, RFC_LABEL, &s));
        let ec_ok = ecdsa_check(&self.ec, m_prime, ec_sig, low_s);
        mldsa_ok && ec_ok
    }

    /// `verify(sig_pub, label, msg, sig)`: both components must verify.
    ///
    /// # Errors
    /// [`Error::BadSignature`] for every failure, and nothing else.
    pub fn verify(&self, label: SignatureLabel, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_bytes_label(label.0.as_bytes(), msg, sig)
    }

    pub(crate) fn verify_bytes_label(
        &self,
        label: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        if !label_ok(label) {
            return Err(Error::BadSignature);
        }
        if self.check_m_prime(&m_prime(label, msg), sig, SIGNATURE_MAX_LEN, true) {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for VerifyingKey {}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey(key_id ")?;
        for b in self.key_id() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// A composite signing key: the stored seeds and the expanded keys.
///
/// Not `Clone`; `Debug` shows only the public `key_id`; seeds and expanded
/// keys are wiped on drop (`ml-dsa` and `p384` wipe their own types).
pub struct SigningKey {
    seeds: Zeroizing<[u8; SIGNING_SEED_LEN]>,
    mldsa: Box<ExpandedSigningKey<MlDsa87>>,
    ec: p384::ecdsa::SigningKey,
    public: VerifyingKey,
}

impl SigningKey {
    /// Generates a key from two independent CSPRNG draws: the ML-DSA seed
    /// (32 bytes) and the P-384 scalar (48 bytes), the latter drawn again
    /// while it is 0 or ≥ n (never reduced, never derived from the other).
    ///
    /// # Errors
    /// [`Error::Rng`] if the generator fails, or if 8 scalar draws in a row
    /// are out of range (a broken generator; probability about 2^-1520).
    pub fn generate() -> Result<Self, Error> {
        let mut seeds = Zeroizing::new([0u8; SIGNING_SEED_LEN]);
        crate::rng::fill(&mut seeds[..MLDSA_SEED_LEN])?;
        for _ in 0..GENERATE_ATTEMPTS {
            crate::rng::fill(&mut seeds[MLDSA_SEED_LEN..])?;
            if p384::ecdsa::SigningKey::from_slice(&seeds[MLDSA_SEED_LEN..]).is_ok() {
                return Self::from_seed_bytes(&seeds);
            }
        }
        Err(Error::Rng)
    }

    /// Loads a key from its 80 stored bytes `mldsa_seed ‖ p384_seed`.
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if the P-384 scalar is 0 or ≥ n.
    pub fn from_seed_bytes(seeds: &[u8; SIGNING_SEED_LEN]) -> Result<Self, Error> {
        let (xi, d) = seeds.split_at(MLDSA_SEED_LEN);
        let ec = p384::ecdsa::SigningKey::from_slice(d).map_err(|_| Error::InvalidKey)?;
        let xi: &ml_dsa::B32 = xi.try_into().map_err(|_| Error::InvalidKey)?;
        let mldsa = Box::new(ExpandedSigningKey::<MlDsa87>::from_seed(xi));
        let mldsa_vk = mldsa.verifying_key();

        let mut bytes = Box::new([0u8; VERIFYING_KEY_LEN]);
        bytes[..MLDSA_PK_LEN].copy_from_slice(&mldsa_vk.encode());
        let point = ec.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        if point.len() != P384_PK_LEN {
            return Err(Error::InvalidKey);
        }
        bytes[MLDSA_PK_LEN..].copy_from_slice(point);
        let mut s = Zeroizing::new([0u8; SIGNING_SEED_LEN]);
        s.copy_from_slice(seeds);
        Ok(Self {
            seeds: s,
            mldsa,
            public: VerifyingKey {
                mldsa: mldsa_vk,
                ec: *ec.verifying_key(),
                bytes,
            },
            ec,
        })
    }

    /// The 80 stored bytes, for an envelope. Wiped when dropped.
    #[must_use]
    pub fn to_seed_bytes(&self) -> Zeroizing<[u8; SIGNING_SEED_LEN]> {
        Zeroizing::new(*self.seeds)
    }

    /// The matching public key.
    #[must_use]
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.public
    }

    /// Signs `M'` with fixed randomness `rnd` and verifies the result.
    pub(crate) fn sign_m_prime(
        &self,
        m_prime: &[u8],
        rnd: &[u8; SIGNING_SEED_LEN],
        max_len: usize,
    ) -> Result<Vec<u8>, Error> {
        let (r_mldsa, r_ec) = rnd.split_at(MLDSA_SEED_LEN);
        let r_mldsa: &[u8; 32] = r_mldsa.try_into().map_err(|_| Error::Signing)?;
        let mut fixed = FixedRng::new(r_mldsa);
        let mldsa_sig = self
            .mldsa
            .sign_randomized(m_prime, RFC_LABEL, &mut fixed)
            .map_err(|_| Error::Signing)?;
        if !fixed.exactly_used() {
            return Err(Error::Signing);
        }
        let digest = Sha384::digest(m_prime);
        let (ec_sig, _) = ecdsa::hazmat::sign_prehashed_rfc6979::<p384::NistP384, Sha384>(
            self.ec.as_nonzero_scalar(),
            &digest,
            r_ec,
        );
        let ec_der = ec_sig.normalize_s().to_der();
        let mut sig = Vec::with_capacity(MLDSA_SIG_LEN + ec_der.len());
        sig.extend_from_slice(&mldsa_sig.encode());
        sig.extend_from_slice(ec_der.as_bytes());
        #[cfg(test)]
        if crate::fault::take_corrupt_signature()
            && let Some(b) = sig.get_mut(100)
        {
            *b ^= 1;
        }
        if !self.public.check_m_prime(m_prime, &sig, max_len, true) {
            sig.zeroize();
            return Err(Error::Signing);
        }
        Ok(sig)
    }

    pub(crate) fn sign_bytes_label(
        &self,
        label: &[u8],
        msg: &[u8],
        rnd: &[u8; SIGNING_SEED_LEN],
    ) -> Result<Vec<u8>, Error> {
        if !label_ok(label) {
            return Err(Error::InvalidInput);
        }
        self.sign_m_prime(&m_prime(label, msg), rnd, SIGNATURE_MAX_LEN)
    }

    /// `sign(sig_priv, label, msg) -> sig` (ADR 0302): hedged ML-DSA-87 and
    /// hedged ECDSA from 80 fresh random bytes, low-S, canonical DER, and
    /// verified before it is returned.
    ///
    /// # Errors
    /// [`Error::Rng`] (nothing is signed) or [`Error::Signing`].
    pub fn sign(&self, label: SignatureLabel, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rnd = Zeroizing::new([0u8; SIGNING_SEED_LEN]);
        crate::rng::fill(&mut rnd[..])?;
        self.sign_bytes_label(label.0.as_bytes(), msg, &rnd)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey(<redacted>, public {:?})", self.public)
    }
}

/// `sign(sig_priv, label, msg) -> sig`; see [`SigningKey::sign`].
///
/// # Errors
/// As [`SigningKey::sign`].
pub fn sign(key: &SigningKey, label: SignatureLabel, msg: &[u8]) -> Result<Vec<u8>, Error> {
    key.sign(label, msg)
}

/// `verify(sig_pub, label, msg, sig)`; see [`VerifyingKey::verify`].
///
/// # Errors
/// [`Error::BadSignature`] for every failure.
pub fn verify(
    key: &VerifyingKey,
    label: SignatureLabel,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    key.verify(label, msg, sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::labels::{CHAIN, COMMIT};
    use alloc::format;

    /// The checks before a signature is released: a signature corrupted
    /// after signing (a fault attack) fails the self-verification, and an
    /// ML-DSA signer that drew fewer or more than the 32 drawn bytes is
    /// refused. Nothing is returned in either case (C-01 critique r2, m4).
    #[test]
    fn sign_refuses_a_faulty_signature_or_rng_use() {
        use crate::fault::{FixedRngFault, with_corrupt_signature, with_fixed_rng_fault};
        let sk = SigningKey::from_seed_bytes(&[5; SIGNING_SEED_LEN]).unwrap();
        let ok = sk.sign(CHAIN, b"m").unwrap();
        verify(sk.verifying_key(), CHAIN, b"m", &ok).unwrap();
        assert_eq!(
            with_corrupt_signature(|| sk.sign(CHAIN, b"m")).unwrap_err(),
            Error::Signing
        );
        for f in [FixedRngFault::Short, FixedRngFault::Over] {
            assert_eq!(
                with_fixed_rng_fault(f, || sk.sign(CHAIN, b"m")).unwrap_err(),
                Error::Signing,
                "{f:?}"
            );
        }
        // The switches are one-shot: signing works again.
        let again = sk.sign(CHAIN, b"m").unwrap();
        verify(sk.verifying_key(), CHAIN, b"m", &again).unwrap();
    }

    #[test]
    fn sign_verify_and_lengths() {
        let sk = SigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let sig = sk.sign(CHAIN, b"entry").unwrap();
        assert!((SIGNATURE_MIN_LEN..=SIGNATURE_MAX_LEN).contains(&sig.len()));
        assert_eq!(verify(vk, CHAIN, b"entry", &sig), Ok(()));
        assert_eq!(verify(vk, COMMIT, b"entry", &sig), Err(Error::BadSignature));
        assert_eq!(verify(vk, CHAIN, b"entrY", &sig), Err(Error::BadSignature));
        let vk2 = VerifyingKey::from_bytes(vk.as_bytes()).unwrap();
        assert_eq!(&vk2, vk);
        assert_eq!(vk2.key_id()[..], vk2.key_hash()[..16]);
        // Hedged: two signatures differ.
        assert_ne!(sign(&sk, CHAIN, b"entry").unwrap(), sig);
        let d = format!("{sk:?}");
        assert!(d.starts_with("SigningKey(<redacted>, public VerifyingKey(key_id "));
    }

    #[test]
    fn seeds_round_trip() {
        let sk = SigningKey::generate().unwrap();
        let again = SigningKey::from_seed_bytes(&sk.to_seed_bytes()).unwrap();
        assert_eq!(again.verifying_key(), sk.verifying_key());
        let mut bad = *sk.to_seed_bytes();
        bad[32..].fill(0);
        assert_eq!(
            SigningKey::from_seed_bytes(&bad).unwrap_err(),
            Error::InvalidKey
        );
        bad[32..].fill(0xff);
        assert_eq!(
            SigningKey::from_seed_bytes(&bad).unwrap_err(),
            Error::InvalidKey
        );
    }

    #[test]
    fn rng_failure_signs_nothing() {
        let sk = SigningKey::from_seed_bytes(&[3; 80]).unwrap();
        assert_eq!(
            crate::rng::fail::with_failing_rng(|| sk.sign(CHAIN, b"m")).unwrap_err(),
            Error::Rng
        );
        assert_eq!(
            crate::rng::fail::with_failing_rng(SigningKey::generate).unwrap_err(),
            Error::Rng
        );
    }

    /// ADR 0302 requirement 3: two independent draws; the P-384 draw is
    /// repeated while it is 0 or ≥ n (never reduced), the ML-DSA seed is
    /// drawn once and kept; a broken generator is an error.
    #[test]
    fn generate_redraws_the_p384_seed_and_never_reduces_it() {
        use crate::rng::fail::with_scripted_rng;
        use std::vec::Vec;
        const N: [u8; 48] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81,
            0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec,
            0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
        ];
        let mut n_minus_1 = N;
        n_minus_1[47] -= 1;
        let mldsa = [0x11u8; 32];
        let good = [0x22u8; 48];
        // 0, n, 0xff…ff are rejected; n − 1 is the largest valid scalar.
        for valid in [good, n_minus_1, {
            let mut one = [0u8; 48];
            one[47] = 1;
            one
        }] {
            let script: Vec<u8> = [&mldsa[..], &[0u8; 48], &N, &[0xff; 48], &valid].concat();
            let sk = with_scripted_rng(script, SigningKey::generate).unwrap();
            let seeds = sk.to_seed_bytes();
            assert_eq!(
                seeds[..32],
                mldsa,
                "ML-DSA seed is the first draw, not redrawn"
            );
            assert_eq!(
                seeds[32..],
                valid,
                "P-384 seed is the first valid draw, unreduced"
            );
        }
        // Eight invalid draws in a row: the generator is broken.
        let script: Vec<u8> = [&mldsa[..], &[0u8; 48 * 8]].concat();
        assert_eq!(
            with_scripted_rng(script, SigningKey::generate).unwrap_err(),
            Error::Rng
        );
        // A generator that stops part-way is an error, too.
        assert_eq!(
            with_scripted_rng(mldsa.to_vec(), SigningKey::generate).unwrap_err(),
            Error::Rng
        );
    }

    #[test]
    fn labels_are_checked() {
        assert!(label_ok(b"passreach/v1/chain"));
        assert!(!label_ok(b""));
        assert!(!label_ok(b"with space"));
        assert!(!label_ok(&[b'a'; 256]));
        assert!(label_ok(&[b'a'; 255]));
        let sk = SigningKey::from_seed_bytes(&[4; 80]).unwrap();
        assert_eq!(
            sk.sign_bytes_label(b"bad label", b"m", &[0; 80])
                .unwrap_err(),
            Error::InvalidInput
        );
        let sig = sk.sign_bytes_label(b"ok", b"m", &[0; 80]).unwrap();
        assert_eq!(
            sk.verifying_key().verify_bytes_label(b"o k", b"m", &sig),
            Err(Error::BadSignature)
        );
        assert!(m_prime_rfc(&[], &[0; 256]).is_none());
    }

    /// `M = label ‖ 0x00 ‖ msg` is unambiguous only because a label never
    /// contains 0x00: a signature over (`a`, `b\0c`) has the same `M` as
    /// (`a\0b`, `c`) and must not verify as the latter.
    #[test]
    fn label_message_boundary_is_not_shiftable() {
        let sk = SigningKey::from_seed_bytes(&[6; 80]).unwrap();
        let vk = sk.verifying_key();
        let sig = sk.sign_bytes_label(b"a", b"b\0c", &[0; 80]).unwrap();
        assert_eq!(vk.verify_bytes_label(b"a", b"b\0c", &sig), Ok(()));
        assert_eq!(m_prime(b"a", b"b\0c"), m_prime(b"a\0b", b"c"));
        assert_eq!(
            vk.verify_bytes_label(b"a\0b", b"c", &sig),
            Err(Error::BadSignature)
        );
        assert_eq!(
            sk.sign_bytes_label(b"a\0b", b"c", &[0; 80]).unwrap_err(),
            Error::InvalidInput
        );
    }

    #[test]
    fn key_import_rejections() {
        let sk = SigningKey::from_seed_bytes(&[5; 80]).unwrap();
        let good = *sk.verifying_key().as_bytes();
        assert!(VerifyingKey::from_bytes(&good[..2688]).is_err());
        let mut c = good;
        c[2592] = 0x02;
        assert_eq!(VerifyingKey::from_bytes(&c).unwrap_err(), Error::InvalidKey);
        let mut off = good;
        off[2688] ^= 1;
        assert_eq!(
            VerifyingKey::from_bytes(&off).unwrap_err(),
            Error::InvalidKey
        );
    }
}
