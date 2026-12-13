// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `seal_to` / `open_from`: single-shot HPKE Base mode (RFC 9180 §6.1) with
//! KEM MLKEM1024-P384 (`0x0051`, our own `hpke::Kem` over libcrux), KDF
//! HKDF-SHA-512 (`0x0003`) and AEAD ChaCha20-Poly1305 (`0x0003`); empty AAD,
//! one message per encapsulation (ADR 0303, protocol §3.3).
//!
//! `info` is always `enc(SealInfo)`, built by this module from the typed
//! [`SealInfo`]: it names the recipient by the full `H(kem_pub)` (ADR 0303
//! rule 3a, because neither the combiner nor HPKE Base binds `ek_PQ`).
//! `seal_to` refuses a `SealInfo` that names another key.
//!
//! **A `seal_to` output is never trusted on its own** (HPKE Base does not
//! authenticate the sender): every use names its authentication (rotation
//! grant: protocol §8.2; vault-key grant: §12).

use alloc::vec::Vec;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha512;
use hpke::{OpModeR, OpModeS, Serializable};
use zeroize::{Zeroize, Zeroizing};

use super::hpke_kem::{HpkeEncappedKey, HpkePrivateKey, HpkePublicKey, PrKem};
use super::{KEM_CT_LEN, KemPrivateKey, KemPublicKey, hybrid};
use crate::fixed_rng::FixedRng;
use crate::hash::HASH_LEN;
use crate::labels::{SEAL_REKEY, SEAL_VAULT_KEY};
use crate::{Error, SUITE_ID, SecretBytes};

/// Upper bound for `info`. `hpke` panics for `info.len() + 5 ≥ 2^16`; this
/// wrapper stays far below. `enc(SealInfo)` is at most 92 bytes.
pub const MAX_SEAL_INFO_LEN: usize = 4096;
/// Largest plaintext of `seal_to`: 65 520 bytes, so that `sealed` stays
/// within the CDDL cap of `SealedTo` (`bstr .size (16..65536)`). Both uses
/// of suite 0 are far smaller (`crate::limits::REKEY_GRANT`,
/// `crate::limits::VAULT_KEY`); callers pass those to
/// [`open_from_bounded`] (SCR-07 item 3).
pub const MAX_SEAL_TO_PLAINTEXT_LEN: usize = 65_536 - SEAL_TO_OVERHEAD;
/// `sealed.len() − plaintext.len()`: the Poly1305 tag.
pub const SEAL_TO_OVERHEAD: usize = 16;

/// The registered `seal_to` labels (`spec/labels.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SealLabel {
    /// `passreach/v1/seal/rekey`: rotation grant to a device (protocol §8.2).
    Rekey,
    /// `passreach/v1/seal/vault-key`: shared vault key to a member (§12).
    VaultKey,
}

impl SealLabel {
    /// The label string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            SealLabel::Rekey => SEAL_REKEY,
            SealLabel::VaultKey => SEAL_VAULT_KEY,
        }
    }
}

/// `SealInfo = [suite, "seal-info", label, recipient_key_hash, scope, epoch]`
/// (`spec/cddl/00-common.cddl`), the HPKE `info` of every `seal_to`.
///
/// Build it only from fields the grant's authentication covers, and on the
/// receiving side recompute it from authenticated data and try exactly that
/// value (ADR 0303 rule 3b).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SealInfo {
    label: SealLabel,
    recipient_key_hash: [u8; HASH_LEN],
    scope: [u8; 16],
    epoch: u32,
}

impl SealInfo {
    /// `SealInfo` for `recipient`: `scope` is the `account_id` (rekey) or the
    /// `vault_id` (vault key).
    #[must_use]
    pub fn new(label: SealLabel, recipient: &KemPublicKey, scope: [u8; 16], epoch: u32) -> Self {
        Self::from_key_hash(label, recipient.key_hash(), scope, epoch)
    }

    /// `SealInfo` from an already computed `H(recipient kem_pub)`.
    #[must_use]
    pub fn from_key_hash(
        label: SealLabel,
        recipient_key_hash: [u8; HASH_LEN],
        scope: [u8; 16],
        epoch: u32,
    ) -> Self {
        Self {
            label,
            recipient_key_hash,
            scope,
            epoch,
        }
    }

    /// The label.
    #[must_use]
    pub fn label(&self) -> SealLabel {
        self.label
    }

    /// `H(recipient kem_pub)`.
    #[must_use]
    pub fn recipient_key_hash(&self) -> &[u8; HASH_LEN] {
        &self.recipient_key_hash
    }

    /// `account_id` or `vault_id`.
    #[must_use]
    pub fn scope(&self) -> &[u8; 16] {
        &self.scope
    }

    /// The epoch.
    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Deterministic CBOR (protocol §2.1) of the array.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        out.push(0x86); // array(6)
        cbor_uint(&mut out, 0, SUITE_ID);
        cbor_head(&mut out, 3, 9);
        out.extend_from_slice(b"seal-info");
        let label = self.label.as_str().as_bytes();
        cbor_head(&mut out, 3, label.len() as u64);
        out.extend_from_slice(label);
        cbor_head(&mut out, 2, HASH_LEN as u64);
        out.extend_from_slice(&self.recipient_key_hash);
        cbor_head(&mut out, 2, 16);
        out.extend_from_slice(&self.scope);
        cbor_uint(&mut out, 0, u64::from(self.epoch));
        out
    }
}

/// CBOR head in shortest form (RFC 8949 §4.2.1).
fn cbor_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    // Each arm checks the range of `n`, so every `as` below is exact.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "ranges checked by the match"
    )]
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend_from_slice(&[m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

fn cbor_uint(out: &mut Vec<u8>, major: u8, n: u64) {
    cbor_head(out, major, n);
}

/// Output of [`seal_to`]: `SealedTo = [kem_ct (1665), sealed]` (protocol §3.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedTo {
    /// HPKE `enc` = the hybrid KEM ciphertext.
    pub kem_ct: [u8; KEM_CT_LEN],
    /// ChaCha20-Poly1305 ciphertext with its 16-byte tag.
    pub sealed: Vec<u8>,
}

#[cfg_attr(
    not(feature = "test-vectors"),
    allow(
        dead_code,
        reason = "read by the test-vectors hazmat module and the tests"
    )
)]
pub(crate) fn seal_to_raw(
    recipient: &KemPublicKey,
    info: &[u8],
    plaintext: &[u8],
    randomness: &[u8; hybrid::RANDOMNESS_LEN],
) -> Result<SealedTo, Error> {
    seal_to_raw_bounded(
        recipient,
        info,
        plaintext,
        randomness,
        MAX_SEAL_TO_PLAINTEXT_LEN,
    )
}

fn seal_to_raw_bounded(
    recipient: &KemPublicKey,
    info: &[u8],
    plaintext: &[u8],
    randomness: &[u8; hybrid::RANDOMNESS_LEN],
    max_plaintext_len: usize,
) -> Result<SealedTo, Error> {
    if info.len() > MAX_SEAL_INFO_LEN
        || plaintext.len() > max_plaintext_len.min(MAX_SEAL_TO_PLAINTEXT_LEN)
    {
        return Err(Error::InvalidInput);
    }
    let pk = HpkePublicKey(recipient.0.clone());
    let mut rng = FixedRng::new(randomness);
    let r = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha512, PrKem>(
        &OpModeS::Base,
        &pk,
        info,
        plaintext,
        b"",
        &mut rng,
    );
    let (enc, mut sealed) = match r {
        Ok(v) => v,
        // The only encapsulation failure for a validated key is an invalid
        // ephemeral scalar (2^-190): treat as an RNG problem.
        Err(_) => return Err(Error::Rng),
    };
    if !rng.exactly_used() {
        sealed.zeroize();
        return Err(Error::Rng);
    }
    let mut kem_ct = [0u8; KEM_CT_LEN];
    enc.write_exact(&mut kem_ct);
    Ok(SealedTo { kem_ct, sealed })
}

#[cfg_attr(
    not(feature = "test-vectors"),
    allow(
        dead_code,
        reason = "read by the test-vectors hazmat module and the tests"
    )
)]
pub(crate) fn open_from_raw(
    recipient: &KemPrivateKey,
    info: &[u8],
    kem_ct: &[u8],
    sealed: &[u8],
) -> Result<SecretBytes, Error> {
    open_from_raw_bounded(recipient, info, kem_ct, sealed, MAX_SEAL_TO_PLAINTEXT_LEN)
}

fn open_from_raw_bounded(
    recipient: &KemPrivateKey,
    info: &[u8],
    kem_ct: &[u8],
    sealed: &[u8],
    max_plaintext_len: usize,
) -> Result<SecretBytes, Error> {
    if info.len() > MAX_SEAL_INFO_LEN
        || kem_ct.len() != KEM_CT_LEN
        || sealed.len() < SEAL_TO_OVERHEAD
        || sealed.len() - SEAL_TO_OVERHEAD > max_plaintext_len.min(MAX_SEAL_TO_PLAINTEXT_LEN)
    {
        return Err(Error::Decrypt);
    }
    let enc: &[u8; KEM_CT_LEN] = kem_ct.try_into().map_err(|_| Error::Decrypt)?;
    let enc = HpkeEncappedKey(alloc::boxed::Box::new(*enc));
    let sk = HpkePrivateKey {
        seed: Zeroizing::new(*recipient.seed()),
        pk: recipient.public_key().0.clone(),
    };
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha512, PrKem>(
        &OpModeR::Base,
        &sk,
        &enc,
        info,
        sealed,
        b"",
    )
    .map(SecretBytes::new)
    .map_err(|_| Error::Decrypt)
}

/// `seal_to(recipient_kem_pub, info, plaintext) -> { kem_ct, sealed }`.
///
/// `info` must name `recipient` (same `H(kem_pub)`). Encapsulation
/// randomness (80 bytes) comes from the OS CSPRNG.
///
/// # Errors
/// [`Error::InvalidInput`] if `info` names another key or `plaintext` is
/// longer than [`MAX_SEAL_TO_PLAINTEXT_LEN`]; [`Error::Rng`].
pub fn seal_to(
    recipient: &KemPublicKey,
    info: &SealInfo,
    plaintext: &[u8],
) -> Result<SealedTo, Error> {
    seal_to_bounded(recipient, info, plaintext, MAX_SEAL_TO_PLAINTEXT_LEN)
}

/// [`seal_to`] with the plaintext bound of the use (`max_plaintext_len`, at
/// most [`MAX_SEAL_TO_PLAINTEXT_LEN`]; see [`crate::limits`]).
///
/// # Errors
/// As [`seal_to`]; [`Error::InvalidInput`] also if `plaintext` is longer
/// than `max_plaintext_len`.
pub fn seal_to_bounded(
    recipient: &KemPublicKey,
    info: &SealInfo,
    plaintext: &[u8],
    max_plaintext_len: usize,
) -> Result<SealedTo, Error> {
    if info.recipient_key_hash != recipient.key_hash() {
        return Err(Error::InvalidInput);
    }
    let mut r = Zeroizing::new([0u8; hybrid::RANDOMNESS_LEN]);
    crate::rng::fill(&mut r[..])?;
    seal_to_raw_bounded(recipient, &info.encode(), plaintext, &r, max_plaintext_len)
}

/// Opens the output of [`seal_to`] with the recipient's private key and the
/// `SealInfo` recomputed from authenticated data.
///
/// The plaintext is returned in a zeroizing buffer.
///
/// # Errors
/// [`Error::Decrypt`] for every failure (also if `info` names another key),
/// and nothing else.
pub fn open_from(
    recipient: &KemPrivateKey,
    info: &SealInfo,
    kem_ct: &[u8],
    sealed: &[u8],
) -> Result<SecretBytes, Error> {
    open_from_bounded(recipient, info, kem_ct, sealed, MAX_SEAL_TO_PLAINTEXT_LEN)
}

/// [`open_from`] with the plaintext bound of the use (`max_plaintext_len`,
/// at most [`MAX_SEAL_TO_PLAINTEXT_LEN`]; see [`crate::limits`]): a
/// `sealed` longer than `max_plaintext_len` + 16 is refused before the
/// decapsulation runs (SCR-07 item 3).
///
/// # Errors
/// [`Error::Decrypt`] for every failure, and nothing else.
pub fn open_from_bounded(
    recipient: &KemPrivateKey,
    info: &SealInfo,
    kem_ct: &[u8],
    sealed: &[u8],
    max_plaintext_len: usize,
) -> Result<SecretBytes, Error> {
    if info.recipient_key_hash != recipient.public_key().key_hash() {
        return Err(Error::Decrypt);
    }
    open_from_raw_bounded(recipient, &info.encode(), kem_ct, sealed, max_plaintext_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    fn info_for(pk: &KemPublicKey) -> SealInfo {
        SealInfo::new(SealLabel::Rekey, pk, [7; 16], 1)
    }

    #[test]
    fn round_trip() {
        let sk = KemPrivateKey::generate().unwrap();
        let info = info_for(sk.public_key());
        for len in [0usize, 1, 32, 64, 1000] {
            let pt = vec![0x42; len];
            let s = seal_to(sk.public_key(), &info, &pt).unwrap();
            assert_eq!(s.sealed.len(), len + SEAL_TO_OVERHEAD);
            assert_eq!(
                open_from(&sk, &info, &s.kem_ct, &s.sealed)
                    .unwrap()
                    .expose(),
                &pt[..]
            );
        }
    }

    #[test]
    fn wrong_info_key_or_bytes_is_decrypt() {
        let sk = KemPrivateKey::from_seed(&[3; 32]).unwrap();
        let other = KemPrivateKey::from_seed(&[4; 32]).unwrap();
        let info = info_for(sk.public_key());
        let s = seal_to(sk.public_key(), &info, b"grant").unwrap();
        // Another recipient key in SealInfo: refused when sealing and opening.
        let wrong = info_for(other.public_key());
        assert_eq!(
            seal_to(sk.public_key(), &wrong, b"x").unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            open_from(&sk, &wrong, &s.kem_ct, &s.sealed).unwrap_err(),
            Error::Decrypt
        );
        assert_eq!(
            open_from(&other, &info, &s.kem_ct, &s.sealed).unwrap_err(),
            Error::Decrypt
        );
        // Other scope, epoch, label.
        for i in [
            SealInfo::new(SealLabel::VaultKey, sk.public_key(), [7; 16], 1),
            SealInfo::new(SealLabel::Rekey, sk.public_key(), [8; 16], 1),
            SealInfo::new(SealLabel::Rekey, sk.public_key(), [7; 16], 2),
        ] {
            assert_eq!(
                open_from(&sk, &i, &s.kem_ct, &s.sealed).unwrap_err(),
                Error::Decrypt
            );
        }
        assert_eq!(
            open_from(&sk, &info, &s.kem_ct[..1664], &s.sealed).unwrap_err(),
            Error::Decrypt
        );
        assert_eq!(
            open_from(&sk, &info, &s.kem_ct, &s.sealed[..15]).unwrap_err(),
            Error::Decrypt
        );
        assert!(open_from_raw(&sk, &[0; MAX_SEAL_INFO_LEN + 1], &s.kem_ct, &s.sealed).is_err());
    }

    /// A sender that bypasses `seal_to`'s own check seals to key A with a
    /// `SealInfo` that names another recipient key hash. HPKE opens it (the
    /// info bytes match), so only `open_from`'s key-hash check stops a client
    /// from accepting a grant addressed to another key (C-01 critique r2 m1).
    #[test]
    fn open_from_refuses_info_naming_another_key_hash() {
        let sk = KemPrivateKey::from_seed(&[3; 32]).unwrap();
        for info in [
            SealInfo::from_key_hash(SealLabel::Rekey, [0xee; 32], [1; 16], 7),
            SealInfo::new(
                SealLabel::VaultKey,
                KemPrivateKey::from_seed(&[4; 32]).unwrap().public_key(),
                [1; 16],
                7,
            ),
        ] {
            let s = seal_to_raw(sk.public_key(), &info.encode(), b"grant", &[9; 80]).unwrap();
            // Control: the ciphertext itself is valid for these info bytes.
            assert_eq!(
                open_from_raw(&sk, &info.encode(), &s.kem_ct, &s.sealed)
                    .unwrap()
                    .expose(),
                b"grant"
            );
            assert_eq!(
                open_from(&sk, &info, &s.kem_ct, &s.sealed).unwrap_err(),
                Error::Decrypt
            );
            assert_eq!(
                open_from_bounded(&sk, &info, &s.kem_ct, &s.sealed, 5).unwrap_err(),
                Error::Decrypt
            );
        }
    }

    #[test]
    fn bounded_seal_and_open() {
        use crate::limits::{REKEY_GRANT, VAULT_KEY};
        let sk = KemPrivateKey::from_seed(&[6; 32]).unwrap();
        let info = info_for(sk.public_key());
        let s = seal_to_bounded(sk.public_key(), &info, &[7; 32], VAULT_KEY).unwrap();
        assert_eq!(s.sealed.len(), 48);
        assert_eq!(
            seal_to_bounded(sk.public_key(), &info, &[7; 33], VAULT_KEY).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            open_from_bounded(&sk, &info, &s.kem_ct, &s.sealed, VAULT_KEY)
                .unwrap()
                .expose(),
            &[7; 32]
        );
        assert_eq!(
            open_from_bounded(&sk, &info, &s.kem_ct, &s.sealed, 31).unwrap_err(),
            Error::Decrypt
        );
        let g = seal_to(sk.public_key(), &info, &[1; REKEY_GRANT]).unwrap();
        assert!(open_from_bounded(&sk, &info, &g.kem_ct, &g.sealed, REKEY_GRANT).is_ok());
        assert!(open_from_bounded(&sk, &info, &g.kem_ct, &g.sealed, REKEY_GRANT - 1).is_err());
        // The generic cap is the CDDL cap of SealedTo.sealed (65 536).
        assert_eq!(MAX_SEAL_TO_PLAINTEXT_LEN + SEAL_TO_OVERHEAD, 65_536);
        let max = seal_to(sk.public_key(), &info, &vec![2; MAX_SEAL_TO_PLAINTEXT_LEN]).unwrap();
        assert_eq!(max.sealed.len(), 65_536);
        assert!(open_from_bounded(&sk, &info, &max.kem_ct, &max.sealed, usize::MAX).is_ok());
        let mut over = max.sealed.clone();
        over.push(0);
        assert_eq!(
            open_from(&sk, &info, &max.kem_ct, &over).unwrap_err(),
            Error::Decrypt
        );
    }

    /// `seal_to` refuses a result whose HPKE encapsulation drew fewer or
    /// more than the 80 drawn bytes (C-01 critique round 2, m4).
    #[test]
    fn seal_refuses_inexact_use_of_the_drawn_randomness() {
        use crate::fault::{FixedRngFault, with_fixed_rng_fault};
        let sk = KemPrivateKey::from_seed(&[5; 32]).unwrap();
        let info = info_for(sk.public_key());
        for f in [FixedRngFault::Short, FixedRngFault::Over] {
            assert_eq!(
                with_fixed_rng_fault(f, || seal_to(sk.public_key(), &info, b"x")).unwrap_err(),
                Error::Rng,
                "{f:?}"
            );
        }
        let s = seal_to(sk.public_key(), &info, b"x").unwrap();
        assert_eq!(
            open_from(&sk, &info, &s.kem_ct, &s.sealed)
                .unwrap()
                .expose(),
            b"x"
        );
    }

    #[test]
    fn sender_limits_and_rng() {
        let sk = KemPrivateKey::from_seed(&[5; 32]).unwrap();
        let info = info_for(sk.public_key());
        let r = [9u8; 80];
        assert_eq!(
            seal_to_raw(sk.public_key(), &[0; MAX_SEAL_INFO_LEN + 1], b"", &r).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            seal_to_raw(
                sk.public_key(),
                b"",
                &vec![0; MAX_SEAL_TO_PLAINTEXT_LEN + 1],
                &r
            )
            .unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            crate::rng::fail::with_failing_rng(|| seal_to(sk.public_key(), &info, b"x"))
                .unwrap_err(),
            Error::Rng
        );
        // Deterministic with fixed randomness.
        let a = seal_to_raw(sk.public_key(), b"i", b"p", &r).unwrap();
        let b = seal_to_raw(sk.public_key(), b"i", b"p", &r).unwrap();
        assert_eq!(a, b);
        // An invalid ephemeral scalar (seed_E = n or above) aborts.
        let mut bad = [0xffu8; 80];
        bad[..32].fill(1);
        assert_eq!(
            seal_to_raw(sk.public_key(), b"i", b"p", &bad).unwrap_err(),
            Error::Rng
        );
    }

    #[test]
    fn seal_info_encoding_matches_spec_vector() {
        // spec/vectors/common/SealInfo.json, id "rekey".
        let want = "8600697365616c2d696e666f777061737372656163682f76312f7365616c2f72656b657958206ed881a6efb06db71e9fa8bf115ccefca9021cc2b11e95f72eb7ed4c4170a5b750e925e19216b213b4c2e8e88780af137901";
        let want = hex::decode(want).unwrap();
        let kh: [u8; 32] = want[38..70].try_into().unwrap();
        let scope: [u8; 16] = want[71..87].try_into().unwrap();
        let i = SealInfo::from_key_hash(SealLabel::Rekey, kh, scope, 1);
        assert_eq!(i.encode(), want);
        assert_eq!(
            (i.label(), i.recipient_key_hash(), i.scope(), i.epoch()),
            (SealLabel::Rekey, &kh, &scope, 1)
        );
        // Epoch encodings of every width; vault-key label (27 bytes, 0x78 head).
        for (epoch, tail) in [
            (23u32, vec![0x17]),
            (24, vec![0x18, 24]),
            (256, vec![0x19, 1, 0]),
            (65536, vec![0x1a, 0, 1, 0, 0]),
        ] {
            let e = SealInfo::from_key_hash(SealLabel::VaultKey, kh, scope, epoch).encode();
            assert!(e.ends_with(&tail));
            assert_eq!(&e[12..14], &[0x78, 27]);
        }
        let mut big = vec![];
        cbor_head(&mut big, 0, u64::MAX);
        assert_eq!(big, [0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(SealLabel::VaultKey.as_str(), "passreach/v1/seal/vault-key");
    }
}
