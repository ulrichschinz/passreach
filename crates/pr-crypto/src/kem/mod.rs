// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Key encapsulation: the hybrid KEM MLKEM1024-P384 on its own (pairing,
//! protocol §3.5) and `seal_to` / `open_from` (HPKE Base, protocol §3.3).
//!
//! Keys (ADR 0301, 0303, protocol §3.6):
//! - private: **one 32-byte seed**; `SHAKE256(seed, 112)` yields the ML-KEM
//!   seed `d ‖ z` and the P-384 scalar, derived at use and never stored;
//! - public: 1665 bytes, `ek_PQ (1568) ‖ 0x04 ‖ X ‖ Y`, validated on import
//!   and again before every encapsulation.

pub(crate) mod hpke_kem;
pub(crate) mod hybrid;
pub(crate) mod mlkem;
mod seal;

use alloc::boxed::Box;
use core::fmt;
use zeroize::Zeroizing;

use crate::Error;
use crate::hash::{HASH_LEN, KEY_ID_LEN, h, key_id};

pub use seal::{
    MAX_SEAL_INFO_LEN, MAX_SEAL_TO_PLAINTEXT_LEN, SEAL_TO_OVERHEAD, SealInfo, SealLabel, SealedTo,
    open_from, open_from_bounded, seal_to, seal_to_bounded,
};
#[cfg(feature = "test-vectors")]
pub(crate) use seal::{open_from_raw, seal_to_raw};

/// Length of a KEM public key: 1665 bytes.
pub const KEM_PUBLIC_KEY_LEN: usize = hybrid::EK_LEN;
/// Length of a KEM ciphertext (`kem_ct`): 1665 bytes.
pub const KEM_CT_LEN: usize = hybrid::CT_LEN;
/// Length of a KEM private key (the seed): 32 bytes.
pub const KEM_SEED_LEN: usize = hybrid::SEED_LEN;
/// Length of the KEM shared secret: 32 bytes.
pub const KEM_SHARED_SECRET_LEN: usize = hybrid::SS_LEN;
/// Seeds [`KemPrivateKey::generate`] draws before it gives up.
const GENERATE_ATTEMPTS: usize = 8;

/// A validated MLKEM1024-P384 public key (`DK_kem_pub`, `IK_kem_pub`).
#[derive(Clone, PartialEq, Eq)]
pub struct KemPublicKey(Box<[u8; KEM_PUBLIC_KEY_LEN]>);

impl KemPublicKey {
    /// Imports and validates `ek_PQ ‖ ek_T`.
    ///
    /// Rejects a wrong length, an ML-KEM key that fails the FIPS 203 modulus
    /// check, and a P-384 part that is not an uncompressed SEC1 point on the
    /// curve (compressed, hybrid and identity encodings included).
    ///
    /// # Errors
    /// [`Error::InvalidKey`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let arr: &[u8; KEM_PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| Error::InvalidKey)?;
        if !hybrid::validate_public_key(arr) {
            return Err(Error::InvalidKey);
        }
        Ok(Self(Box::new(*arr)))
    }

    /// The 1665 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEM_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// `H(pub)`, the full 32-byte hash that binds the key cryptographically
    /// (the `recipient_key_hash` of [`SealInfo`]).
    #[must_use]
    pub fn key_hash(&self) -> [u8; HASH_LEN] {
        h(&self.0[..])
    }

    /// `key_id = H(pub)[0..16]`, for user interfaces and logs.
    #[must_use]
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        key_id(&self.0[..])
    }
}

impl fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KemPublicKey(key_id ")?;
        for b in self.key_id() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// An MLKEM1024-P384 private key (`DK_kem`, `IK_kem`): the 32-byte seed.
///
/// Not `Clone`; `Debug` shows only the public `key_id`; the seed is wiped on
/// drop. The derived component keys exist only during an operation.
pub struct KemPrivateKey {
    seed: Zeroizing<[u8; KEM_SEED_LEN]>,
    public: KemPublicKey,
}

impl KemPrivateKey {
    /// Generates a key: `seed = random(32)`. A seed whose P-384 part is not a
    /// valid scalar (probability about 2^-190) is discarded and a new one
    /// drawn; after 8 failures the RNG is considered broken.
    ///
    /// # Errors
    /// [`Error::Rng`].
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; KEM_SEED_LEN]);
        for _ in 0..GENERATE_ATTEMPTS {
            crate::rng::fill(&mut seed[..])?;
            #[cfg(test)]
            if crate::fault::take_kem_seed_reject() {
                continue;
            }
            if let Ok(k) = Self::from_seed(&seed) {
                return Ok(k);
            }
        }
        Err(Error::Rng)
    }

    /// Loads a key from its stored 32-byte seed.
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if the P-384 part of the expanded seed is 0 or ≥ n.
    pub fn from_seed(seed: &[u8; KEM_SEED_LEN]) -> Result<Self, Error> {
        let pk = hybrid::public_key(seed)?;
        let mut s = Zeroizing::new([0u8; KEM_SEED_LEN]);
        s.copy_from_slice(seed);
        Ok(Self {
            seed: s,
            public: KemPublicKey(Box::new(pk)),
        })
    }

    /// The seed, for storage inside an envelope. Wiped when dropped.
    #[must_use]
    pub fn to_seed(&self) -> Zeroizing<[u8; KEM_SEED_LEN]> {
        Zeroizing::new(*self.seed)
    }

    /// The matching public key.
    #[must_use]
    pub fn public_key(&self) -> &KemPublicKey {
        &self.public
    }

    pub(crate) fn seed(&self) -> &[u8; KEM_SEED_LEN] {
        &self.seed
    }
}

impl fmt::Debug for KemPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KemPrivateKey(<redacted>, public {:?})", self.public)
    }
}

/// The 32-byte shared secret of the bare hybrid KEM. Wiped on drop; not
/// `Clone`; `Debug` shows nothing.
pub struct KemSharedSecret(Zeroizing<[u8; KEM_SHARED_SECRET_LEN]>);

impl KemSharedSecret {
    /// The secret bytes, to be fed into HKDF (pairing: `kem_ss ‖ ps`).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEM_SHARED_SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for KemSharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KemSharedSecret(<redacted>)")
    }
}

pub(crate) fn encap_with_randomness(
    recipient: &KemPublicKey,
    randomness: &[u8; hybrid::RANDOMNESS_LEN],
) -> Result<(KemSharedSecret, [u8; KEM_CT_LEN]), Error> {
    let (ct, ss) = hybrid::encaps_derand(&recipient.0[..], randomness)?;
    Ok((KemSharedSecret(ss), ct))
}

/// `(ss, kem_ct) = Encaps(recipient)` of the bare hybrid KEM (pairing,
/// protocol §3.5). Never ML-KEM alone (ADR 0303 item 5).
///
/// The key is validated again before use.
///
/// # Errors
/// [`Error::Rng`]; [`Error::InvalidKey`] cannot occur for a [`KemPublicKey`].
pub fn kem_encap(recipient: &KemPublicKey) -> Result<(KemSharedSecret, [u8; KEM_CT_LEN]), Error> {
    let mut r = Zeroizing::new([0u8; hybrid::RANDOMNESS_LEN]);
    crate::rng::fill(&mut r[..])?;
    encap_with_randomness(recipient, &r)
}

/// `ss = Decaps(sk, kem_ct)` of the bare hybrid KEM.
///
/// A modified ML-KEM part gives a different secret rather than an error
/// (implicit rejection); the following `aead_open` detects it.
///
/// # Errors
/// [`Error::Decrypt`] for a wrong length or an invalid P-384 point, and
/// nothing else.
pub fn kem_decap(sk: &KemPrivateKey, kem_ct: &[u8]) -> Result<KemSharedSecret, Error> {
    hybrid::decaps(&sk.seed, kem_ct).map(KemSharedSecret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    /// The stored key is the 32 drawn bytes themselves (ADR 0303: one seed,
    /// `random(32)`, no `DeriveKeyPair`); encapsulation randomness is
    /// `m (32) ‖ seed_E (48)` from the generator.
    #[test]
    fn generate_uses_the_drawn_seed_and_encap_the_drawn_randomness() {
        use crate::rng::fail::with_scripted_rng;
        let seed = [0x5au8; 32];
        let sk = with_scripted_rng(seed.to_vec(), KemPrivateKey::generate).unwrap();
        assert_eq!(*sk.to_seed(), seed);
        let mut r = [0x33u8; 80];
        r[32] = 0x01;
        let (ss, ct) = with_scripted_rng(r.to_vec(), || kem_encap(sk.public_key())).unwrap();
        let (ss2, ct2) = encap_with_randomness(sk.public_key(), &r).unwrap();
        assert_eq!((ss.as_bytes(), ct), (ss2.as_bytes(), ct2));
        // seed_E = n or above: the encapsulation aborts instead of reducing.
        let mut high = r;
        high[32..].fill(0xff);
        assert_eq!(
            with_scripted_rng(high.to_vec(), || kem_encap(sk.public_key())).unwrap_err(),
            Error::Rng
        );
    }

    /// A seed whose P-384 part is invalid is discarded and a new one drawn,
    /// up to 8 draws; then the RNG counts as broken (C-01 critique r2, m4).
    #[test]
    fn generate_redraws_invalid_seeds_up_to_eight_times() {
        use crate::fault::with_rejected_kem_seeds;
        use crate::rng::fail::with_scripted_rng;
        use std::vec::Vec;
        let script: Vec<u8> = (1..=9u8).flat_map(|i| [i; 32]).collect();
        let sk = with_rejected_kem_seeds(7, || {
            with_scripted_rng(script.clone(), KemPrivateKey::generate)
        })
        .unwrap();
        assert_eq!(*sk.to_seed(), [8; 32], "the eighth draw is the key");
        assert_eq!(
            with_rejected_kem_seeds(8, || with_scripted_rng(script, KemPrivateKey::generate))
                .unwrap_err(),
            Error::Rng,
            "a ninth seed is never drawn"
        );
    }

    #[test]
    fn generate_round_trip_and_debug() {
        let sk = KemPrivateKey::generate().unwrap();
        let again = KemPrivateKey::from_seed(&sk.to_seed()).unwrap();
        assert_eq!(sk.public_key(), again.public_key());
        let pk = KemPublicKey::from_bytes(sk.public_key().as_bytes()).unwrap();
        assert_eq!(&pk, sk.public_key());
        let d = format!("{sk:?}");
        assert!(d.contains("redacted"));
        assert!(!d.contains(&format!("{:02x}", sk.to_seed()[0]).repeat(8)));
        assert_eq!(pk.key_id()[..], pk.key_hash()[..16]);
        let (ss, ct) = kem_encap(&pk).unwrap();
        assert_eq!(format!("{ss:?}"), "KemSharedSecret(<redacted>)");
        assert_eq!(kem_decap(&sk, &ct).unwrap().as_bytes(), ss.as_bytes());
        assert_eq!(
            crate::rng::fail::with_failing_rng(KemPrivateKey::generate).unwrap_err(),
            Error::Rng
        );
        assert_eq!(
            crate::rng::fail::with_failing_rng(|| kem_encap(&pk)).unwrap_err(),
            Error::Rng
        );
    }

    #[test]
    fn decap_rejects_only_length_and_point() {
        let sk = KemPrivateKey::from_seed(&[1; 32]).unwrap();
        let (ss, ct) = kem_encap(sk.public_key()).unwrap();
        assert_eq!(kem_decap(&sk, &ct[..1664]).unwrap_err(), Error::Decrypt);
        let mut bad_point = ct;
        bad_point[1568] = 0x02;
        assert_eq!(kem_decap(&sk, &bad_point).unwrap_err(), Error::Decrypt);
        let mut tampered = ct;
        tampered[10] ^= 1;
        let other = kem_decap(&sk, &tampered).unwrap();
        assert_ne!(other.as_bytes(), ss.as_bytes(), "implicit rejection");
    }

    #[test]
    fn public_key_validation() {
        let sk = KemPrivateKey::from_seed(&[2; 32]).unwrap();
        let good = *sk.public_key().as_bytes();
        assert!(KemPublicKey::from_bytes(&good[..1664]).is_err());
        let mut long = alloc::vec::Vec::from(&good[..]);
        long.push(0);
        assert!(KemPublicKey::from_bytes(&long).is_err());
        // ML-KEM coefficient >= q.
        let mut bad = good;
        bad[0] = 0xff;
        bad[1] |= 0x0f;
        assert_eq!(
            KemPublicKey::from_bytes(&bad).unwrap_err(),
            Error::InvalidKey
        );
        // Compressed and off-curve points.
        let mut comp = good;
        comp[1568] = 0x02;
        assert!(KemPublicKey::from_bytes(&comp).is_err());
        let mut off = good;
        off[1664] ^= 1;
        assert!(KemPublicKey::from_bytes(&off).is_err());
    }

    #[test]
    fn invalid_scalar_seed_is_rejected() {
        // Find no such seed by search (2^-190); check the scalar rule directly.
        assert!(hybrid::parse_point(&[0u8; 97]).is_none());
        assert!(p384::SecretKey::from_slice(&[0u8; 48]).is_err());
        assert!(p384::SecretKey::from_slice(&[0xff; 48]).is_err());
    }
}
