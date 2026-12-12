// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Our own `hpke::Kem` for MLKEM1024-P384 (KEM id `0x0051`) over
//! [`super::hybrid`] with the `libcrux-ml-kem` backend (ADR 0303, row 2).
//!
//! `hpke`'s built-in `MlKem1024P384` is hard-wired to the `ml-kem` crate;
//! it is enabled only in dev/test builds, as the oracle of the differential
//! test (gate 2). This implementation uses `#[doc(hidden)]` items of `hpke`
//! 0.15.2 (`Kem::decap`, `Kem::NSecret`, `kem::SharedSecret`) and its
//! re-exported `hybrid_array`, so `hpke` is pinned with `=0.15.2`.
//!
//! Differences from the built-in KEM, all on paths PassReach never takes or
//! towards stricter behaviour:
//! - `PublicKey::from_bytes` validates (FIPS 203 modulus check, P-384 point);
//!   the encapsulation validates again before use.
//! - `PrivateKey::from_bytes` rejects a seed whose P-384 part is invalid
//!   instead of panicking later.
//! - Auth mode (a sender key) returns an error instead of panicking.
//! - The encapsulation draws exactly 80 bytes (`m ‖ seed_E`), like the
//!   built-in one, so both produce identical bytes from identical randomness.
//!
//! The one documented exception to the no-panic rule (ADR 0303): the
//! infallible trait method [`Kem::derive_keypair`] cannot report a derived
//! seed whose P-384 part is invalid (probability about 2^-190). PassReach
//! never calls it (keys are `random(32)`); it exists for the
//! draft-ietf-hpke-pq-05 A.6 vector (gate 1).

use hpke::hybrid_array::{
    Array,
    sizes::{U32, U1665},
};
use hpke::kem::SharedSecret;
use hpke::rand_core::CryptoRng;
use hpke::{Deserializable, HpkeError, Kem, Serializable};
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update, XofReader};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use super::hybrid;
use alloc::boxed::Box;

/// KEM id of MLKEM1024-P384 (IANA, draft-ietf-hpke-pq).
pub const KEM_ID: u16 = 0x0051;

/// The KEM: MLKEM1024-P384 over libcrux.
#[derive(Clone, Copy, Debug)]
pub struct PrKem;

/// Public key `ek_PQ ‖ ek_T`, validated on deserialisation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpkePublicKey(pub(crate) Box<[u8; hybrid::EK_LEN]>);

/// Private key: the 32-byte seed, plus its public key (computed once).
#[derive(Clone)]
pub struct HpkePrivateKey {
    pub(crate) seed: Zeroizing<[u8; hybrid::SEED_LEN]>,
    pub(crate) pk: Box<[u8; hybrid::EK_LEN]>,
}

/// Encapsulated key `ct_PQ ‖ ct_T` (the point is checked at decapsulation).
#[derive(Clone)]
pub struct HpkeEncappedKey(pub(crate) Box<[u8; hybrid::CT_LEN]>);

impl HpkePrivateKey {
    /// From a seed; fails if the P-384 part of the expanded seed is invalid.
    pub(crate) fn from_seed(seed: &[u8; hybrid::SEED_LEN]) -> Result<Self, HpkeError> {
        let pk = hybrid::public_key(seed).map_err(|_| HpkeError::ValidationError)?;
        let mut s = Zeroizing::new([0u8; hybrid::SEED_LEN]);
        s.copy_from_slice(seed);
        Ok(Self {
            seed: s,
            pk: Box::new(pk),
        })
    }
}

impl ConstantTimeEq for HpkePrivateKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.seed[..].ct_eq(&other.seed[..])
    }
}

/// Copies without panicking on a length mismatch (hpke passes exact buffers).
fn write_into(src: &[u8], dst: &mut [u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d = *s;
    }
}

impl Serializable for HpkePublicKey {
    type OutputSize = U1665;
    fn write_exact(&self, buf: &mut [u8]) {
        write_into(&self.0[..], buf);
    }
}

impl Deserializable for HpkePublicKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        let arr: &[u8; hybrid::EK_LEN] = encoded
            .try_into()
            .map_err(|_| HpkeError::IncorrectInputLength(hybrid::EK_LEN, encoded.len()))?;
        if !hybrid::validate_public_key(arr) {
            return Err(HpkeError::ValidationError);
        }
        Ok(Self(Box::new(*arr)))
    }
}

impl Serializable for HpkePrivateKey {
    type OutputSize = U32;
    fn write_exact(&self, buf: &mut [u8]) {
        write_into(&self.seed[..], buf);
    }
}

impl Deserializable for HpkePrivateKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        let seed: &[u8; hybrid::SEED_LEN] = encoded
            .try_into()
            .map_err(|_| HpkeError::IncorrectInputLength(hybrid::SEED_LEN, encoded.len()))?;
        Self::from_seed(seed)
    }
}

impl Serializable for HpkeEncappedKey {
    type OutputSize = U1665;
    fn write_exact(&self, buf: &mut [u8]) {
        write_into(&self.0[..], buf);
    }
}

impl Deserializable for HpkeEncappedKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        let arr: &[u8; hybrid::CT_LEN] = encoded
            .try_into()
            .map_err(|_| HpkeError::IncorrectInputLength(hybrid::CT_LEN, encoded.len()))?;
        Ok(Self(Box::new(*arr)))
    }
}

/// `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)` of
/// draft-ietf-hpke-pq-05 §4 with the KEM suite id `"KEM" ‖ I2OSP(0x0051, 2)`.
pub(crate) fn derive_seed(ikm: &[u8]) -> Zeroizing<[u8; hybrid::SEED_LEN]> {
    const LABEL: &[u8] = b"DeriveKeyPair";
    let suite_id = [b'K', b'E', b'M', 0x00, 0x51];
    let label_len = [0u8, 13];
    let out_len = [0u8, 32];
    let mut h = Shake256::default();
    h.update(ikm);
    h.update(b"HPKE-v1");
    h.update(&suite_id);
    h.update(&label_len);
    h.update(LABEL);
    h.update(&out_len);
    let mut seed = Zeroizing::new([0u8; hybrid::SEED_LEN]);
    h.finalize_xof().read(&mut seed[..]);
    seed
}

fn shared(ss: &Zeroizing<[u8; hybrid::SS_LEN]>) -> SharedSecret<PrKem> {
    SharedSecret(Array::from(**ss))
}

impl Kem for PrKem {
    type PublicKey = HpkePublicKey;
    type PrivateKey = HpkePrivateKey;
    type EncappedKey = HpkeEncappedKey;
    type NSecret = U32;
    const KEM_ID: u16 = KEM_ID;

    fn sk_to_pk(sk: &HpkePrivateKey) -> HpkePublicKey {
        HpkePublicKey(sk.pk.clone())
    }

    #[expect(
        clippy::panic,
        reason = "documented exception of ADR 0303: infallible trait method, probability 2^-190, never called by PassReach"
    )]
    fn derive_keypair(ikm: &[u8]) -> (HpkePrivateKey, HpkePublicKey) {
        let seed = derive_seed(ikm);
        match HpkePrivateKey::from_seed(&seed) {
            Ok(sk) => {
                let pk = Self::sk_to_pk(&sk);
                (sk, pk)
            }
            Err(_) => panic!("DeriveKeyPair: derived P-384 scalar is invalid"),
        }
    }

    fn decap(
        sk_recip: &HpkePrivateKey,
        pk_sender_id: Option<&HpkePublicKey>,
        encapped_key: &HpkeEncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        if pk_sender_id.is_some() {
            return Err(HpkeError::DecapError);
        }
        let ss = hybrid::decaps(&sk_recip.seed, &encapped_key.0[..])
            .map_err(|_| HpkeError::DecapError)?;
        Ok(shared(&ss))
    }

    fn encap_with_rng(
        pk_recip: &HpkePublicKey,
        sender_id_keypair: Option<(&HpkePrivateKey, &HpkePublicKey)>,
        csprng: &mut impl CryptoRng,
    ) -> Result<(SharedSecret<Self>, HpkeEncappedKey), HpkeError> {
        if sender_id_keypair.is_some() {
            return Err(HpkeError::EncapError);
        }
        let mut r = Zeroizing::new([0u8; hybrid::RANDOMNESS_LEN]);
        csprng.fill_bytes(&mut r[..]);
        let (ct, mut ss) =
            hybrid::encaps_derand(&pk_recip.0[..], &r).map_err(|_| HpkeError::EncapError)?;
        let out = shared(&ss);
        ss.zeroize();
        Ok((out, HpkeEncappedKey(Box::new(ct))))
    }
}
