// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The hybrid KEM MLKEM1024-P384 (draft-irtf-cfrg-hybrid-kems-12, CG
//! framework with the C2PRI combiner; draft-irtf-cfrg-concrete-hybrid-kems-04
//! §4.3), byte for byte as in ADR 0303.
//!
//! ```text
//! Label   = "MLKEM1024-P384"
//! seed    : 32 B;  SHAKE256(seed, 112) = seed_PQ (64) ‖ seed_T (48)
//! dk_T    = OS2IP(seed_T), rejected if 0 or ≥ n (no second candidate)
//! ek      = ek_PQ (1568) ‖ ek_T (97, SEC1 uncompressed [dk_T]G)
//! Encaps  : randomness = m (32) ‖ seed_E (48); ct = ct_PQ ‖ ct_T, ct_T = [sk_E]G
//! ss      = SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ Label)
//! ```
//!
//! The combiner deliberately omits `ct_PQ` and `ek_PQ`; this is sound for
//! ML-KEM (C2PRI) only.

use p384::elliptic_curve::sec1::ToSec1Point;
use sha3::{Digest, Sha3_256};
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update, XofReader};
use zeroize::{Zeroize, Zeroizing};

use super::mlkem;
use crate::Error;

/// Domain-separation label of the instance.
pub(crate) const LABEL: &[u8; 14] = b"MLKEM1024-P384";
/// Hybrid seed (`Nsk` = 32).
pub(crate) const SEED_LEN: usize = 32;
/// P-384 scalar seed length (`Nseed` = `Nscalar` = 48).
pub(crate) const T_SEED_LEN: usize = 48;
/// Uncompressed SEC1 P-384 point.
pub(crate) const T_ELEM_LEN: usize = 97;
/// P-384 shared secret (x coordinate).
const T_SS_LEN: usize = 48;
/// Hybrid public key `ek_PQ ‖ ek_T`.
pub(crate) const EK_LEN: usize = mlkem::EK_LEN + T_ELEM_LEN;
/// Hybrid ciphertext `ct_PQ ‖ ct_T`.
pub(crate) const CT_LEN: usize = mlkem::CT_LEN + T_ELEM_LEN;
/// Hybrid shared secret.
pub(crate) const SS_LEN: usize = 32;
/// Encapsulation randomness `m (32) ‖ seed_E (48)`.
pub(crate) const RANDOMNESS_LEN: usize = 32 + T_SEED_LEN;

/// The expanded private key: ML-KEM seed `d ‖ z` and the P-384 scalar.
/// Both are wiped on drop.
pub(crate) struct Expanded {
    pub(crate) seed_pq: Zeroizing<[u8; mlkem::SEED_LEN]>,
    pub(crate) dk_t: p384::SecretKey,
}

/// `SHAKE256(seed, 112) = seed_PQ ‖ seed_T`, without checking `seed_T`.
pub(crate) fn expand_raw(
    seed: &[u8; SEED_LEN],
) -> (
    Zeroizing<[u8; mlkem::SEED_LEN]>,
    Zeroizing<[u8; T_SEED_LEN]>,
) {
    let mut seed_pq = Zeroizing::new([0u8; mlkem::SEED_LEN]);
    let mut seed_t = Zeroizing::new([0u8; T_SEED_LEN]);
    let mut xof = Shake256::default().chain(seed).finalize_xof();
    xof.read(&mut seed_pq[..]);
    xof.read(&mut seed_t[..]);
    (seed_pq, seed_t)
}

/// `Group_T.RandomScalar(seed_T)` for P-384: one candidate, rejected if 0 or ≥ n.
fn scalar(seed_t: &[u8; T_SEED_LEN]) -> Option<p384::SecretKey> {
    p384::SecretKey::from_slice(seed_t).ok()
}

/// Expands and checks a hybrid seed.
///
/// # Errors
/// [`Error::InvalidKey`] if the P-384 part is 0 or ≥ n (probability about
/// 2^-190 for a uniformly random seed).
pub(crate) fn expand(seed: &[u8; SEED_LEN]) -> Result<Expanded, Error> {
    let (seed_pq, seed_t) = expand_raw(seed);
    let dk_t = scalar(&seed_t).ok_or(Error::InvalidKey)?;
    Ok(Expanded { seed_pq, dk_t })
}

fn point_bytes(pk: &p384::PublicKey) -> [u8; T_ELEM_LEN] {
    let mut out = [0u8; T_ELEM_LEN];
    let enc = pk.to_sec1_point(false);
    for (o, b) in out.iter_mut().zip(enc.as_bytes()) {
        *o = *b;
    }
    out
}

/// Parses an uncompressed SEC1 P-384 point; rejects everything else
/// (compressed, identity, hybrid encodings, wrong length, not on the curve,
/// coordinates ≥ p). P-384 has cofactor 1, so no subgroup check is needed.
pub(crate) fn parse_point(bytes: &[u8]) -> Option<p384::PublicKey> {
    if bytes.len() != T_ELEM_LEN || bytes.first() != Some(&0x04) {
        return None;
    }
    p384::PublicKey::from_sec1_bytes(bytes).ok()
}

/// The public key of a hybrid seed.
///
/// # Errors
/// [`Error::InvalidKey`] as [`expand`].
pub(crate) fn public_key(seed: &[u8; SEED_LEN]) -> Result<[u8; EK_LEN], Error> {
    let e = expand(seed)?;
    let mut ek = [0u8; EK_LEN];
    ek[..mlkem::EK_LEN].copy_from_slice(&mlkem::ek_from_seed(&e.seed_pq));
    ek[mlkem::EK_LEN..].copy_from_slice(&point_bytes(&e.dk_t.public_key()));
    Ok(ek)
}

/// Validates a hybrid public key: length, ML-KEM modulus check, P-384 point.
pub(crate) fn validate_public_key(ek: &[u8]) -> bool {
    let Some((ek_pq, ek_t)) = ek.split_first_chunk::<{ mlkem::EK_LEN }>() else {
        return false;
    };
    ek_t.len() == T_ELEM_LEN && mlkem::validate_ek(ek_pq) && parse_point(ek_t).is_some()
}

/// `C2PRICombiner(ss_PQ, ss_T, ct_T, ek_T, Label)` with SHA3-256.
fn combine(
    ss_pq: &[u8; mlkem::SS_LEN],
    ss_t: &[u8; T_SS_LEN],
    ct_t: &[u8],
    ek_t: &[u8],
) -> Zeroizing<[u8; SS_LEN]> {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, ss_pq);
    Digest::update(&mut h, ss_t);
    Digest::update(&mut h, ct_t);
    Digest::update(&mut h, ek_t);
    Digest::update(&mut h, LABEL);
    let mut d = h.finalize();
    let mut out = Zeroizing::new([0u8; SS_LEN]);
    out.copy_from_slice(&d);
    d.as_mut_slice().zeroize();
    out
}

fn ecdh(sk: &p384::NonZeroScalar, pk: &p384::PublicKey) -> Zeroizing<[u8; T_SS_LEN]> {
    let shared = p384::ecdh::diffie_hellman(sk, pk.as_affine());
    let mut out = Zeroizing::new([0u8; T_SS_LEN]);
    out.copy_from_slice(shared.raw_secret_bytes());
    out
}

/// `EncapsDerand(ek, randomness)`; `randomness = m (32) ‖ seed_E (48)`.
///
/// Validates `ek` first (ML-KEM modulus check, P-384 point).
///
/// # Errors
/// [`Error::InvalidKey`] for an invalid `ek`; [`Error::Rng`] if `seed_E` is
/// not a valid scalar (probability about 2^-190: the encapsulation aborts
/// rather than retrying with derived randomness).
pub(crate) fn encaps_derand(
    ek: &[u8],
    randomness: &[u8; RANDOMNESS_LEN],
) -> Result<([u8; CT_LEN], Zeroizing<[u8; SS_LEN]>), Error> {
    let (ek_pq, ek_t_bytes) = ek
        .split_first_chunk::<{ mlkem::EK_LEN }>()
        .ok_or(Error::InvalidKey)?;
    let ek_t = parse_point(ek_t_bytes).ok_or(Error::InvalidKey)?;
    let (m, seed_e) = randomness.split_first_chunk::<32>().ok_or(Error::Rng)?;
    let seed_e: &[u8; T_SEED_LEN] = seed_e.try_into().map_err(|_| Error::Rng)?;

    let (ct_pq, ss_pq) = mlkem::encaps(ek_pq, m).ok_or(Error::InvalidKey)?;
    let sk_e = scalar(seed_e).ok_or(Error::Rng)?;
    let ct_t = point_bytes(&sk_e.public_key());
    let ss_t = ecdh(&sk_e.to_nonzero_scalar(), &ek_t);

    let mut ct = [0u8; CT_LEN];
    ct[..mlkem::CT_LEN].copy_from_slice(&ct_pq);
    ct[mlkem::CT_LEN..].copy_from_slice(&ct_t);
    let ss = combine(&ss_pq, &ss_t, &ct_t, ek_t_bytes);
    Ok((ct, ss))
}

/// `Decaps(seed, ct)`.
///
/// # Errors
/// [`Error::Decrypt`] for a wrong length or an invalid P-384 point (the
/// only explicit rejection of the hybrid KEM); a modified ML-KEM part gives
/// a different, pseudorandom secret instead. [`Error::Decrypt`] also for a
/// seed whose P-384 part is invalid (cannot happen for a validated key).
pub(crate) fn decaps(seed: &[u8; SEED_LEN], ct: &[u8]) -> Result<Zeroizing<[u8; SS_LEN]>, Error> {
    let (ct_pq, ct_t_bytes) = ct
        .split_first_chunk::<{ mlkem::CT_LEN }>()
        .ok_or(Error::Decrypt)?;
    let ct_t = parse_point(ct_t_bytes).ok_or(Error::Decrypt)?;
    let e = expand(seed).map_err(|_| Error::Decrypt)?;
    let ek_t = point_bytes(&e.dk_t.public_key());
    let ss_pq = mlkem::decaps(&e.seed_pq, ct_pq);
    let ss_t = ecdh(&e.dk_t.to_nonzero_scalar(), &ct_t);
    Ok(combine(&ss_pq, &ss_t, ct_t_bytes, &ek_t))
}
