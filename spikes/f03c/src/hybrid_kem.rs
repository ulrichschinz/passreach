//! Independent implementation of the hybrid KEM **MLKEM1024-P384**, written
//! directly from
//!
//! * draft-irtf-cfrg-hybrid-kems-12 (CG framework, §5.1.1, §5.1.3, §5.5,
//!   Appendix A) and
//! * draft-irtf-cfrg-concrete-hybrid-kems-04 (§3.1.1, §3.2.1, §4.3).
//!
//! It shares no glue code with the `hpke` crate and serves as test oracle for
//! it, as source of intermediate values (`ss_PQ`, `ss_T`) for the Python
//! cross-check, and as the KEM a Variant-B fallback would use.
//!
//! ```text
//! Label    = "MLKEM1024-P384"                     (14 bytes, ASCII)
//! seed     : 32 B      seed_full = SHAKE256(seed, 112) = seed_PQ (64) ‖ seed_T (48)
//! dk_PQ    = ML-KEM-1024.KeyGen_internal(d = seed_PQ[0..32], z = seed_PQ[32..64])
//! dk_T     = OS2IP(seed_T), rejected if 0 or >= n(P-384)
//! ek       = ek_PQ (1568) ‖ ek_T (97)             ek_T = SEC1 uncompressed [dk_T]G
//! ct       = ct_PQ (1568) ‖ ct_T (97)             ct_T = SEC1 uncompressed [sk_E]G
//! ss_T     = x-coordinate of [sk_E]ek_T, 48 B big-endian
//! ss       = SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ Label)          (C2PRICombiner)
//! ```
//!
//! The ML-KEM-1024 implementation sits behind [`MlKem1024`], because sibling
//! spike F-03a decides between `ml-kem` and `libcrux-ml-kem`.

use p384::elliptic_curve::sec1::ToSec1Point;
use sha3::{
    Digest, Sha3_256,
    digest::{ExtendableOutput, Update, XofReader},
};
use shake::Shake256;
use zeroize::Zeroize;

/// Domain-separation label of the instance (concrete-hybrid-kems-04 §4.3).
pub const LABEL: &[u8; 14] = b"MLKEM1024-P384";

/// `Nseed` / `Ndk` of the hybrid KEM.
pub const SEED_LEN: usize = 32;
/// `KEM_PQ.Nseed`: ML-KEM seed `d ‖ z`.
pub const PQ_SEED_LEN: usize = 64;
/// `Group_T.Nseed` = `Nscalar` for P-384.
pub const T_SEED_LEN: usize = 48;
/// ML-KEM-1024 encapsulation key length.
pub const PQ_EK_LEN: usize = 1568;
/// ML-KEM-1024 ciphertext length.
pub const PQ_CT_LEN: usize = 1568;
/// Uncompressed SEC1 P-384 point length (`Nelem`).
pub const T_ELEM_LEN: usize = 97;
/// P-384 shared secret length (x-coordinate).
pub const T_SS_LEN: usize = 48;
/// `Nek`.
pub const EK_LEN: usize = PQ_EK_LEN + T_ELEM_LEN;
/// `Nct`.
pub const CT_LEN: usize = PQ_CT_LEN + T_ELEM_LEN;
/// `Nss`.
pub const SS_LEN: usize = 32;
/// `Nrandom` of `EncapsDerand`: 32 (ML-KEM `m`) + 48 (P-384 scalar seed).
pub const RANDOMNESS_LEN: usize = 32 + T_SEED_LEN;

/// Errors of the hybrid KEM. Decapsulation is explicitly rejecting only for
/// an invalid P-384 element (hybrid-kems-12 §4.2); everything else is ML-KEM
/// implicit rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemError {
    /// Wrong length, ML-KEM key check failed, or P-384 point invalid.
    InvalidKey,
    /// Wrong length or invalid P-384 point in the ciphertext.
    InvalidCiphertext,
    /// `RandomScalar` rejected the seed (probability < 2^-192).
    RejectionSampling,
}

/// Byte-oriented ML-KEM-1024 backend (FIPS 203), seed-form private key.
pub trait MlKem1024 {
    /// `KeyGen_internal(seed[0..32], seed[32..64])`, returns `ek`.
    fn ek_from_seed(seed: &[u8; PQ_SEED_LEN]) -> [u8; PQ_EK_LEN];
    /// `Encaps_internal(ek, m)` after the FIPS 203 §7.2 key check.
    /// Returns `(ct, ss)`.
    fn encaps_derand(
        ek: &[u8; PQ_EK_LEN],
        m: &[u8; 32],
    ) -> Result<([u8; PQ_CT_LEN], [u8; 32]), KemError>;
    /// `Decaps` with the key expanded from `seed`.
    fn decaps(seed: &[u8; PQ_SEED_LEN], ct: &[u8; PQ_CT_LEN]) -> [u8; 32];
}

/// [`MlKem1024`] backed by the RustCrypto `ml-kem` crate.
pub struct RustCryptoMlKem;

impl MlKem1024 for RustCryptoMlKem {
    fn ek_from_seed(seed: &[u8; PQ_SEED_LEN]) -> [u8; PQ_EK_LEN] {
        use ml_kem::KeyExport;
        let dk = ml_kem::DecapsulationKey1024::from_seed((*seed).into());
        dk.encapsulation_key().to_bytes().into()
    }

    fn encaps_derand(
        ek: &[u8; PQ_EK_LEN],
        m: &[u8; 32],
    ) -> Result<([u8; PQ_CT_LEN], [u8; 32]), KemError> {
        let ek =
            ml_kem::EncapsulationKey1024::new(&(*ek).into()).map_err(|_| KemError::InvalidKey)?;
        let (ct, ss) = ek.encapsulate_deterministic(&(*m).into());
        Ok((ct.into(), ss.into()))
    }

    fn decaps(seed: &[u8; PQ_SEED_LEN], ct: &[u8; PQ_CT_LEN]) -> [u8; 32] {
        use ml_kem::Decapsulate;
        let dk = ml_kem::DecapsulationKey1024::from_seed((*seed).into());
        dk.decapsulate(&(*ct).into()).into()
    }
}

/// `seed_full = PRG(seed)`, split into `(seed_PQ, seed_T)`
/// (hybrid-kems-12 §5.1.1 `expandDecapsKeyG`, PRG = SHAKE256).
///
/// These are the per-component seeds of 08 §2 (ML-KEM 64 B, P-384 48 B).
pub fn expand_seed(seed: &[u8; SEED_LEN]) -> ([u8; PQ_SEED_LEN], [u8; T_SEED_LEN]) {
    let mut seed_pq = [0u8; PQ_SEED_LEN];
    let mut seed_t = [0u8; T_SEED_LEN];
    let mut xof = Shake256::default().chain(seed).finalize_xof();
    xof.read(&mut seed_pq);
    xof.read(&mut seed_t);
    (seed_pq, seed_t)
}

/// `Group_T.RandomScalar(seed)` for P-384 (concrete-hybrid-kems-04 §3.1.1).
/// With `Nseed = Nscalar = 48` there is exactly one candidate.
fn random_scalar(seed_t: &[u8; T_SEED_LEN]) -> Result<p384::SecretKey, KemError> {
    p384::SecretKey::from_slice(seed_t).map_err(|_| KemError::RejectionSampling)
}

fn point_bytes(pk: &p384::PublicKey) -> [u8; T_ELEM_LEN] {
    let mut out = [0u8; T_ELEM_LEN];
    out.copy_from_slice(pk.to_sec1_point(false).as_bytes());
    out
}

/// Parses an uncompressed SEC1 P-384 point; rejects everything else
/// (compressed, identity, wrong length, not on the curve).
pub fn parse_point(bytes: &[u8]) -> Option<p384::PublicKey> {
    if bytes.len() != T_ELEM_LEN || bytes[0] != 0x04 {
        return None;
    }
    p384::PublicKey::from_sec1_bytes(bytes).ok()
}

/// Checks that `seed` expands to a valid P-384 scalar (`dk_T` in `[1, n-1]`),
/// without running the ML-KEM key generation.
///
/// The `hpke` crate panics in its `random_scalar` when this fails
/// (probability about 2^-190 for a uniformly random seed). Calling this first
/// turns that panic into an error.
pub fn check_seed(seed: &[u8; SEED_LEN]) -> Result<(), KemError> {
    let (mut seed_pq, mut seed_t) = expand_seed(seed);
    let ok = random_scalar(&seed_t).map(drop);
    seed_pq.zeroize();
    seed_t.zeroize();
    ok
}

/// Checks a component seed `seed_T` alone (see [`check_seed`]).
pub fn check_seed_t(seed_t: &[u8; T_SEED_LEN]) -> Result<(), KemError> {
    random_scalar(seed_t).map(drop)
}

/// Encapsulation key from the two component seeds.
pub fn ek_from_component_seeds<M: MlKem1024>(
    seed_pq: &[u8; PQ_SEED_LEN],
    seed_t: &[u8; T_SEED_LEN],
) -> Result<[u8; EK_LEN], KemError> {
    let dk_t = random_scalar(seed_t)?;
    let mut ek = [0u8; EK_LEN];
    ek[..PQ_EK_LEN].copy_from_slice(&M::ek_from_seed(seed_pq));
    ek[PQ_EK_LEN..].copy_from_slice(&point_bytes(&dk_t.public_key()));
    Ok(ek)
}

/// `DeriveKeyPair(seed)`: returns the encapsulation key; the decapsulation
/// key is the seed itself.
pub fn derive_key_pair<M: MlKem1024>(seed: &[u8; SEED_LEN]) -> Result<[u8; EK_LEN], KemError> {
    let (mut seed_pq, mut seed_t) = expand_seed(seed);
    let ek = ek_from_component_seeds::<M>(&seed_pq, &seed_t);
    seed_pq.zeroize();
    seed_t.zeroize();
    ek
}

/// `C2PRICombiner(ss_PQ, ss_T, ct_T, ek_T, Label)` with KDF = SHA3-256.
pub fn combiner(
    ss_pq: &[u8; 32],
    ss_t: &[u8; T_SS_LEN],
    ct_t: &[u8; T_ELEM_LEN],
    ek_t: &[u8; T_ELEM_LEN],
) -> [u8; SS_LEN] {
    Sha3_256::new()
        .chain_update(ss_pq)
        .chain_update(ss_t)
        .chain_update(ct_t)
        .chain_update(ek_t)
        .chain_update(LABEL)
        .finalize()
        .into()
}

/// Result of an encapsulation or decapsulation including the component
/// shared secrets (for cross-checks only; never store or transmit them).
#[derive(Clone, PartialEq, Eq)]
pub struct Detailed {
    /// Hybrid shared secret.
    pub ss: [u8; SS_LEN],
    /// ML-KEM-1024 shared secret.
    pub ss_pq: [u8; 32],
    /// P-384 x-coordinate.
    pub ss_t: [u8; T_SS_LEN],
}

/// `EncapsDerand(ek, randomness)` (hybrid-kems-12 Appendix A):
/// `randomness = m (32) ‖ seed_E (48)`.
pub fn encaps_derand<M: MlKem1024>(
    ek: &[u8],
    randomness: &[u8; RANDOMNESS_LEN],
) -> Result<([u8; CT_LEN], Detailed), KemError> {
    if ek.len() != EK_LEN {
        return Err(KemError::InvalidKey);
    }
    let (ek_pq, ek_t_bytes) = ek.split_at(PQ_EK_LEN);
    let ek_pq: &[u8; PQ_EK_LEN] = ek_pq.try_into().map_err(|_| KemError::InvalidKey)?;
    let ek_t_bytes: &[u8; T_ELEM_LEN] = ek_t_bytes.try_into().map_err(|_| KemError::InvalidKey)?;
    let ek_t = parse_point(ek_t_bytes).ok_or(KemError::InvalidKey)?;

    let (m, seed_e) = randomness.split_at(32);
    let m: &[u8; 32] = m.try_into().map_err(|_| KemError::InvalidKey)?;
    let seed_e: &[u8; T_SEED_LEN] = seed_e.try_into().map_err(|_| KemError::InvalidKey)?;

    let (ct_pq, ss_pq) = M::encaps_derand(ek_pq, m)?;
    let sk_e = random_scalar(seed_e)?;
    let ct_t = point_bytes(&sk_e.public_key());
    let shared = p384::ecdh::diffie_hellman(sk_e.to_nonzero_scalar(), ek_t.as_affine());
    let mut ss_t = [0u8; T_SS_LEN];
    ss_t.copy_from_slice(shared.raw_secret_bytes());

    let mut ct = [0u8; CT_LEN];
    ct[..PQ_CT_LEN].copy_from_slice(&ct_pq);
    ct[PQ_CT_LEN..].copy_from_slice(&ct_t);
    let ss = combiner(&ss_pq, &ss_t, &ct_t, ek_t_bytes);
    Ok((ct, Detailed { ss, ss_pq, ss_t }))
}

/// `Decaps` from the two component seeds.
pub fn decaps_from_component_seeds<M: MlKem1024>(
    seed_pq: &[u8; PQ_SEED_LEN],
    seed_t: &[u8; T_SEED_LEN],
    ct: &[u8],
) -> Result<Detailed, KemError> {
    if ct.len() != CT_LEN {
        return Err(KemError::InvalidCiphertext);
    }
    let (ct_pq, ct_t_bytes) = ct.split_at(PQ_CT_LEN);
    let ct_pq: &[u8; PQ_CT_LEN] = ct_pq.try_into().map_err(|_| KemError::InvalidCiphertext)?;
    let ct_t_bytes: &[u8; T_ELEM_LEN] = ct_t_bytes
        .try_into()
        .map_err(|_| KemError::InvalidCiphertext)?;
    let ct_t = parse_point(ct_t_bytes).ok_or(KemError::InvalidCiphertext)?;

    let dk_t = random_scalar(seed_t)?;
    let ek_t = point_bytes(&dk_t.public_key());
    let ss_pq = M::decaps(seed_pq, ct_pq);
    let shared = p384::ecdh::diffie_hellman(dk_t.to_nonzero_scalar(), ct_t.as_affine());
    let mut ss_t = [0u8; T_SS_LEN];
    ss_t.copy_from_slice(shared.raw_secret_bytes());
    let ss = combiner(&ss_pq, &ss_t, ct_t_bytes, &ek_t);
    Ok(Detailed { ss, ss_pq, ss_t })
}

/// `Decaps(dk, ct)` with `dk` the 32-byte seed.
pub fn decaps<M: MlKem1024>(seed: &[u8; SEED_LEN], ct: &[u8]) -> Result<Detailed, KemError> {
    let (mut seed_pq, mut seed_t) = expand_seed(seed);
    let out = decaps_from_component_seeds::<M>(&seed_pq, &seed_t, ct);
    seed_pq.zeroize();
    seed_t.zeroize();
    out
}
