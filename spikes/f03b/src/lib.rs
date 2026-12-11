//! PassReach spike F-03b (K-02): composite signature
//! **id-MLDSA87-ECDSA-P384-SHA512** from RFC 10073 (November 2026,
//! `draft-ietf-lamps-pq-composite-sigs-19`) as glue code over the RustCrypto
//! crates `ml-dsa`, `p384` and `ecdsa`.
//!
//! Two layers:
//!
//! * [`SigningKey::sign_rfc`] / [`VerifyingKey::verify_rfc`]: the RFC 10073
//!   algorithm byte for byte (Sections 3.2, 3.3, 4). This is what the official
//!   test vectors exercise.
//! * [`SigningKey::sign`] / [`VerifyingKey::verify`]: the PassReach profile on
//!   top: `M = label ‖ 0x00 ‖ msg`, `ctx = "passreach/v1"`, low-S only.
//!
//! Construction (all concatenations are raw bytes):
//!
//! ```text
//! Prefix = "CompositeAlgorithmSignatures2025"            (32 bytes)
//! Label  = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"           (33 bytes)
//! M'     = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)
//! mldsaSig = ML-DSA-87.Sign(sk, M', ctx = Label)          hedged, 4627 bytes
//! ecSig    = ECDSA-P-384(SHA-384(M'))                     DER Ecdsa-Sig-Value
//! sig      = mldsaSig ‖ ecSig
//! pk       = mldsaPK (2592) ‖ 0x04 ‖ X (48) ‖ Y (48)     2689 bytes
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use ecdsa::elliptic_curve::scalar::IsHigh;
use ecdsa::signature::hazmat::{PrehashVerifier, RandomizedPrehashSigner};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa87};
use rand_core::TryCryptoRng;
use sha2::{Digest, Sha384, Sha512};
use zeroize::Zeroize;

/// RFC 10073 Section 2.2: ASCII "CompositeAlgorithmSignatures2025".
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 Section 6: signature label of id-MLDSA87-ECDSA-P384-SHA512.
pub const LABEL: &[u8; 33] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
/// RFC 10073 Section 6: OID of id-MLDSA87-ECDSA-P384-SHA512.
pub const OID: &str = "1.3.6.1.5.5.7.6.49";

/// ML-DSA-87 seed length (FIPS 204 ξ).
pub const MLDSA_SEED_LEN: usize = 32;
/// P-384 private scalar length.
pub const P384_SEED_LEN: usize = 48;
/// ML-DSA-87 public key length.
pub const MLDSA_PK_LEN: usize = 2592;
/// ML-DSA-87 signature length.
pub const MLDSA_SIG_LEN: usize = 4627;
/// Uncompressed SEC1 P-384 point length (`0x04 ‖ X ‖ Y`).
pub const P384_PK_LEN: usize = 97;
/// Composite public key length (fixed).
pub const PUBLIC_KEY_LEN: usize = MLDSA_PK_LEN + P384_PK_LEN;
/// Shortest DER `Ecdsa-Sig-Value` (two one-byte INTEGERs).
pub const ECDSA_DER_MIN_LEN: usize = 8;
/// Longest DER `Ecdsa-Sig-Value` for P-384 (two 49-byte INTEGERs).
pub const ECDSA_DER_MAX_LEN: usize = 104;
/// Shortest possible composite signature.
pub const SIGNATURE_MIN_LEN: usize = MLDSA_SIG_LEN + ECDSA_DER_MIN_LEN;
/// Longest possible composite signature (RFC 10073 Appendix A: 4731).
pub const SIGNATURE_MAX_LEN: usize = MLDSA_SIG_LEN + ECDSA_DER_MAX_LEN;

/// PassReach profile: the RFC 10073 application context `ctx`.
pub const PASSREACH_CTX: &[u8] = b"passreach/v1";
/// PassReach profile: length of `key_id`.
pub const KEY_ID_LEN: usize = 16;

/// Errors. Verification deliberately has a single error value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A key could not be decoded or is out of range.
    InvalidKey,
    /// `ctx` longer than 255 bytes.
    InvalidContext,
    /// PassReach label is empty, too long or contains a byte outside `0x21..=0x7e`.
    InvalidLabel,
    /// The random number generator failed.
    Rng,
    /// A component failed to sign, or the fresh signature did not verify.
    Signing,
    /// The signature is malformed or at least one component does not verify.
    InvalidSignature,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidKey => "invalid key",
            Error::InvalidContext => "invalid context",
            Error::InvalidLabel => "invalid label",
            Error::Rng => "random number generator failed",
            Error::Signing => "signing failed",
            Error::InvalidSignature => "invalid signature",
        })
    }
}

impl core::error::Error for Error {}

/// How the verifier treats the ECDSA `s` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SPolicy {
    /// Accept any `s` in `[1, n-1]`, as RFC 10073 / FIPS 186-5 do.
    Any,
    /// Reject `s > n/2` (PassReach profile). The signer always emits low `s`.
    LowOnly,
}

/// `PH(M)` for this algorithm: SHA-512 over the concatenation of `parts`.
#[must_use]
pub fn prehash(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// RFC 10073 Section 3.2 step 2: `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)`.
///
/// # Errors
/// [`Error::InvalidContext`] if `ctx` is longer than 255 bytes.
pub fn message_representative(ctx: &[u8], ph: &[u8; 64]) -> Result<Vec<u8>, Error> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::InvalidContext)?;
    let mut m = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + ph.len());
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    m.push(ctx_len);
    m.extend_from_slice(ctx);
    m.extend_from_slice(ph);
    Ok(m)
}

fn check_label(label: &[u8]) -> Result<(), Error> {
    if label.is_empty() || label.len() > 255 || label.iter().any(|b| !(0x21..=0x7e).contains(b)) {
        return Err(Error::InvalidLabel);
    }
    Ok(())
}

/// PassReach `key_id = SHA-512(pub)[0..16]`.
#[must_use]
pub fn key_id(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; KEY_ID_LEN] {
    let d = Sha512::digest(public_key);
    let mut id = [0u8; KEY_ID_LEN];
    id.copy_from_slice(&d[..KEY_ID_LEN]);
    id
}

/// The ECDSA half of verification: `der_sig` must be a canonical DER
/// `Ecdsa-Sig-Value` (re-encoding reproduces the input, nothing follows it)
/// that verifies over `SHA-384(msg)`.
fn ecdsa_component_verify(
    vk: &p384::ecdsa::VerifyingKey,
    msg: &[u8],
    der_sig: &[u8],
    s_policy: SPolicy,
) -> bool {
    if der_sig.len() < ECDSA_DER_MIN_LEN || der_sig.len() > ECDSA_DER_MAX_LEN {
        return false;
    }
    match p384::ecdsa::Signature::from_der(der_sig) {
        Ok(s) => {
            let canonical = s.to_der().as_bytes() == der_sig;
            let s_ok = s_policy == SPolicy::Any || !bool::from(s.s().is_high());
            let digest = Sha384::digest(msg);
            canonical && s_ok && vk.verify_prehash(&digest, &s).is_ok()
        }
        Err(_) => false,
    }
}

/// Test hook: the ECDSA component check of this crate on its own, so that it
/// can be run against Wycheproof. `public_key` is an uncompressed SEC1 point.
/// Not part of the PassReach API.
#[doc(hidden)]
#[must_use]
pub fn hazmat_ecdsa_p384_sha384_verify(
    public_key: &[u8],
    msg: &[u8],
    der_sig: &[u8],
    s_policy: SPolicy,
) -> bool {
    if public_key.len() != P384_PK_LEN || public_key[0] != 0x04 {
        return false;
    }
    match p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key) {
        Ok(vk) => ecdsa_component_verify(&vk, msg, der_sig, s_policy),
        Err(_) => false,
    }
}

/// Composite public key, decoded and ready to verify.
#[derive(Clone)]
pub struct VerifyingKey {
    mldsa: ml_dsa::VerifyingKey<MlDsa87>,
    ec: p384::ecdsa::VerifyingKey,
    bytes: Box<[u8; PUBLIC_KEY_LEN]>,
}

impl VerifyingKey {
    /// RFC 10073 `DeserializePublicKey`, strict: exactly 2689 bytes, and the
    /// P-384 part must be an uncompressed (`0x04`) point on the curve.
    ///
    /// # Errors
    /// [`Error::InvalidKey`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let arr: &[u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| Error::InvalidKey)?;
        let (m, e) = arr.split_at(MLDSA_PK_LEN);
        if e[0] != 0x04 {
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

    /// RFC 10073 `SerializePublicKey`: `mldsaPK ‖ 0x04 ‖ X ‖ Y`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// PassReach `key_id`.
    #[must_use]
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        key_id(&self.bytes)
    }

    /// RFC 10073 Section 3.3 `Composite-ML-DSA.Verify(pk, M, s, ctx)`, where
    /// `M` is the concatenation of `m_parts`.
    ///
    /// Stricter than the RFC in encoding only: the ECDSA part must be canonical
    /// DER with nothing after it, and `s_policy` may demand low `s`.
    ///
    /// # Errors
    /// [`Error::InvalidSignature`] for every failure, [`Error::InvalidContext`]
    /// if `ctx` is longer than 255 bytes.
    pub fn verify_rfc(
        &self,
        m_parts: &[&[u8]],
        ctx: &[u8],
        sig: &[u8],
        s_policy: SPolicy,
    ) -> Result<(), Error> {
        let m_prime = message_representative(ctx, &prehash(m_parts))?;
        self.verify_m_prime(&m_prime, sig, s_policy)
    }

    fn verify_m_prime(&self, m_prime: &[u8], sig: &[u8], s_policy: SPolicy) -> Result<(), Error> {
        if sig.len() < SIGNATURE_MIN_LEN || sig.len() > SIGNATURE_MAX_LEN {
            return Err(Error::InvalidSignature);
        }
        let (mldsa_sig, ec_sig) = sig.split_at(MLDSA_SIG_LEN);

        // ML-DSA part. `decode` is FIPS 204 sigDecode plus the ‖z‖∞ check.
        let enc = EncodedSignature::<MlDsa87>::try_from(mldsa_sig)
            .map_err(|_| Error::InvalidSignature)?;
        let mldsa_ok = match ml_dsa::Signature::<MlDsa87>::decode(&enc) {
            Some(s) => self.mldsa.verify_with_context(m_prime, LABEL, &s),
            None => false,
        };

        let ec_ok = ecdsa_component_verify(&self.ec, m_prime, ec_sig, s_policy);

        if mldsa_ok && ec_ok {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    /// PassReach `verify(sig_pub, label, msg, sig)`: RFC 10073 verification of
    /// `M = label ‖ 0x00 ‖ msg` with `ctx = "passreach/v1"`, low `s` only.
    ///
    /// # Errors
    /// [`Error::InvalidLabel`] or [`Error::InvalidSignature`].
    pub fn verify(&self, label: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        check_label(label)?;
        self.verify_rfc(&[label, &[0u8], msg], PASSREACH_CTX, sig, SPolicy::LowOnly)
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for VerifyingKey {}

impl core::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("key_id", &self.key_id())
            .finish()
    }
}

/// Composite private key (expanded in memory, wiped on drop).
pub struct SigningKey {
    mldsa: Box<ExpandedSigningKey<MlDsa87>>,
    ec: p384::ecdsa::SigningKey,
    public: VerifyingKey,
}

impl SigningKey {
    /// Deterministic key generation from the two stored seeds.
    ///
    /// * `mldsa_seed`: FIPS 204 ξ, input of `ML-DSA.KeyGen_internal`.
    /// * `p384_seed`: the private scalar `d`, big-endian. It must satisfy
    ///   `1 ≤ d < n`; a uniformly random 48-byte string fails this with
    ///   probability about 2^-190, and the caller then draws a new one.
    ///
    /// The two seeds must be independent and must not be used for anything
    /// else (RFC 10073 Section 9.3).
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if `p384_seed` is out of range.
    pub fn from_seeds(
        mldsa_seed: &[u8; MLDSA_SEED_LEN],
        p384_seed: &[u8; P384_SEED_LEN],
    ) -> Result<Self, Error> {
        let ec = p384::ecdsa::SigningKey::from_slice(p384_seed).map_err(|_| Error::InvalidKey)?;
        let mldsa = Box::new(ExpandedSigningKey::<MlDsa87>::from_seed(
            &(*mldsa_seed).into(),
        ));
        let mldsa_vk = mldsa.verifying_key();

        let mut bytes = Box::new([0u8; PUBLIC_KEY_LEN]);
        bytes[..MLDSA_PK_LEN].copy_from_slice(&mldsa_vk.encode());
        let point = ec.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        if point.len() != P384_PK_LEN {
            return Err(Error::InvalidKey);
        }
        bytes[MLDSA_PK_LEN..].copy_from_slice(point);

        let public = VerifyingKey {
            mldsa: mldsa_vk,
            ec: *ec.verifying_key(),
            bytes,
        };
        Ok(Self { mldsa, ec, public })
    }

    /// RFC 10073 Section 4.2 `DeserializePrivateKey`: `mldsaSeed (32) ‖
    /// ECPrivateKey` where the second part is the 64-byte DER structure
    /// `SEQUENCE { INTEGER 1, OCTET STRING (48), [0] { OID secp384r1 } }`
    /// (RFC 5915 without `publicKey`). Only needed for interoperability and
    /// for the official test vectors; PassReach stores the two seeds.
    ///
    /// # Errors
    /// [`Error::InvalidKey`].
    pub fn from_rfc_private_key(sk: &[u8]) -> Result<Self, Error> {
        const HEAD: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
        const TAIL: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
        if sk.len() != MLDSA_SEED_LEN + HEAD.len() + P384_SEED_LEN + TAIL.len() {
            return Err(Error::InvalidKey);
        }
        let (seed, rest) = sk.split_at(MLDSA_SEED_LEN);
        let (head, rest) = rest.split_at(HEAD.len());
        let (d, tail) = rest.split_at(P384_SEED_LEN);
        if head != HEAD || tail != TAIL {
            return Err(Error::InvalidKey);
        }
        let mut seed_arr: [u8; MLDSA_SEED_LEN] = seed.try_into().map_err(|_| Error::InvalidKey)?;
        let mut d_arr: [u8; P384_SEED_LEN] = d.try_into().map_err(|_| Error::InvalidKey)?;
        let out = Self::from_seeds(&seed_arr, &d_arr);
        seed_arr.zeroize();
        d_arr.zeroize();
        out
    }

    /// The matching public key.
    #[must_use]
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.public
    }

    /// RFC 10073 Section 3.2 `Composite-ML-DSA.Sign(sk, M, ctx)`, where `M` is
    /// the concatenation of `m_parts`.
    ///
    /// * ML-DSA-87 runs in the hedged mode of FIPS 204 (32 fresh random bytes).
    /// * ECDSA uses the RFC 6979 nonce derivation with 48 fresh random bytes as
    ///   additional input ("hedged ECDSA"), so a failing RNG does not repeat a
    ///   nonce. The result is normalised to low `s` and DER encoded.
    /// * The fresh signature is verified before it is returned, so a computation
    ///   fault cannot leave this function as a signature.
    ///
    /// # Errors
    /// [`Error::InvalidContext`], [`Error::Rng`] or [`Error::Signing`].
    pub fn sign_rfc<R: TryCryptoRng + ?Sized>(
        &self,
        m_parts: &[&[u8]],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let m_prime = message_representative(ctx, &prehash(m_parts))?;

        // Draw all randomness first so that an RNG failure is reported as such.
        let mut rnd = [0u8; MLDSA_SEED_LEN + P384_SEED_LEN];
        rng.try_fill_bytes(&mut rnd).map_err(|_| Error::Rng)?;
        let mut fixed = FixedRng::new(&rnd);
        rnd.zeroize();

        let mldsa_sig = self
            .mldsa
            .sign_randomized(&m_prime, LABEL, &mut fixed)
            .map_err(|_| Error::Signing)?;

        let digest = Sha384::digest(&m_prime);
        let ec_sig: p384::ecdsa::Signature = self
            .ec
            .sign_prehash_with_rng(&mut fixed, &digest)
            .map_err(|_| Error::Signing)?;
        let ec_der = ec_sig.normalize_s().to_der();

        let mut sig = Vec::with_capacity(MLDSA_SIG_LEN + ec_der.len());
        sig.extend_from_slice(&mldsa_sig.encode());
        sig.extend_from_slice(ec_der.as_bytes());

        self.public
            .verify_m_prime(&m_prime, &sig, SPolicy::LowOnly)
            .map_err(|_| Error::Signing)?;
        Ok(sig)
    }

    /// PassReach `sign(sig_priv, label, msg)`: RFC 10073 signature over
    /// `M = label ‖ 0x00 ‖ msg` with `ctx = "passreach/v1"`.
    ///
    /// # Errors
    /// [`Error::InvalidLabel`], [`Error::Rng`] or [`Error::Signing`].
    pub fn sign<R: TryCryptoRng + ?Sized>(
        &self,
        label: &[u8],
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        check_label(label)?;
        self.sign_rfc(&[label, &[0u8], msg], PASSREACH_CTX, rng)
    }
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("key_id", &self.public.key_id())
            .finish_non_exhaustive()
    }
}

/// Hands out exactly the 80 bytes drawn for one signature: 32 for ML-DSA, then
/// 48 for ECDSA. Any further request is an error, never a repeat.
struct FixedRng {
    buf: [u8; MLDSA_SEED_LEN + P384_SEED_LEN],
    pos: usize,
}

impl FixedRng {
    fn new(bytes: &[u8; MLDSA_SEED_LEN + P384_SEED_LEN]) -> Self {
        Self {
            buf: *bytes,
            pos: 0,
        }
    }
}

impl Drop for FixedRng {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// Error of [`FixedRng`]: more randomness requested than was drawn.
#[derive(Clone, Copy, Debug)]
struct Exhausted;

impl core::fmt::Display for Exhausted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("randomness exhausted")
    }
}

impl core::error::Error for Exhausted {}

impl rand_core::TryRng for FixedRng {
    type Error = Exhausted;

    fn try_next_u32(&mut self) -> Result<u32, Exhausted> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Exhausted> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Exhausted> {
        let end = self.pos.checked_add(dst.len()).ok_or(Exhausted)?;
        let src = self.buf.get(self.pos..end).ok_or(Exhausted)?;
        dst.copy_from_slice(src);
        self.pos = end;
        Ok(())
    }
}

impl TryCryptoRng for FixedRng {}
