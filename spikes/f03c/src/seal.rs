//! Variant A: `seal_to` as single-shot HPKE Base mode (RFC 9180 §6.1) with
//! KEM MLKEM1024-P384 (`0x0051`), KDF HKDF-SHA-512 (`0x0003`) and AEAD
//! ChaCha20-Poly1305 (`0x0003`), on top of the `hpke` crate.
//!
//! Byte-level summary (details in the ADR):
//!
//! ```text
//! recipient_kem_pub = ek_PQ (1568) ‖ ek_T (97, SEC1 uncompressed P-384)      1665 B
//! private key       = seed (32); SHAKE256(seed, 112) = seed_PQ (64) ‖ seed_T (48)
//! kem_ct  (= enc)   = ct_PQ (1568) ‖ ct_T (97, SEC1 uncompressed P-384)      1665 B
//! sealed            = ChaCha20-Poly1305(key, base_nonce, aad = "", plaintext) len + 16 B
//! ```
//!
//! `info` is the HPKE `info` parameter, the AAD is empty, and exactly one
//! message (sequence number 0) is sealed per encapsulation.

use hpke::{
    Deserializable, HpkeError, Kem as KemTrait, OpModeR, OpModeS, Serializable,
    aead::ChaCha20Poly1305,
    kdf::HkdfSha512,
    kem::MlKem1024P384,
    rand_core::CryptoRng,
};
use zeroize::Zeroize;

/// Length of the recipient public key: ML-KEM-1024 `ek` (1568) ‖ P-384 point (97).
pub const PUBLIC_KEY_LEN: usize = 1665;
/// Length of `kem_ct`: ML-KEM-1024 ciphertext (1568) ‖ ephemeral P-384 point (97).
pub const KEM_CT_LEN: usize = 1665;
/// Length of the private key seed.
pub const SEED_LEN: usize = 32;
/// Length of the KEM shared secret.
pub const SHARED_SECRET_LEN: usize = 32;
/// `sealed.len() - plaintext.len()`: the Poly1305 tag.
pub const SEAL_OVERHEAD: usize = 16;
/// Upper bound for `info` accepted by this wrapper. The `hpke` crate panics
/// for `info.len() + 5 >= 2^16`; we stay far below and never reach that.
pub const MAX_INFO_LEN: usize = 4096;

type Kem = MlKem1024P384;
type Kdf = HkdfSha512;
type Aead = ChaCha20Poly1305;

/// Errors of this module.
///
/// Opening has exactly one failure value, [`Error::Decrypt`], whatever went
/// wrong (length, invalid ephemeral point, wrong key, wrong `info`, tag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A public key was rejected (length, ML-KEM modulus check, P-384 point
    /// not on the curve, compressed or identity encoding).
    InvalidKey,
    /// Sender-side input rejected (`info` longer than [`MAX_INFO_LEN`]).
    InvalidInput,
    /// Opening failed.
    Decrypt,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::InvalidKey => "invalid key",
            Error::InvalidInput => "invalid input",
            Error::Decrypt => "decryption failed",
        })
    }
}

impl core::error::Error for Error {}

/// A validated recipient public key (encapsulation key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientPublicKey(<Kem as KemTrait>::PublicKey);

impl RecipientPublicKey {
    /// Parses and validates `ek_PQ ‖ ek_T`.
    ///
    /// Rejects: wrong length, ML-KEM encapsulation key failing the FIPS 203
    /// modulus check, P-384 part that is not an uncompressed SEC1 encoding of
    /// a point on the curve (the identity has no 97-byte encoding).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        <Kem as KemTrait>::PublicKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidKey)
    }

    /// Serialises to `ek_PQ ‖ ek_T`.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        self.0.write_exact(&mut out);
        out
    }
}

/// A recipient private key (decapsulation key). Its only serialised form is
/// the 32-byte seed.
#[derive(Clone)]
pub struct RecipientPrivateKey(<Kem as KemTrait>::PrivateKey);

impl RecipientPrivateKey {
    /// Expands a 32-byte seed (`DeriveKeyPair(seed)` of the hybrid KEM).
    ///
    /// Panics with probability < 2^-192 for a uniformly random seed (P-384
    /// rejection sampling, see the ADR); this is behaviour of the `hpke`
    /// crate.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        match <Kem as KemTrait>::PrivateKey::from_bytes(seed) {
            Ok(sk) => Self(sk),
            // from_bytes only fails on a length mismatch, which the type rules out.
            Err(_) => unreachable!("32-byte seed is always accepted"),
        }
    }

    /// Generates a fresh key: `seed = random(32)`, as `GenerateKeyPair` of
    /// draft-irtf-cfrg-hybrid-kems-12 §5.2.
    pub fn generate_with_rng(rng: &mut impl CryptoRng) -> Self {
        let mut seed = [0u8; SEED_LEN];
        rng.fill_bytes(&mut seed);
        let sk = Self::from_seed(&seed);
        seed.zeroize();
        sk
    }

    /// Returns the seed.
    pub fn to_seed(&self) -> [u8; SEED_LEN] {
        let mut out = [0u8; SEED_LEN];
        self.0.write_exact(&mut out);
        out
    }

    /// Returns the matching public key.
    pub fn public_key(&self) -> RecipientPublicKey {
        RecipientPublicKey(Kem::sk_to_pk(&self.0))
    }
}

/// Output of [`seal_to_with_rng`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// HPKE `enc`.
    pub kem_ct: [u8; KEM_CT_LEN],
    /// HPKE ciphertext including the 16-byte tag.
    pub sealed: Vec<u8>,
}

/// `seal_to(recipient_kem_pub, info, plaintext) -> { kem_ct, sealed }`.
pub fn seal_to_with_rng(
    recipient: &RecipientPublicKey,
    info: &[u8],
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Sealed, Error> {
    if info.len() > MAX_INFO_LEN {
        return Err(Error::InvalidInput);
    }
    let (enc, sealed) = hpke::single_shot_seal_with_rng::<Aead, Kdf, Kem>(
        &OpModeS::Base,
        &recipient.0,
        info,
        plaintext,
        b"",
        rng,
    )
    .map_err(|_| Error::InvalidInput)?;
    let mut kem_ct = [0u8; KEM_CT_LEN];
    enc.write_exact(&mut kem_ct);
    Ok(Sealed { kem_ct, sealed })
}

/// [`seal_to_with_rng`] with the system RNG.
#[cfg(feature = "getrandom")]
pub fn seal_to(
    recipient: &RecipientPublicKey,
    info: &[u8],
    plaintext: &[u8],
) -> Result<Sealed, Error> {
    seal_to_with_rng(recipient, info, plaintext, &mut sys_rng())
}

/// Opens the output of `seal_to`. Every failure is [`Error::Decrypt`].
pub fn open_from(
    recipient: &RecipientPrivateKey,
    info: &[u8],
    kem_ct: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, Error> {
    if info.len() > MAX_INFO_LEN || kem_ct.len() != KEM_CT_LEN || sealed.len() < SEAL_OVERHEAD {
        return Err(Error::Decrypt);
    }
    let enc = <Kem as KemTrait>::EncappedKey::from_bytes(kem_ct).map_err(|_| Error::Decrypt)?;
    hpke::single_shot_open::<Aead, Kdf, Kem>(&OpModeR::Base, &recipient.0, &enc, info, sealed, b"")
        .map_err(|_: HpkeError| Error::Decrypt)
}

/// The hybrid KEM on its own: `(shared_secret, kem_ct) = Encaps(ek)`.
///
/// Needed by pairing (08 §7.1), which mixes the KEM shared secret with the
/// pairing secret itself.
pub fn kem_encap_with_rng(
    recipient: &RecipientPublicKey,
    rng: &mut impl CryptoRng,
) -> Result<([u8; SHARED_SECRET_LEN], [u8; KEM_CT_LEN]), Error> {
    let (ss, enc) =
        Kem::encap_with_rng(&recipient.0, None, rng).map_err(|_| Error::InvalidInput)?;
    let mut kem_ct = [0u8; KEM_CT_LEN];
    enc.write_exact(&mut kem_ct);
    Ok((ss.0.into(), kem_ct))
}

/// [`kem_encap_with_rng`] with the system RNG.
#[cfg(feature = "getrandom")]
pub fn kem_encap(
    recipient: &RecipientPublicKey,
) -> Result<([u8; SHARED_SECRET_LEN], [u8; KEM_CT_LEN]), Error> {
    kem_encap_with_rng(recipient, &mut sys_rng())
}

/// The hybrid KEM on its own: `shared_secret = Decaps(dk, kem_ct)`.
///
/// Fails only for a wrong length or an invalid P-384 point. A modified
/// ML-KEM part yields a different, pseudorandom secret (implicit rejection).
pub fn kem_decap(
    recipient: &RecipientPrivateKey,
    kem_ct: &[u8],
) -> Result<[u8; SHARED_SECRET_LEN], Error> {
    let enc = <Kem as KemTrait>::EncappedKey::from_bytes(kem_ct).map_err(|_| Error::Decrypt)?;
    let ss = Kem::decap(&recipient.0, None, &enc).map_err(|_| Error::Decrypt)?;
    Ok(ss.0.into())
}

#[cfg(feature = "getrandom")]
impl RecipientPrivateKey {
    /// [`RecipientPrivateKey::generate_with_rng`] with the system RNG.
    pub fn generate() -> Self {
        Self::generate_with_rng(&mut sys_rng())
    }
}

#[cfg(feature = "getrandom")]
fn sys_rng() -> impl CryptoRng {
    hpke::rand_core::UnwrapErr(getrandom::SysRng)
}
