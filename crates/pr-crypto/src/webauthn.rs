// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! WebAuthn credential keys for the passkey authenticator (C-11).
//!
//! - ES256 (COSE −7: ECDSA P-256 with SHA-256). The stored private key is the
//!   32-byte big-endian P-256 scalar. Signatures are RFC 6979 hedged with 32
//!   bytes from the CSPRNG, low-S, ASN.1 DER (WebAuthn §6.5.6).
//! - EdDSA (COSE −8: Ed25519, RFC 8032 pure). The stored private key is the
//!   32-byte seed. Signing follows RFC 8032 §5.1.6 on `curve25519-dalek`'s
//!   constant-time base-point multiplication; checked against the RFC 8032
//!   §7.1 vectors.
//!
//! Keys live encrypted inside an item (`Passkey.private_key`) and are held
//! here only in zeroizing memory. Every signature is verified before it is
//! returned.

use alloc::vec::Vec;
use core::fmt;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::{Scalar, clamp_integer};
use ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroize;
use zeroize::Zeroizing;

use crate::Error;

/// COSE algorithm identifier of ES256.
pub const COSE_ES256: i64 = -7;
/// Length of a stored ES256 private key (P-256 scalar).
pub const ES256_PRIVATE_KEY_LEN: usize = 32;
/// Scalar draws [`Es256Key::generate`] makes before it gives up.
const GENERATE_ATTEMPTS: usize = 8;

/// An ES256 credential private key.
pub struct Es256Key {
    sk: SigningKey,
}

impl Es256Key {
    /// Draws a new key from the CSPRNG.
    ///
    /// # Errors
    /// [`Error::Rng`] if the generator fails or keeps producing invalid scalars.
    pub fn generate() -> Result<Self, Error> {
        let mut d = Zeroizing::new([0u8; ES256_PRIVATE_KEY_LEN]);
        for _ in 0..GENERATE_ATTEMPTS {
            crate::rng::fill(&mut d[..])?;
            if let Ok(k) = Self::from_bytes(&d[..]) {
                return Ok(k);
            }
        }
        Err(Error::Rng)
    }

    /// Loads a stored key (32-byte scalar).
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if the length is wrong or the scalar is 0 or ≥ n.
    pub fn from_bytes(d: &[u8]) -> Result<Self, Error> {
        if d.len() != ES256_PRIVATE_KEY_LEN {
            return Err(Error::InvalidKey);
        }
        let sk = SigningKey::from_slice(d).map_err(|_| Error::InvalidKey)?;
        Ok(Self { sk })
    }

    /// The scalar to store (encrypted) in the item.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.sk.to_bytes().to_vec())
    }

    /// The public point's affine coordinates `(x, y)` for the COSE key.
    #[must_use]
    pub fn public_xy(&self) -> ([u8; 32], [u8; 32]) {
        let point = self.sk.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        if bytes.len() == 65 {
            x.copy_from_slice(&bytes[1..33]);
            y.copy_from_slice(&bytes[33..65]);
        }
        (x, y)
    }

    /// The uncompressed SEC1 public point `0x04 ‖ X ‖ Y`.
    #[must_use]
    pub fn public_sec1(&self) -> Vec<u8> {
        self.sk
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }

    /// Signs `msg` (`authenticatorData ‖ clientDataHash`) and returns the DER
    /// signature.
    ///
    /// # Errors
    /// [`Error::Rng`] if the generator fails, [`Error::Signing`] if the
    /// self-check fails.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let digest = Sha256::digest(msg);
        let mut extra = Zeroizing::new([0u8; 32]);
        crate::rng::fill(&mut extra[..])?;
        let (sig, _) = ecdsa::hazmat::sign_prehashed_rfc6979::<p256::NistP256, Sha256>(
            self.sk.as_nonzero_scalar(),
            &digest,
            &extra[..],
        );
        let sig = sig.normalize_s();
        if self
            .sk
            .verifying_key()
            .verify_prehash(&digest, &sig)
            .is_err()
        {
            return Err(Error::Signing);
        }
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

impl fmt::Debug for Es256Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Es256Key(<redacted>)")
    }
}

/// COSE algorithm identifier of EdDSA.
pub const COSE_EDDSA: i64 = -8;
/// Length of a stored Ed25519 private key (seed).
pub const ED25519_SEED_LEN: usize = 32;

/// An Ed25519 credential private key (RFC 8032).
pub struct Ed25519Key {
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    a: Scalar,
    prefix: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl Ed25519Key {
    /// Draws a new seed from the CSPRNG.
    ///
    /// # Errors
    /// [`Error::Rng`] if the generator fails.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
        crate::rng::fill(&mut seed[..])?;
        Self::from_bytes(&seed[..])
    }

    /// Loads a stored seed.
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if the length is wrong.
    pub fn from_bytes(seed: &[u8]) -> Result<Self, Error> {
        let seed: [u8; ED25519_SEED_LEN] = seed.try_into().map_err(|_| Error::InvalidKey)?;
        let seed = Zeroizing::new(seed);
        let mut h: Zeroizing<[u8; 64]> = Zeroizing::new(Sha512::digest(&seed[..]).into());
        let mut lower = Zeroizing::new([0u8; 32]);
        lower.copy_from_slice(&h[..32]);
        let clamped = Zeroizing::new(clamp_integer(*lower));
        let a = Scalar::from_bytes_mod_order(*clamped);
        let public = EdwardsPoint::mul_base_clamped(*clamped)
            .compress()
            .to_bytes();
        let mut prefix = Zeroizing::new([0u8; 32]);
        prefix.copy_from_slice(&h[32..]);
        h.zeroize();
        Ok(Self {
            seed,
            a,
            prefix,
            public,
        })
    }

    /// The seed to store (encrypted) in the item.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.seed.to_vec())
    }

    /// The 32-byte public key (compressed Edwards point).
    #[must_use]
    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    /// Signs `msg` (RFC 8032 §5.1.6, pure Ed25519) and returns `R ‖ S`.
    ///
    /// # Errors
    /// [`Error::Signing`] if the self-check fails.
    pub fn sign(&self, msg: &[u8]) -> Result<[u8; 64], Error> {
        let mut hr = Sha512::new();
        hr.update(&self.prefix[..]);
        hr.update(msg);
        let mut r_wide: Zeroizing<[u8; 64]> = Zeroizing::new(hr.finalize().into());
        let mut r = Scalar::from_bytes_mod_order_wide(&r_wide);
        r_wide.zeroize();
        let big_r = EdwardsPoint::mul_base(&r).compress();
        let mut hk = Sha512::new();
        hk.update(big_r.as_bytes());
        hk.update(self.public);
        hk.update(msg);
        let k_wide: [u8; 64] = hk.finalize().into();
        let k = Scalar::from_bytes_mod_order_wide(&k_wide);
        let s = r + k * self.a;
        r.zeroize();
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(big_r.as_bytes());
        sig[32..].copy_from_slice(s.as_bytes());
        if ed25519_verify(&self.public, msg, &sig).is_err() {
            sig.zeroize();
            return Err(Error::Signing);
        }
        Ok(sig)
    }
}

impl Drop for Ed25519Key {
    fn drop(&mut self) {
        self.a.zeroize();
    }
}

impl fmt::Debug for Ed25519Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519Key(<redacted>)")
    }
}

/// Verifies a pure Ed25519 signature (cofactorless, canonical `S`, as RFC
/// 8032 §5.1.7 without the optional cofactor).
///
/// # Errors
/// [`Error::BadSignature`] for any failure.
pub fn ed25519_verify(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), Error> {
    let a = CompressedEdwardsY(*public)
        .decompress()
        .ok_or(Error::BadSignature)?;
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..]);
    let s =
        Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)).ok_or(Error::BadSignature)?;
    let mut hk = Sha512::new();
    hk.update(r_bytes);
    hk.update(public);
    hk.update(msg);
    let k_wide: [u8; 64] = hk.finalize().into();
    let k = Scalar::from_bytes_mod_order_wide(&k_wide);
    let check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &(-a), &s).compress();
    if check.as_bytes() == &r_bytes {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}

/// SHA-256 (WebAuthn rpIdHash and clientDataHash).
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Verifies an ES256 DER signature over `msg` with an uncompressed SEC1 key.
///
/// # Errors
/// [`Error::BadSignature`] for any failure.
pub fn es256_verify(public_sec1: &[u8], msg: &[u8], der_sig: &[u8]) -> Result<(), Error> {
    let vk = VerifyingKey::from_sec1_bytes(public_sec1).map_err(|_| Error::BadSignature)?;
    let sig = Signature::from_der(der_sig).map_err(|_| Error::BadSignature)?;
    let digest = Sha256::digest(msg);
    vk.verify_prehash(&digest, &sig)
        .map_err(|_| Error::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let k = Es256Key::generate().unwrap();
        let s = k.sign(b"auth data and hash").unwrap();
        es256_verify(&k.public_sec1(), b"auth data and hash", &s).unwrap();
        assert!(es256_verify(&k.public_sec1(), b"other", &s).is_err());
        let k2 = Es256Key::from_bytes(&k.to_bytes()).unwrap();
        assert_eq!(k2.public_sec1(), k.public_sec1());
        assert_eq!(std::format!("{k:?}"), "Es256Key(<redacted>)");
    }

    #[test]
    fn rejects_bad_scalars() {
        assert!(Es256Key::from_bytes(&[0u8; 32]).is_err());
        assert!(Es256Key::from_bytes(&[0xffu8; 32]).is_err());
        assert!(Es256Key::from_bytes(&[1u8; 31]).is_err());
    }

    /// RFC 6979 A.2.5 P-256 key: public point matches the published value.
    #[test]
    fn rfc6979_public_key() {
        let d = hex32("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let k = Es256Key::from_bytes(&d).unwrap();
        let (x, y) = k.public_xy();
        assert_eq!(
            x,
            hex32("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6")
        );
        assert_eq!(
            y,
            hex32("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")
        );
    }

    fn hex32(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }

    fn hex(s: &str) -> std::vec::Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8032 §7.1 TEST 1, TEST 2 and TEST 3.
    #[test]
    fn rfc8032_vectors() {
        let cases = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];
        for (sk, pk, msg, sig) in cases {
            let k = Ed25519Key::from_bytes(&hex(sk)).unwrap();
            assert_eq!(k.public(), hex32(pk));
            let s = k.sign(&hex(msg)).unwrap();
            assert_eq!(s.to_vec(), hex(sig));
            let s: [u8; 64] = s;
            ed25519_verify(&k.public(), &hex(msg), &s).unwrap();
            let mut bad = s;
            bad[0] ^= 1;
            assert!(ed25519_verify(&k.public(), &hex(msg), &bad).is_err());
        }
        assert_eq!(
            std::format!("{:?}", Ed25519Key::generate().unwrap()),
            "Ed25519Key(<redacted>)"
        );
        assert!(Ed25519Key::from_bytes(&[0u8; 31]).is_err());
    }
}
