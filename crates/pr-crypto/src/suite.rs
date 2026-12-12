// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The building blocks of `08` §2 behind traits.
//!
//! Protocol crates (`pr-account`, `pr-vault`, `pr-sync`, …) can be written
//! against these traits, so that a later suite ("PR1", or a `PR2` after a
//! draft change, ADR 0303 "Migration") plugs in without touching them, and
//! tests can substitute a part (for example a fast password KDF). Every
//! implementation must keep the contracts stated on [`Suite0`]'s free
//! functions: one error per opening path, randomness drawn inside, no
//! panics.

use alloc::vec::Vec;

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm-kdf"))]
use crate::KdfParams;
use crate::labels::HkdfLabel;
use crate::{
    AeadSealed, Error, KEM_CT_LEN, KemPrivateKey, KemPublicKey, KemSharedSecret, SealInfo,
    SealedTo, SecretBytes, SignatureLabel, SigningKey, SymmetricKey, VerifyingKey,
};

/// Symmetric AEAD with commitment (`aead_seal` / `aead_open`).
pub trait Aead {
    /// See [`crate::aead_seal`].
    ///
    /// # Errors
    /// As [`crate::aead_seal`].
    fn aead_seal(
        &self,
        key: &SymmetricKey,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<AeadSealed, Error>;

    /// See [`crate::aead_open`]. Must fail only with [`Error::Decrypt`].
    ///
    /// # Errors
    /// [`Error::Decrypt`].
    fn aead_open(
        &self,
        key: &SymmetricKey,
        aad: &[u8],
        commit: &[u8],
        nonce: &[u8],
        ct: &[u8],
    ) -> Result<SecretBytes, Error>;
}

/// Sealing to a public key and the bare KEM.
pub trait SealToKem {
    /// Private KEM key type.
    type KemPrivateKey;
    /// Public KEM key type.
    type KemPublicKey;

    /// See [`crate::seal_to`].
    ///
    /// # Errors
    /// As [`crate::seal_to`].
    fn seal_to(
        &self,
        recipient: &Self::KemPublicKey,
        info: &SealInfo,
        plaintext: &[u8],
    ) -> Result<SealedTo, Error>;

    /// See [`crate::open_from`]. Must fail only with [`Error::Decrypt`].
    ///
    /// # Errors
    /// [`Error::Decrypt`].
    fn open_from(
        &self,
        recipient: &Self::KemPrivateKey,
        info: &SealInfo,
        kem_ct: &[u8],
        sealed: &[u8],
    ) -> Result<SecretBytes, Error>;

    /// See [`crate::kem_encap`].
    ///
    /// # Errors
    /// As [`crate::kem_encap`].
    fn kem_encap(
        &self,
        recipient: &Self::KemPublicKey,
    ) -> Result<(KemSharedSecret, [u8; KEM_CT_LEN]), Error>;

    /// See [`crate::kem_decap`]. Must fail only with [`Error::Decrypt`].
    ///
    /// # Errors
    /// [`Error::Decrypt`].
    fn kem_decap(&self, sk: &Self::KemPrivateKey, kem_ct: &[u8]) -> Result<KemSharedSecret, Error>;
}

/// Signatures.
pub trait Signature {
    /// Signing key type.
    type SigningKey;
    /// Verifying key type.
    type VerifyingKey;

    /// See [`crate::sign`].
    ///
    /// # Errors
    /// As [`crate::sign`].
    fn sign(
        &self,
        key: &Self::SigningKey,
        label: SignatureLabel,
        msg: &[u8],
    ) -> Result<Vec<u8>, Error>;

    /// See [`crate::verify`]. Must fail only with [`Error::BadSignature`].
    ///
    /// # Errors
    /// [`Error::BadSignature`].
    fn verify(
        &self,
        key: &Self::VerifyingKey,
        label: SignatureLabel,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error>;
}

/// Password KDF and HKDF.
pub trait Kdf {
    /// See [`crate::argon2id`]. Not on `wasm32` without the feature
    /// `wasm-kdf` (browsers use `pr-crypto-kdf-wasm`, ADR 0544).
    ///
    /// # Errors
    /// As [`crate::argon2id`].
    #[cfg(any(not(target_arch = "wasm32"), feature = "wasm-kdf"))]
    fn password_kdf(
        &self,
        password: &[u8],
        salt: &[u8; 32],
        params: &KdfParams,
    ) -> Result<SymmetricKey, Error>;

    /// See [`crate::hkdf`].
    ///
    /// # Errors
    /// As [`crate::hkdf`].
    fn hkdf(
        &self,
        ikm: &[u8],
        salt: &[u8],
        label: HkdfLabel,
        info_rest: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), Error>;

    /// See [`crate::hkdf_expand`].
    ///
    /// # Errors
    /// As [`crate::hkdf_expand`].
    fn hkdf_expand(
        &self,
        prk: &[u8],
        label: HkdfLabel,
        info_rest: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), Error>;

    /// See [`crate::h`].
    fn hash(&self, data: &[u8]) -> [u8; 32];
}

/// A complete suite (`spec/protocol.md` §1.3).
pub trait CryptoSuite: Aead + SealToKem + Signature + Kdf {
    /// The `suite` value in every outer structure.
    const SUITE_ID: u64;
}

/// Suite 0, "PR1 draft": the implementation in this crate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Suite0;

impl Aead for Suite0 {
    fn aead_seal(
        &self,
        key: &SymmetricKey,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<AeadSealed, Error> {
        crate::aead_seal(key, aad, plaintext)
    }

    fn aead_open(
        &self,
        key: &SymmetricKey,
        aad: &[u8],
        commit: &[u8],
        nonce: &[u8],
        ct: &[u8],
    ) -> Result<SecretBytes, Error> {
        crate::aead_open(key, aad, commit, nonce, ct)
    }
}

impl SealToKem for Suite0 {
    type KemPrivateKey = KemPrivateKey;
    type KemPublicKey = KemPublicKey;

    fn seal_to(
        &self,
        recipient: &KemPublicKey,
        info: &SealInfo,
        plaintext: &[u8],
    ) -> Result<SealedTo, Error> {
        crate::seal_to(recipient, info, plaintext)
    }

    fn open_from(
        &self,
        recipient: &KemPrivateKey,
        info: &SealInfo,
        kem_ct: &[u8],
        sealed: &[u8],
    ) -> Result<SecretBytes, Error> {
        crate::open_from(recipient, info, kem_ct, sealed)
    }

    fn kem_encap(
        &self,
        recipient: &KemPublicKey,
    ) -> Result<(KemSharedSecret, [u8; KEM_CT_LEN]), Error> {
        crate::kem_encap(recipient)
    }

    fn kem_decap(&self, sk: &KemPrivateKey, kem_ct: &[u8]) -> Result<KemSharedSecret, Error> {
        crate::kem_decap(sk, kem_ct)
    }
}

impl Signature for Suite0 {
    type SigningKey = SigningKey;
    type VerifyingKey = VerifyingKey;

    fn sign(&self, key: &SigningKey, label: SignatureLabel, msg: &[u8]) -> Result<Vec<u8>, Error> {
        crate::sign(key, label, msg)
    }

    fn verify(
        &self,
        key: &VerifyingKey,
        label: SignatureLabel,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        crate::verify(key, label, msg, sig)
    }
}

impl Kdf for Suite0 {
    #[cfg(any(not(target_arch = "wasm32"), feature = "wasm-kdf"))]
    fn password_kdf(
        &self,
        password: &[u8],
        salt: &[u8; 32],
        params: &KdfParams,
    ) -> Result<SymmetricKey, Error> {
        crate::argon2id(password, salt, params)
    }

    fn hkdf(
        &self,
        ikm: &[u8],
        salt: &[u8],
        label: HkdfLabel,
        info_rest: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), Error> {
        crate::hkdf(ikm, salt, label, info_rest, out)
    }

    fn hkdf_expand(
        &self,
        prk: &[u8],
        label: HkdfLabel,
        info_rest: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), Error> {
        crate::hkdf_expand(prk, label, info_rest, out)
    }

    fn hash(&self, data: &[u8]) -> [u8; 32] {
        crate::h(data)
    }
}

impl CryptoSuite for Suite0 {
    const SUITE_ID: u64 = crate::SUITE_ID;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::labels::AUTH;
    use crate::{KdfParams, SealLabel};

    /// Exercises every trait method through a generic function, as a protocol
    /// crate would.
    fn round_trip<
        S: CryptoSuite<
                KemPrivateKey = KemPrivateKey,
                KemPublicKey = KemPublicKey,
                SigningKey = SigningKey,
                VerifyingKey = VerifyingKey,
            >,
    >(
        s: &S,
    ) {
        assert_eq!(S::SUITE_ID, 0);
        let k = SymmetricKey::from_bytes(&[1; 32]);
        let aad = [
            0x82, 0x00, 0x68, b'p', b'i', b'n', b'-', b's', b'l', b'o', b't',
        ];
        let a = s.aead_seal(&k, &aad, b"pt").unwrap();
        assert_eq!(
            s.aead_open(&k, &aad, &a.commit, &a.nonce, &a.ct)
                .unwrap()
                .expose(),
            b"pt"
        );

        let sk = KemPrivateKey::from_seed(&[2; 32]).unwrap();
        let info = SealInfo::new(SealLabel::VaultKey, sk.public_key(), [0; 16], 0);
        let st = s.seal_to(sk.public_key(), &info, b"vk").unwrap();
        assert_eq!(
            s.open_from(&sk, &info, &st.kem_ct, &st.sealed)
                .unwrap()
                .expose(),
            b"vk"
        );
        let (ss, ct) = s.kem_encap(sk.public_key()).unwrap();
        assert_eq!(s.kem_decap(&sk, &ct).unwrap().as_bytes(), ss.as_bytes());

        let sig_key = SigningKey::from_seed_bytes(&[3; 80]).unwrap();
        let sig = s.sign(&sig_key, AUTH, b"challenge").unwrap();
        assert!(
            s.verify(sig_key.verifying_key(), AUTH, b"challenge", &sig)
                .is_ok()
        );

        let pw = s.password_kdf(b"pin", &[4; 32], &KdfParams::PIN).unwrap();
        let mut out = [0u8; 32];
        s.hkdf(pw.as_bytes(), b"", crate::labels::PIN_UNLOCK, &[], &mut out)
            .unwrap();
        s.hkdf_expand(&[0; 64], crate::labels::UNLOCK, &[b"y"], &mut out)
            .unwrap();
        assert_eq!(s.hash(b"abc"), crate::h(b"abc"));
    }

    #[test]
    fn suite0_implements_every_trait() {
        round_trip(&Suite0);
    }
}
