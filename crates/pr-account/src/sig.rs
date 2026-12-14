// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Signing and verifying chain entries (label `passreach/v1/chain`).
//!
//! Verification goes through [`SignatureCheck`] and signing through
//! [`EntrySigner`], so that the same chain logic runs on real composite
//! signatures ([`Composite`], `pr-crypto`) and, in tests, the vector checks
//! and the fuzz targets, on the placeholder signatures of the draft spec
//! vectors (ADR 0117; [`PlaceholderSignatures`] behind the feature
//! `placeholder-signatures`, ADR 0663).

use alloc::vec::Vec;

use pr_crypto::{SignatureLabel, SigningKey, VerifyingKey};

use crate::AccountError;

/// Verifies one signature over `label ‖ 0x00 ‖ msg` under a public key given
/// as bytes (2689 bytes for composite keys).
pub trait SignatureCheck {
    /// `true` only if `sig` is a valid signature of `msg` with `label` under
    /// `public_key`. Every malformed key or signature is `false`.
    fn verify(&self, public_key: &[u8], label: SignatureLabel, msg: &[u8], sig: &[u8]) -> bool;
}

/// Real signatures: RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` through
/// `pr-crypto` (`spec/protocol.md` §3.4). The only checker a shipped client
/// or server uses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Composite;

impl SignatureCheck for Composite {
    fn verify(&self, public_key: &[u8], label: SignatureLabel, msg: &[u8], sig: &[u8]) -> bool {
        VerifyingKey::from_bytes(public_key)
            .and_then(|k| k.verify(label, msg, sig))
            .is_ok()
    }
}

/// Something that signs chain entries: a device key `DK_sig` or an identity
/// key `IK_sig`.
pub trait EntrySigner {
    /// The public key as it appears in the chain (2689 bytes for composite
    /// keys).
    fn public_key(&self) -> &[u8];
    /// Signs `label ‖ 0x00 ‖ msg`.
    ///
    /// # Errors
    /// [`AccountError::Crypto`] if signing fails.
    fn sign(&self, label: SignatureLabel, msg: &[u8]) -> Result<Vec<u8>, AccountError>;
}

impl EntrySigner for SigningKey {
    fn public_key(&self) -> &[u8] {
        self.verifying_key().as_bytes()
    }

    fn sign(&self, label: SignatureLabel, msg: &[u8]) -> Result<Vec<u8>, AccountError> {
        Ok(pr_crypto::sign(self, label, msg)?)
    }
}

#[cfg(feature = "placeholder-signatures")]
pub use placeholder::{PlaceholderKey, PlaceholderSignatures};

#[cfg(feature = "placeholder-signatures")]
mod placeholder {
    use alloc::vec;
    use alloc::vec::Vec;

    use pr_crypto::SignatureLabel;
    use shake::Shake256;
    use shake::digest::{ExtendableOutput, Update, XofReader};
    use subtle::ConstantTimeEq;

    use super::{EntrySigner, SignatureCheck};
    use crate::AccountError;

    /// Length of a placeholder signature (inside the 4635–4730 bytes of the
    /// CDDL `signature`).
    const LEN: usize = 4729;

    /// `SHAKE256("passreach-mock-sig" ‖ 0x00 ‖ H(pub) ‖ label ‖ 0x00 ‖ msg, 4729)`.
    fn placeholder(public_key: &[u8], label: SignatureLabel, msg: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; LEN];
        let mut xof = Shake256::default()
            .chain(b"passreach-mock-sig\x00")
            .chain(pr_crypto::h(public_key))
            .chain(label.as_str().as_bytes())
            .chain([0u8])
            .chain(msg)
            .finalize_xof();
        xof.read(&mut out);
        out
    }

    /// The placeholder signatures of the draft spec vectors (ADR 0117). They
    /// tell *who* signed, which is all the vectors test; they are not a
    /// signature scheme.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct PlaceholderSignatures;

    impl SignatureCheck for PlaceholderSignatures {
        fn verify(&self, public_key: &[u8], label: SignatureLabel, msg: &[u8], sig: &[u8]) -> bool {
            bool::from(placeholder(public_key, label, msg).ct_eq(sig))
        }
    }

    /// A placeholder "key": just public bytes; signing computes the
    /// placeholder signature over them.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PlaceholderKey {
        public: Vec<u8>,
    }

    impl PlaceholderKey {
        /// A key with these public bytes.
        #[must_use]
        pub fn new(public: &[u8]) -> Self {
            Self {
                public: public.to_vec(),
            }
        }
    }

    impl EntrySigner for PlaceholderKey {
        fn public_key(&self) -> &[u8] {
            &self.public
        }

        fn sign(&self, label: SignatureLabel, msg: &[u8]) -> Result<Vec<u8>, AccountError> {
            Ok(placeholder(&self.public, label, msg))
        }
    }
}
