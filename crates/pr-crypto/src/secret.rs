// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Containers for secret bytes: no `Clone`, no `Debug` output of the
//! content, wiped on drop.

use alloc::vec::Vec;
use core::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Error;

/// Length of a symmetric key: 32 bytes.
pub const SYMMETRIC_KEY_LEN: usize = 32;

/// A 32-byte symmetric key (URK, ASK, vault key, item key, `K_unlock`, …).
///
/// Wiped on drop. Not `Clone`; `Debug` prints no key bytes. Compare two keys
/// with [`SymmetricKey::ct_eq`], which runs in constant time.
pub struct SymmetricKey(Zeroizing<[u8; SYMMETRIC_KEY_LEN]>);

impl SymmetricKey {
    /// Draws a fresh key from the OS CSPRNG.
    ///
    /// # Errors
    /// [`Error::Rng`].
    pub fn generate() -> Result<Self, Error> {
        let mut k = Zeroizing::new([0u8; SYMMETRIC_KEY_LEN]);
        crate::rng::fill(&mut k[..])?;
        Ok(Self(k))
    }

    /// Copies a key from a borrowed array. The caller keeps responsibility
    /// for wiping its own copy.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; SYMMETRIC_KEY_LEN]) -> Self {
        let mut k = Zeroizing::new([0u8; SYMMETRIC_KEY_LEN]);
        k.copy_from_slice(bytes);
        Self(k)
    }

    /// Copies a key from a slice of exactly 32 bytes.
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if `bytes` is not 32 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != SYMMETRIC_KEY_LEN {
            return Err(Error::InvalidKey);
        }
        let mut k = Zeroizing::new([0u8; SYMMETRIC_KEY_LEN]);
        k.copy_from_slice(bytes);
        Ok(Self(k))
    }

    /// Takes ownership of a zeroizing array (no copy is left behind).
    #[must_use]
    pub fn from_zeroizing(bytes: Zeroizing<[u8; SYMMETRIC_KEY_LEN]>) -> Self {
        Self(bytes)
    }

    /// The key bytes, for sealing the key itself or feeding it into a KDF.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SYMMETRIC_KEY_LEN] {
        &self.0
    }

    /// Constant-time equality.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0[..].ct_eq(&other.0[..]))
    }
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SymmetricKey(<redacted>)")
    }
}

/// Secret bytes of variable length, such as a decrypted plaintext.
///
/// Wiped on drop. Not `Clone`; `Debug` prints only the length.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Wraps a buffer; it is wiped when this value is dropped.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Wraps an already zeroizing buffer.
    pub(crate) fn from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// The secret content.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Number of bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True if there are no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Hands over the buffer, still zeroizing.
    #[must_use]
    pub fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        self.0
    }

    /// Interprets exactly 32 bytes as a [`SymmetricKey`] (a sealed key).
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if the length is not 32.
    pub fn to_symmetric_key(&self) -> Result<SymmetricKey, Error> {
        SymmetricKey::from_slice(&self.0)
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<{} bytes redacted>)", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    #[test]
    fn debug_never_shows_bytes() {
        let k = SymmetricKey::from_bytes(&[0xab; 32]);
        assert_eq!(format!("{k:?}"), "SymmetricKey(<redacted>)");
        let s = SecretBytes::new(vec![0xcd; 5]);
        let d = format!("{s:?}");
        assert!(!d.contains("cd") && !d.contains("205"));
        assert!(d.contains("5 bytes"));
    }

    #[test]
    fn key_constructors_and_equality() {
        let a = SymmetricKey::from_bytes(&[1; 32]);
        let b = SymmetricKey::from_slice(&[1; 32]).unwrap();
        let c = SymmetricKey::from_zeroizing(Zeroizing::new([2; 32]));
        assert!(a.ct_eq(&b));
        assert!(!a.ct_eq(&c));
        assert_eq!(a.as_bytes(), &[1; 32]);
        assert_eq!(
            SymmetricKey::from_slice(&[1; 31]).unwrap_err(),
            Error::InvalidKey
        );
        let g1 = SymmetricKey::generate().unwrap();
        let g2 = SymmetricKey::generate().unwrap();
        assert!(!g1.ct_eq(&g2));
        assert_eq!(
            crate::rng::fail::with_failing_rng(SymmetricKey::generate).unwrap_err(),
            Error::Rng
        );
    }

    #[test]
    fn secret_bytes_accessors() {
        let s = SecretBytes::new(vec![3; 32]);
        assert_eq!(s.len(), 32);
        assert!(!s.is_empty());
        assert_eq!(s.expose(), &[3; 32]);
        assert!(
            s.to_symmetric_key()
                .unwrap()
                .ct_eq(&SymmetricKey::from_bytes(&[3; 32]))
        );
        assert_eq!(*s.into_zeroizing(), vec![3; 32]);
        let e = SecretBytes::new(vec![]);
        assert!(e.is_empty());
        assert_eq!(e.to_symmetric_key().unwrap_err(), Error::InvalidKey);
    }
}
