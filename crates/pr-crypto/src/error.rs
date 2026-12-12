// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The error type of the crate.

use core::fmt;

/// Every error `pr-crypto` returns.
///
/// Opening and verification paths each have exactly one error value, so
/// that a caller (and through it an attacker) never learns *why* an input
/// was rejected: [`aead_open`](crate::aead_open), [`open_from`](crate::open_from)
/// and [`kem_decap`](crate::kem_decap) return only [`Error::Decrypt`];
/// [`verify`](crate::verify) returns only [`Error::BadSignature`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Opening failed: wrong key, wrong associated data or `info`, modified
    /// or malformed ciphertext, wrong length. The single error of every
    /// opening path.
    Decrypt,
    /// Verification failed: malformed key use, wrong label, modified message
    /// or signature, wrong length, high-S, non-canonical DER. The single
    /// error of [`verify`](crate::verify).
    BadSignature,
    /// Key bytes were rejected on import: wrong length, a scalar out of
    /// range, a point not on the curve or not uncompressed, an ML-KEM
    /// encapsulation key failing the FIPS 203 modulus check.
    InvalidKey,
    /// A sender-side input is out of range: plaintext, associated data or
    /// `info` too long, a `SealInfo` naming another recipient, a label
    /// outside the alphabet, a padding input above the item limit.
    InvalidInput,
    /// The operating system's random number generator failed. Nothing was
    /// produced.
    Rng,
    /// A memory allocation failed (Argon2id needs 256 MiB). Reported as
    /// "out of memory", never as a wrong password (ADR 0304).
    OutOfMemory,
    /// Argon2id parameters outside the allowed range (`spec/protocol.md`
    /// §4.1: m 64–256 MiB, t 3–16, p = 1).
    KdfParams,
    /// Signing failed: a component signer failed or the fresh signature did
    /// not verify (ADR 0302 step 8). No signature is released.
    Signing,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Decrypt => "decryption failed",
            Error::BadSignature => "invalid signature",
            Error::InvalidKey => "invalid key",
            Error::InvalidInput => "invalid input",
            Error::Rng => "random number generator failed",
            Error::OutOfMemory => "out of memory",
            Error::KdfParams => "KDF parameters out of range",
            Error::Signing => "signing failed",
        })
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use alloc::string::ToString;

    #[test]
    fn every_error_has_a_distinct_message() {
        let all = [
            Error::Decrypt,
            Error::BadSignature,
            Error::InvalidKey,
            Error::InvalidInput,
            Error::Rng,
            Error::OutOfMemory,
            Error::KdfParams,
            Error::Signing,
        ];
        let mut msgs: alloc::vec::Vec<_> = all.iter().map(ToString::to_string).collect();
        msgs.sort();
        msgs.dedup();
        assert_eq!(msgs.len(), all.len());
        assert_eq!(Error::Decrypt.to_string(), "decryption failed");
    }
}
