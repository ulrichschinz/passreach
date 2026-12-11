//! Spike F-03e (K-05): context-committing AEAD for PassReach.
//!
//! This is the construction recommended by `ANALYSIS.md` (a modification of
//! `docs/08-protokoll-praezisierung.md` §2: the nonce and the AAD digest are
//! bound into the HKDF `info` of both derived values).
//!
//! ```text
//! L_ENC  = "passreach/v1/aead/enc"      (21 bytes ASCII)
//! L_COM  = "passreach/v1/aead/commit"   (24 bytes ASCII)
//! h_aad  = SHA-512(aad)[0..32]
//! prk    = HKDF-Extract(salt = "", ikm = key32)                 (HMAC-SHA-512)
//! ctx    = 0x00 ‖ nonce(24) ‖ h_aad(32)                         (57 bytes)
//! k_enc  = HKDF-Expand(prk, info = L_ENC ‖ ctx, 32)
//! commit = HKDF-Expand(prk, info = L_COM ‖ ctx, 32)
//! ct‖tag = XChaCha20-Poly1305(k_enc, nonce, plaintext, aad' = h_aad ‖ commit)
//! output = { commit: 32 B, nonce: 24 B, ct: len(plaintext) + 16 B }
//! ```
//!
//! `open` recomputes `commit`, compares it in constant time and only then runs
//! the inner AEAD. Every failure is the single value [`Error::Decrypt`].
//!
//! The spike API takes the nonce as a parameter so that tests and vectors are
//! deterministic. The production API (`pr-crypto`) must draw the nonce from the
//! OS CSPRNG internally and must not expose a caller-supplied nonce.

#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Key, Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Key length in bytes.
pub const KEY_LEN: usize = 32;
/// Nonce length in bytes (XChaCha20).
pub const NONCE_LEN: usize = 24;
/// Commitment length in bytes.
pub const COMMIT_LEN: usize = 32;
/// Poly1305 tag length in bytes; `ct` is always this much longer than the plaintext.
pub const TAG_LEN: usize = 16;
/// Largest plaintext this wrapper accepts (PassReach never seals more than 8 MiB at once;
/// the cap keeps the Poly1305 forgery bound and the worst-case decryption work explicit).
pub const MAX_PLAINTEXT_LEN: usize = 64 * 1024 * 1024;

/// HKDF info label for the per-message encryption key.
pub const LABEL_ENC: &[u8] = b"passreach/v1/aead/enc";
/// HKDF info label for the commitment.
pub const LABEL_COMMIT: &[u8] = b"passreach/v1/aead/commit";

/// The only error `open` can return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Anything went wrong: wrong key, wrong aad, modified or malformed input.
    Decrypt,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("decryption failed")
    }
}

/// Output of [`seal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// Commitment to (key, nonce, aad).
    pub commit: [u8; COMMIT_LEN],
    /// The nonce that was used.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext followed by the 16-byte Poly1305 tag.
    pub ct: Vec<u8>,
}

/// `H(x)` of the protocol: SHA-512 truncated to its first 32 bytes.
#[must_use]
pub fn h32(data: &[u8]) -> [u8; 32] {
    let d = Sha512::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    out
}

/// Per-message secrets and the public commitment.
struct Derived {
    k_enc: [u8; 32],
    commit: [u8; COMMIT_LEN],
    aad_prime: [u8; 64],
}

impl Drop for Derived {
    fn drop(&mut self) {
        self.k_enc.zeroize();
    }
}

fn derive(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8]) -> Derived {
    derive_from_digest(key, nonce, &h32(aad))
}

/// Derivation with `h_aad` given directly. `aad` enters the construction only through this digest.
fn derive_from_digest(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], h_aad: &[u8; 32]) -> Derived {
    // Empty salt: RFC 5869 defines it as HashLen (64) zero bytes.
    let hk = Hkdf::<Sha512>::new(None, key);
    let mut k_enc = [0u8; 32];
    let mut commit = [0u8; COMMIT_LEN];
    hk.expand_multi_info(&[LABEL_ENC, &[0u8], nonce, h_aad], &mut k_enc)
        .expect("32 bytes is a valid HKDF-SHA-512 output length");
    hk.expand_multi_info(&[LABEL_COMMIT, &[0u8], nonce, h_aad], &mut commit)
        .expect("32 bytes is a valid HKDF-SHA-512 output length");
    let mut aad_prime = [0u8; 64];
    aad_prime[..32].copy_from_slice(h_aad);
    aad_prime[32..].copy_from_slice(&commit);
    Derived {
        k_enc,
        commit,
        aad_prime,
    }
}

/// Encrypts `plaintext` under `key`, bound to `aad`, with the given `nonce`.
///
/// `nonce` must be 24 fresh uniformly random bytes for every call.
///
/// # Panics
/// Panics if `plaintext` is longer than [`MAX_PLAINTEXT_LEN`].
#[must_use]
pub fn seal(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Sealed {
    assert!(plaintext.len() <= MAX_PLAINTEXT_LEN, "plaintext too long");
    let d = derive(key, nonce, aad);
    let mut ct = Vec::with_capacity(plaintext.len() + TAG_LEN);
    ct.extend_from_slice(plaintext);
    let cipher = XChaCha20Poly1305::new(<&Key>::from(&d.k_enc));
    let tag = cipher
        .encrypt_inout_detached(
            <&XNonce>::from(nonce),
            &d.aad_prime,
            ct.as_mut_slice().into(),
        )
        .expect("length checked above");
    ct.extend_from_slice(&tag);
    Sealed {
        commit: d.commit,
        nonce: *nonce,
        ct,
    }
}

/// Opens a sealed message.
///
/// Order of work: (1) length checks on public values, (2) recompute the
/// commitment and compare in constant time, (3) only if it matches, run the
/// inner AEAD (which verifies the Poly1305 tag before it decrypts anything).
///
/// # Errors
/// Returns [`Error::Decrypt`] for every failure.
pub fn open(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    commit: &[u8],
    nonce: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, Error> {
    open_with_digest(key, &h32(aad), commit, nonce, ct)
}

/// `open` with the AAD digest given directly (the attacker's view in the tests: he can pick a
/// digest without knowing a preimage). Not public.
fn open_with_digest(
    key: &[u8; KEY_LEN],
    h_aad: &[u8; 32],
    commit: &[u8],
    nonce: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, Error> {
    if commit.len() != COMMIT_LEN || ct.len() < TAG_LEN || ct.len() - TAG_LEN > MAX_PLAINTEXT_LEN {
        return Err(Error::Decrypt);
    }
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::Decrypt)?;
    let d = derive_from_digest(key, nonce, h_aad);

    if !bool::from(d.commit.ct_eq(commit)) {
        return Err(Error::Decrypt);
    }

    inner_open(&d, nonce, ct)
}

fn inner_open(d: &Derived, nonce: &[u8; NONCE_LEN], ct: &[u8]) -> Result<Vec<u8>, Error> {
    #[cfg(test)]
    trace::INNER_AEAD_CALLS.with(|c| c.set(c.get() + 1));

    let (body, tag) = ct.split_at(ct.len() - TAG_LEN);
    let tag: &[u8; TAG_LEN] = tag.try_into().map_err(|_| Error::Decrypt)?;
    let mut out = body.to_vec();
    let cipher = XChaCha20Poly1305::new(<&Key>::from(&d.k_enc));
    match cipher.decrypt_inout_detached(
        <&XNonce>::from(nonce),
        &d.aad_prime,
        out.as_mut_slice().into(),
        <&Tag>::from(tag),
    ) {
        Ok(()) => Ok(out),
        Err(_) => {
            out.zeroize();
            Err(Error::Decrypt)
        }
    }
}

#[cfg(test)]
pub(crate) mod trace {
    use core::cell::Cell;
    thread_local! {
        /// Counts how often the inner XChaCha20-Poly1305 decryption was entered on this thread.
        pub static INNER_AEAD_CALLS: Cell<u64> = const { Cell::new(0) };
    }
    pub fn inner_calls() -> u64 {
        INNER_AEAD_CALLS.with(Cell::get)
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(feature = "wasm-abi", target_arch = "wasm32"))]
mod wasm_abi;

#[cfg(feature = "bench")]
#[doc(hidden)]
pub mod bench;
