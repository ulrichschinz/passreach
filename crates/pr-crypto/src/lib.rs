// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach cryptographic suite: KEM, signature, AEAD and KDF traits and key types.
//!
//! This crate is the cryptographic foundation of PassReach, suite 0
//! ("PR1 draft", `spec/protocol.md` §1.3 and §3, `docs/08` §2). It provides
//! exactly the building blocks of the protocol, each behind the
//! [`CryptoSuite`] trait and as free functions:
//!
//! | Building block | Functions | Construction | ADR |
//! |---|---|---|---|
//! | Symmetric AEAD | [`aead_seal`], [`aead_open`] | XChaCha20-Poly1305 with context commitment | 0305 |
//! | Sealing to a public key | [`seal_to`], [`open_from`] | HPKE Base, KEM MLKEM1024-P384 (`0x0051`), HKDF-SHA-512, ChaCha20-Poly1305 | 0303, 0301 |
//! | Bare hybrid KEM (pairing) | [`kem_encap`], [`kem_decap`] | MLKEM1024-P384 | 0303 |
//! | Signatures | [`sign`], [`verify`] | RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512`, ctx `"passreach/v1"` | 0302 |
//! | Password KDF | [`argon2id`] | Argon2id v1.3, m = 256 MiB, t = 3, p = 1 | 0304 |
//! | Key derivation | [`hkdf`], [`hkdf_expand`], [`hmac_sha512`] | HKDF-SHA-512, HMAC-SHA-512 (zeroizing) | 0305 |
//! | Hashes | [`h`], [`labelled_hash`], [`key_id`] | SHA-512 truncated to 32 bytes | 0102 |
//! | Padding | [`pad`], [`unpad`] | length prefix and steps of `spec/protocol.md` §3.7 | 0306 |
//! | Randomness | [`random_bytes`] | the OS CSPRNG through `getrandom` | — |
//!
//! # Guarantees
//!
//! - **One error per opening path.** [`aead_open`], [`open_from`] and
//!   [`kem_decap`] fail only with [`Error::Decrypt`]; [`verify`] fails only
//!   with [`Error::BadSignature`]. Nothing about *why* leaves the crate.
//! - **Registered AADs only.** [`aead_seal`] refuses an AAD that does not
//!   start with `[suite, struct_type]` of one of [`AAD_STRUCT_TYPES`]
//!   (ADR 0543).
//! - **No caller-chosen randomness.** Nonces, signing randomness and
//!   encapsulation randomness are drawn inside the crate from the OS CSPRNG.
//!   Deterministic entry points exist only behind the test-only feature
//!   `test-vectors` (module `hazmat`), which no production crate enables.
//! - **Secret key types** ([`SymmetricKey`], [`SigningKey`],
//!   [`KemPrivateKey`], [`KemSharedSecret`], [`SecretBytes`]) implement
//!   neither `Clone` nor a `Debug` that shows secret bytes, and wipe their
//!   memory on drop. See "Residual copies" below for what is *not* wiped.
//! - **No panics** on any input. The only documented exception is
//!   `hpke::Kem::derive_keypair` inside the crate, which PassReach never calls
//!   (ADR 0303; probability 2^-190 even if it were called).
//! - **No `unsafe`** in this crate (`#![forbid(unsafe_code)]`).
//!
//! # Residual copies of secrets (stated honestly, ADR 0302 requirement 1)
//!
//! The crate wipes every buffer it owns and keeps secrets in zeroizing
//! containers. It cannot wipe:
//! - temporaries inside the dependencies during key expansion, signing,
//!   encapsulation and decapsulation (`ml-dsa`, `ecdsa`, `rfc6979`,
//!   `crypto-bigint`, `libcrux-ml-kem`, `hpke`'s key schedule in `hkdf`/`hmac`);
//! - stack slots the compiler moved values out of;
//! - in WASM, linear memory, which is never returned to the host. For
//!   Argon2id browsers therefore use the separate module
//!   `crates/pr-crypto/kdf-wasm`, one discarded and wiped instance per
//!   derivation (see [`argon2id`], ADR 0304 and ADR 0544).
//!
//! # Platforms
//!
//! `no_std` with `alloc`. Native targets and `wasm32-unknown-unknown`; on
//! the latter `getrandom` uses `crypto.getRandomValues` (ADR 0540).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod aead;
mod argon;
mod error;
#[cfg(test)]
mod fault;
mod fixed_rng;
mod hash;
mod hkdf;
mod kem;
pub mod labels;
pub mod limits;
mod pad;
mod rng;
mod secret;
mod sig;
mod suite;
pub mod webauthn;

#[cfg(feature = "test-vectors")]
pub mod hazmat;

pub use aead::{
    AAD_STRUCT_TYPES, AEAD_OVERHEAD, AeadSealed, COMMIT_LEN, MAX_AAD_LEN, MAX_PLAINTEXT_LEN,
    NONCE_LEN, TAG_LEN, aad_has_registered_prefix, aead_open, aead_open_bounded, aead_seal,
    aead_seal_bounded,
};
pub use argon::KdfParams;
#[cfg(any(not(target_arch = "wasm32"), feature = "wasm-kdf"))]
pub use argon::{argon2id, argon2id_into};
pub use error::Error;
pub use hash::{HASH_LEN, KEY_ID_LEN, h, key_id, labelled_hash};
pub use hkdf::{PRK_LEN, hkdf, hkdf_expand, hmac_sha512};
pub use kem::{
    KEM_CT_LEN, KEM_PUBLIC_KEY_LEN, KEM_SEED_LEN, KEM_SHARED_SECRET_LEN, KemPrivateKey,
    KemPublicKey, KemSharedSecret, MAX_SEAL_INFO_LEN, MAX_SEAL_TO_PLAINTEXT_LEN, SEAL_TO_OVERHEAD,
    SealInfo, SealLabel, SealedTo, kem_decap, kem_encap, open_from, open_from_bounded, seal_to,
    seal_to_bounded,
};
pub use pad::{MAX_PAD_INPUT_LEN, pad, padded_len, unpad};
pub use rng::random_bytes;
pub use secret::{SYMMETRIC_KEY_LEN, SecretBytes, SymmetricKey};
pub use sig::{
    SIGNATURE_MAX_LEN, SIGNATURE_MIN_LEN, SIGNING_SEED_LEN, SignatureLabel, SigningKey,
    VERIFYING_KEY_LEN, VerifyingKey, sign, verify,
};
pub use suite::{CryptoSuite, Suite0};

/// The suite identifier this crate implements: `0`, "PR1 draft"
/// (`spec/protocol.md` §1.3). Suite 1 ("PR1") starts with release 1.0.
pub const SUITE_ID: u64 = 0;
