//! Spike F-03c (K-03): `seal_to` for PassReach.
//!
//! Outcome of the decision rule in `docs/08-protokoll-praezisierung.md` §2:
//! **Variant A** — HPKE Base mode with
//!
//! | role | algorithm | HPKE id |
//! |---|---|---|
//! | KEM  | MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-04, CG framework of draft-irtf-cfrg-hybrid-kems-12) | `0x0051` |
//! | KDF  | HKDF-SHA-512 | `0x0003` |
//! | AEAD | ChaCha20-Poly1305 | `0x0003` |
//!
//! * [`seal`] is the production path: a thin wrapper over the `hpke` crate.
//! * [`hybrid_kem`] is a second, independent implementation of the hybrid KEM
//!   written directly from the drafts. It is the test oracle for the `hpke`
//!   crate and exposes the intermediate values needed for cross-checks. It
//!   would also be the KEM of fallback Variant B.
//! * `testing` (feature `testing`, never in production builds) holds a
//!   fixed-bytes RNG for known-answer tests.
//!
//! See `RESULTS.md` and `docs/adr/0303-seal-to-construction.md`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod hybrid_kem;
pub mod seal;
#[cfg(feature = "testing")]
pub mod testing;

pub use seal::{
    Error, KEM_CT_LEN, PUBLIC_KEY_LEN, RecipientPrivateKey, RecipientPublicKey, SEAL_OVERHEAD,
    SEED_LEN, SHARED_SECRET_LEN, Sealed, SharedSecret, kem_decap, kem_encap_with_rng, open_from,
    seal_to_with_rng,
};

#[cfg(feature = "getrandom")]
pub use seal::{kem_encap, seal_to};

/// The RNG traits used by this crate (re-export of `rand_core` 0.10).
pub use hpke::rand_core;
