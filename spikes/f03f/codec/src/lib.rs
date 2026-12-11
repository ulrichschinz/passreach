//! Spike F-03f (K-06): deterministic CBOR for PassReach.
//!
//! One schema layer (`schema`) sits on a tiny tokenizer interface (`token`).
//! Three interchangeable tokenizer backends implement that interface:
//!
//! * `own`  – hand-written, no dependencies
//! * `mini` – `minicbor` low-level `Decoder` / `Encoder`
//! * `cib`  – `ciborium-ll` `Decoder` / `Encoder`
//!
//! All strictness that a backend does not give for free lives either in the
//! backend adapter (shortest form, which the crates do not report) or in the
//! shared layer (key order, duplicates, closed schemas, limits).
#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

extern crate alloc;

pub mod error;
pub mod limits;
pub mod model;
pub mod schema;
pub mod token;

#[cfg(feature = "ciborium")]
pub mod cib;
#[cfg(feature = "minicbor")]
pub mod mini;
#[cfg(feature = "own")]
pub mod own;

pub use error::Error;
pub use model::*;
pub use schema::Codec;
pub use token::Backend;
