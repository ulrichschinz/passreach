// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach wire formats: deterministic CBOR and every structure of
//! `spec/cddl/`.
//!
//! - **Profile.** [`validate`] checks that bytes are exactly one item of the
//!   deterministic CBOR profile of `spec/protocol.md` §2.1 (shortest form,
//!   definite lengths, sorted unique keys, only tag 24, depth ≤ 32, …). Every
//!   decoder runs it on the whole input before it looks at the schema.
//! - **Structures.** Every CDDL structure is a Rust type implementing
//!   [`Wire`]: `decode` is strict for closed (outer) structures and
//!   preserving for open (inner) ones, `encode` is canonical and refuses
//!   values that would not decode to themselves. [`STRUCTURES`] and
//!   [`roundtrip`] reach them by CDDL rule name.
//! - **Signed objects.** [`Embedded`] keeps the bytes of a tag-24 item as
//!   received, [`Signed`] and [`SignedChainEntry`] add the signatures. Their
//!   `hash_input()` is the input of every hash that refers to them; this
//!   crate neither hashes nor verifies.
//! - **Errors.** [`DecodeError`] (with its [`Stage`] and the spec [`Rule`])
//!   and [`EncodeError`]; no variant carries input data.
//!
//! Decisions: ADR 0306 (codec) and ADRs 0520–0528.
//!
//! ```
//! use pr_format::{ItemBody, Wire};
//!
//! let body = ItemBody::new("login".into(), "Example".into(), 1_700_000_000, 1_700_000_000);
//! let bytes = body.encode()?;
//! assert_eq!(ItemBody::decode(&bytes)?, body);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[macro_use]
mod macros;

mod account;
mod api;
mod cbor;
mod codec;
mod common;
mod error;
mod item;
pub mod limits;
mod local;
mod pairing;
mod registry;
mod sharing;
mod vault;

pub use account::*;
pub use api::*;
pub use cbor::validate;
pub use codec::{
    Embedded, RawCbor, Secret, SecretBytes, SecretString, Signature, Signed, Unknown, Wire,
    is_device_name_char,
};
pub use common::*;
pub use error::{DecodeError, EncodeError, Rule, Stage};
pub use item::*;
pub use local::*;
pub use pairing::*;
pub use registry::{Roundtrip, STRUCTURES, describe, max_bytes, roundtrip};
pub use sharing::*;
pub use vault::*;
