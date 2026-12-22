// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! In-memory mock of the PassReach server API (`spec/api.md`) for contract
//! tests and client development (work package F-05).
//!
//! The mock serves every endpoint with the exact CBOR bodies, status codes
//! and error bodies of the spec, enforces compare-and-swap, paging and the
//! structural chain rules, but **verifies no signature** and signs its
//! responses with a clearly labelled fake signer ([`sign`], ADR 0502).
//! Fault switches ([`server::Faults`]) simulate latency, dropped connections,
//! aborted bodies, forced errors, stale heads and a server that is behind.
//!
//! Decisions are recorded in ADRs 0500–0507.

#![forbid(unsafe_code)]

pub mod cbor;
pub mod domain;
pub mod error;
pub mod parse;
pub mod ratelimit;
pub mod routes;
pub mod schema;
pub mod server;
pub mod sign;
pub mod util;

#[cfg(feature = "in-process")]
pub use server::InProcess;
pub use server::{Config, Faults, ForcedError, MockServer, ResponseSigner, StateStore};
