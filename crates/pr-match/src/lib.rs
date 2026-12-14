// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach URL and app matching (`spec/protocol.md` §13, `08` §6, SCR-02),
//! the bundled Public Suffix List and form classification data.
//!
//! The crate is pure and dependency-light so that the CLI, the real client
//! and the WASM core share exactly one implementation of the rules:
//!
//! - [`psl`]: the Public Suffix List (ICANN and private entries) bundled at
//!   build time; [`psl::LIST_VERSION`] names the snapshot, `just psl-update`
//!   refreshes it.
//! - [`host`]: host normalisation (lower case, trailing dot, IDN to
//!   punycode), IP and `localhost` detection.
//! - [`level`]: the match level of one stored address for a page origin
//!   under a match mode, with the mismatch reason the dialogs name.
//! - [`form`]: field classification rules as data for the content script.

#![forbid(unsafe_code)]

pub mod form;
pub mod host;
pub mod level;
pub mod psl;
mod punycode;

pub use host::{is_ip_or_localhost, normalize_host};
pub use level::{
    BUILTIN_EQUIVALENT, Level, Mode, Reason, SimpleOrigin, builtin_groups, equivalent, level,
};
pub use psl::{public_suffix, registrable_domain};
