// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A malicious PassReach server (work package T-01).
//!
//! [`EvilServer`] sits between a real client and a real `passreachd`: it
//! forwards every request and hands the answer to the [`Attack`] that is
//! switched on, which may replace it. A replaced answer is signed again
//! **with the server's own key** ([`ServerKey`]): the attacker of
//! `spec/threat-model.md` owns the server, so `PassReach-Server-Sig` alone
//! must not be what stops it. Only the attacks on that signature itself
//! ([`Sign`]) send something else.
//!
//! [`attacks`] holds the switchable attacks that need nothing but what a
//! server has. Attacks that also need a colluding device of the account are
//! built by the tests (`tests/attacks/`) with [`attacks::after`] and
//! [`attacks::before`].
//!
//! Test tool only: never run it for real data.

#![forbid(unsafe_code)]

pub mod attacks;
mod key;
mod proxy;

pub use key::ServerKey;
pub use proxy::{Attack, EvilServer, History, Recorded, Reply, Request, Sign};
