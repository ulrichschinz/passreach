// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Contract tests of the PassReach HTTP API v1 (work package F-05).
//!
//! The tests live in `tests/contract/` and run against a target chosen by
//! environment variables (ADR 0506):
//! - unset: an in-process `pr-mock-server`, one per test;
//! - `PASSREACH_CONTRACT_URL=http://host:port`: an already running server,
//!   for example `just mock` or, later, `passreachd`. Capabilities that only
//!   the mock offers (fault switches, clock, retention, placeholder
//!   signatures) are detected from `GET /v1/server` and tests that need them
//!   are skipped with a message.
//!
//! This library holds the parts that are not test code: the reader for the
//! JSON vector files of `spec/vectors/`.

#![forbid(unsafe_code)]

pub mod json;
pub mod vectors;
