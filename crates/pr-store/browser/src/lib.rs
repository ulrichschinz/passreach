// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Browser harness of `pr-store` (ADR 0644).
//!
//! On `wasm32` it exports the functions `run/browser.mjs` calls in headless
//! Chromium and Firefox (`just store-browser`):
//! - `run_suite(prefix)`: the shared suite and the transaction-abort tests
//!   against `IdbStore`; returns a JSON report;
//! - `measure_load(name)`: writes the 50 000 records of the load
//!   measurement, then times opening the database and scanning them;
//! - `kill_prepare(name)`, `kill_write_forever(name)` and
//!   `kill_check(name)`: the kill tests, in which the harness kills the
//!   browser process, or terminates a worker, while it commits.
//!
//! Natively the crate is empty.

#![forbid(unsafe_code)]

#[cfg(target_arch = "wasm32")]
mod wasm;
