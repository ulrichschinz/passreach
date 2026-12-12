// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The WASM entry point: `run_vectors(filter)` returns the JSON report.

use wasm_bindgen::prelude::wasm_bindgen;

/// Runs the suites whose name contains `filter` and returns the report.
#[wasm_bindgen]
#[must_use]
pub fn run_vectors(filter: &str) -> String {
    crate::report_json(&crate::run(filter))
}
