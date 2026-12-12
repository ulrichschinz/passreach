// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Runs every vector suite natively, writes the report to
//! `target/pr-crypto-kat/native.json` (compared with the WASM reports by
//! `just vectors`) and fails on any failed case.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test: a failed check aborts the test (clippy.toml exempts only #[test] fns)"
)]

use std::path::PathBuf;

#[test]
fn all_vectors_pass_natively() {
    let suites = pr_crypto_kat::run_all();
    let report = pr_crypto_kat::report_json(&suites);
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../target/pr-crypto-kat");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("native.json"), &report).unwrap();
    for s in &suites {
        println!(
            "{:4} passed {:3} failed  {}  {}",
            s.passed,
            s.failed,
            &s.digest[..16],
            s.name
        );
        for f in &s.failures {
            println!("        {f}");
        }
    }
    let failed: u64 = suites.iter().map(|s| s.failed).sum();
    assert_eq!(failed, 0, "vector failures, see above");
    assert!(suites.iter().all(|s| s.passed > 0), "a suite ran no case");
}
