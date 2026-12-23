// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Reads what a pr-format fuzz target starts from: its committed corpus, a
//! packed archive (ADR 0760), and the spec vectors. The fuzz runner prints both.

#![allow(
    clippy::expect_used,
    reason = "test: a failed expectation is a test failure"
)]

use std::path::Path;
use std::process::Command;

/// The inputs of `target`, in the order of their names.
pub fn corpus(target: &str) -> Vec<Vec<u8>> {
    let runner = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/fuzz/fuzz.py");
    let out = Command::new("python3")
        .arg("-I")
        .arg(runner)
        .args(["cat", &format!("pr-format/{target}")])
        .output()
        .expect("python3 is required to unpack the fuzz corpus");
    assert!(
        out.status.success(),
        "{target}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut rest = &out.stdout[..];
    let mut inputs = Vec::new();
    while let Some((len, tail)) = rest.split_first_chunk() {
        let (input, tail) = tail.split_at(u32::from_be_bytes(*len) as usize);
        inputs.push(input.to_vec());
        rest = tail;
    }
    inputs
}
