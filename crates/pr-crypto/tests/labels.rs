// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `pr_crypto::labels` equals the register `spec/labels.md`: every label
//! with its use (HKDF info, labelled hash, `seal_to` label, signature label),
//! nothing more and nothing less.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test: a failed check aborts the test"
)]

use std::collections::BTreeSet;

use pr_crypto::labels;

fn register() -> BTreeSet<(String, &'static str)> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/labels.md");
    let text = std::fs::read_to_string(path).unwrap();
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // | `label` | Used as | ...
        let Some(label) = cells
            .get(1)
            .and_then(|c| c.strip_prefix("`passreach/v1/"))
            .and_then(|c| c.strip_suffix('`'))
        else {
            continue;
        };
        let used = cells[2];
        let kind = if used.starts_with("HKDF") {
            "hkdf"
        } else if used.starts_with("labelled hash") {
            "hash"
        } else if used.starts_with("signature label") {
            "signature"
        } else if used.starts_with("`seal_to` label") {
            "seal"
        } else {
            panic!("unknown use {used:?} of {label}");
        };
        assert!(out.insert((format!("passreach/v1/{label}"), kind)));
    }
    out
}

fn code() -> BTreeSet<(String, &'static str)> {
    let mut out = BTreeSet::new();
    let mut add = |l: &str, k| assert!(out.insert((l.to_owned(), k)), "{l} twice");
    for l in labels::AEAD_LABELS {
        add(l, "hkdf");
    }
    for l in labels::HKDF_LABELS {
        add(l.as_str(), "hkdf");
    }
    for l in labels::HASH_LABELS {
        add(l.as_str(), "hash");
    }
    for l in labels::SEAL_LABELS {
        add(l, "seal");
    }
    for l in labels::SIGNATURE_LABELS {
        add(l.as_str(), "signature");
    }
    out
}

#[test]
fn labels_module_equals_the_register() {
    let spec = register();
    let code = code();
    assert!(spec.len() >= 34, "register parsed: {}", spec.len());
    let missing: Vec<_> = spec.difference(&code).collect();
    let extra: Vec<_> = code.difference(&spec).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "missing in code: {missing:?}; not in spec/labels.md: {extra:?}"
    );
}
