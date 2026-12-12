// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The committed corpus of each fuzz target holds a valid instance of every
//! structure of its family (ADR 0525), so every run, CI's five minutes
//! included, starts with each decoder's accepting paths covered. After
//! `cargo fuzz cmin`, `python3 fuzz/make-seeds.py --corpus` puts the valid
//! spec vectors back.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test code: a failed expectation is a test failure"
)]

#[path = "../fuzz/src/families.rs"]
mod families;

use pr_format::{Roundtrip, STRUCTURES, roundtrip};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn corpus(target: &str) -> Vec<Vec<u8>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/corpus")
        .join(target);
    std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| std::fs::read(e.unwrap().path()).unwrap())
        .collect()
}

#[test]
fn every_structure_has_a_valid_corpus_entry() {
    let mut files: BTreeMap<&str, Vec<Vec<u8>>> = BTreeMap::new();
    let mut missing = Vec::new();
    for name in STRUCTURES {
        for target in [families::family_of(name), "differential"] {
            let inputs = files.entry(target).or_insert_with(|| corpus(target));
            let accepted = inputs
                .iter()
                .any(|b| matches!(roundtrip(name, b), Some(Roundtrip::Accepted(Ok(_)))));
            if !accepted {
                missing.push(format!("{target}/{name}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "no valid instance in the corpus of: {missing:?} (run fuzz/make-seeds.py --corpus)"
    );
    // Every family is a fuzz target with a corpus.
    for t in ["common", "account", "vault", "item", "session", "api"] {
        assert!(!corpus(t).is_empty(), "{t}");
    }
    assert!(families::api().len() > 40);
}
