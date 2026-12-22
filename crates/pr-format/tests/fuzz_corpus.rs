// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What a run of each fuzz target starts from, its committed corpus and the
//! spec vectors, holds a valid instance of every structure of its family
//! (ADR 0525), so every run, CI's five minutes included, starts with each
//! decoder's accepting paths covered.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test code: a failed expectation is a test failure"
)]

#[path = "support/corpus.rs"]
mod corpus;
#[path = "../fuzz/src/families.rs"]
mod families;

use corpus::corpus;
use pr_format::{Roundtrip, STRUCTURES, roundtrip};
use std::collections::BTreeMap;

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
        "no valid instance in the corpus of: {missing:?} (does it have a valid spec vector?)"
    );
    // Every family is a fuzz target with a corpus.
    for t in ["common", "account", "vault", "item", "session", "api"] {
        assert!(!corpus(t).is_empty(), "{t}");
    }
    assert!(families::api().len() > 40);
}
