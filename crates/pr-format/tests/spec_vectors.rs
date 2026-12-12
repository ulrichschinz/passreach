// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Every CBOR vector of `spec/vectors/manifest.json` (ADR 0306 acceptance
//! criterion 1). Valid vectors decode and re-encode byte for byte. Invalid
//! vectors are rejected at the stage the manifest names; for `rule` vectors
//! whose rule belongs to another package (ADR 0521) the decoder must accept
//! the bytes, and the vector is counted as skipped for that owner.
//!
//! The test reads the manifest, so new vectors are covered without code
//! changes; a new rule vector that `pr-format` accepts must be added to
//! `FOREIGN_RULES` or `FOREIGN_VECTORS` deliberately.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

use pr_format::{Roundtrip, STRUCTURES, Stage, roundtrip, validate};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Rule ids owned by other packages (ADR 0521), with the owner.
const FOREIGN_RULES: &[(&str, &str)] = &[
    ("chain-current-ik", "C-03"),
    ("chain-device-unique", "C-03"),
    ("chain-head-hash", "C-03"),
    ("chain-page-linked", "C-03"),
    ("chain-revoke-target", "C-03"),
    ("chain-rotation-order", "C-03"),
    ("chain-signature", "C-03"),
    ("chain-signer-valid", "C-03"),
    ("create-account-genesis", "C-03"),
    ("envelope-update-entry", "C-03"),
    ("recovery-update-entry", "C-03"),
    ("rekey-atomic", "C-03"),
    ("rekey-entry", "C-03"),
    ("rekey-grants", "C-03"),
    ("restore-envelope", "C-03"),
    ("restore-upload", "C-03"),
    ("commits-consecutive", "C-04"),
    ("commits-head-hash", "C-04"),
    ("commits-records-complete", "C-04"),
    ("commits-records-match", "C-04"),
    ("push-records-match-ops", "C-04"),
];

/// Rule vectors without a `rule_id` whose rule is foreign: (structure,
/// vector id, rule id).
const FOREIGN_VECTORS: &[(&str, &str, &str)] = &[
    (
        "CommitPushRequest",
        "record-hash-mismatch",
        "push-records-match-ops",
    ),
    (
        "CommitPushRequest",
        "record-not-in-ops",
        "push-records-match-ops",
    ),
    (
        "CommitPushRequest",
        "record-missing",
        "push-records-match-ops",
    ),
    ("CommitsResponse", "counter-gap", "commits-consecutive"),
    (
        "CreateAccountRequest",
        "not-a-genesis-entry",
        "create-account-genesis",
    ),
    (
        "EnvelopeUpdateRequest",
        "wrong-entry-type",
        "envelope-update-entry",
    ),
    (
        "EnvelopeUpdateRequest",
        "hash-mismatch",
        "envelope-update-entry",
    ),
];

fn spec_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec")
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn stage_of(name: &str) -> Stage {
    match name {
        "encoding" => Stage::Encoding,
        "cddl" => Stage::Cddl,
        "rule" => Stage::Rule,
        other => panic!("unknown stage {other}"),
    }
}

fn owner_of(structure: &str, id: &str, rule_id: Option<&str>) -> Option<&'static str> {
    let rule = match rule_id {
        Some(r) => r,
        None => FOREIGN_VECTORS
            .iter()
            .find(|(s, v, _)| *s == structure && *v == id)
            .map(|(_, _, r)| *r)?,
    };
    FOREIGN_RULES
        .iter()
        .find(|(r, _)| *r == rule)
        .map(|(_, o)| *o)
}

#[derive(Default)]
struct Tally {
    structures: usize,
    valid: usize,
    invalid: usize,
    by_stage: BTreeMap<&'static str, usize>,
    skipped: BTreeMap<&'static str, usize>,
    failures: Vec<String>,
}

fn run_all() -> Tally {
    let dir = spec_dir().join("vectors");
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("manifest.json")).unwrap()).unwrap();
    let mut t = Tally::default();
    for entry in manifest["structures"].as_array().unwrap() {
        if entry["format"] != "cbor" {
            continue;
        }
        let name = entry["structure"].as_str().unwrap();
        t.structures += 1;
        if !STRUCTURES.contains(&name) {
            t.failures.push(format!("{name}: not implemented"));
            continue;
        }
        let file: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join(entry["file"].as_str().unwrap())).unwrap(),
        )
        .unwrap();
        for v in file["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let bytes = hex(v["cbor"].as_str().unwrap());
            let out = roundtrip(name, &bytes).unwrap();
            let profile = validate(&bytes);
            if v["valid"].as_bool().unwrap() {
                t.valid += 1;
                if profile.is_err() {
                    t.failures
                        .push(format!("{name}/{id}: profile rejects: {profile:?}"));
                }
                if out != Roundtrip::Accepted(Ok(bytes.clone())) {
                    t.failures
                        .push(format!("{name}/{id}: valid vector: {out:?}"));
                }
                continue;
            }
            t.invalid += 1;
            let want = stage_of(v["fails"].as_str().unwrap());
            let rule_id = v["rule_id"].as_str();
            // The profile check alone must reject exactly the encoding vectors
            // (the id-map limit is a profile rule reported at the rule stage).
            match (&profile, want) {
                (Err(e), _) if e.stage() == want => {}
                (Ok(()), Stage::Cddl | Stage::Rule) => {}
                _ => t.failures.push(format!(
                    "{name}/{id}: profile verdict {profile:?}, want {want:?}"
                )),
            }
            match out {
                Roundtrip::Rejected(e) if e.stage() == want => {
                    if let (Some(r), pr_format::DecodeError::Rule(got)) = (rule_id, e)
                        && got.id() != r
                    {
                        t.failures
                            .push(format!("{name}/{id}: rule {} instead of {r}", got.id()));
                    }
                    *t.by_stage.entry(want.name()).or_default() += 1;
                }
                Roundtrip::Rejected(e) => t.failures.push(format!(
                    "{name}/{id}: rejected at {:?} ({e:?}), want {want:?}",
                    e.stage()
                )),
                Roundtrip::Accepted(enc) => {
                    match (want, owner_of(name, id, rule_id)) {
                        (Stage::Rule, Some(owner)) => {
                            *t.skipped.entry(owner).or_default() += 1;
                            // Accepted bytes must still round-trip.
                            if enc != Ok(bytes.clone()) {
                                t.failures.push(format!("{name}/{id}: accepted but {enc:?}"));
                            }
                        }
                        _ => t.failures.push(format!(
                            "{name}/{id}: invalid vector accepted (fails {want:?}, rule {rule_id:?}): {}",
                            v["reason"]
                        )),
                    }
                }
            }
        }
    }
    t
}

#[test]
fn every_spec_vector() {
    let t = run_all();
    let rejected: usize = t.by_stage.values().sum();
    let skipped: usize = t.skipped.values().sum();
    println!(
        "spec vectors: {} structures, {} valid round-tripped, {} invalid: {} rejected at the declared stage {:?}, {} skipped (rule owned elsewhere) {:?}",
        t.structures, t.valid, t.invalid, rejected, t.by_stage, skipped, t.skipped
    );
    for f in &t.failures {
        println!("FAIL {f}");
    }
    assert!(t.failures.is_empty(), "{} failures", t.failures.len());
    assert_eq!(
        t.structures,
        STRUCTURES.len(),
        "manifest and implementation differ"
    );
}

#[test]
fn foreign_rule_table_is_minimal() {
    // Every rule pr-format owns is distinct from the foreign ones.
    for r in pr_format::Rule::ALL {
        assert!(
            FOREIGN_RULES.iter().all(|(f, _)| *f != r.id()),
            "{}",
            r.id()
        );
    }
}
