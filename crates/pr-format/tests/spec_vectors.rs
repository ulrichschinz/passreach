// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Every CBOR vector of `spec/vectors/manifest.json` (ADR 0306 acceptance
//! criterion 1). Valid vectors decode and re-encode byte for byte. Invalid
//! vectors are rejected at the stage the manifest names, and rule vectors by
//! the rule they declare.
//!
//! The only exceptions come from `tools/vectors/handed-off-rules.json`, the
//! one list of rule parts `pr-format` leaves to `pr-account` and `pr-vault`
//! (ADR 0521): a vector listed there under `handed_off` must be *accepted*
//! and round-trip; one listed under `reported_as` is rejected by the other
//! rule it also breaks. Every entry of the file must still be needed, so the
//! list cannot grow stale. The pr-vectors suite `pr-format/structures`
//! applies the same verdicts on native and WASM targets.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

use pr_format::{DecodeError, Roundtrip, Rule, STRUCTURES, Stage, roundtrip, validate};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_json(rel: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(repo().join(rel)).unwrap()).unwrap()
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

/// `tools/vectors/handed-off-rules.json`.
struct HandOff {
    /// Vector id → (rule id, owner package) of a handed-off vector.
    handed_off: BTreeMap<String, (String, String)>,
    /// Vector id → (declared rule, rule pr-format reports).
    reported_as: BTreeMap<String, (String, String)>,
    /// Vector id → rule id, for rule vectors without `rule_id`.
    undeclared: BTreeMap<String, String>,
    /// Problems with the file itself.
    errors: Vec<String>,
}

fn hand_off() -> HandOff {
    let doc = read_json("tools/vectors/handed-off-rules.json");
    let mut h = HandOff {
        handed_off: BTreeMap::new(),
        reported_as: BTreeMap::new(),
        undeclared: BTreeMap::new(),
        errors: Vec::new(),
    };
    assert_eq!(doc["format"], "pr-handed-off-rules/1");
    let owners: BTreeSet<&str> = doc["owners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["package"].as_str().unwrap())
        .collect();
    let own: BTreeSet<&str> = Rule::ALL.iter().map(|r| r.id()).collect();
    let mut rules = BTreeSet::new();
    for e in doc["handed_off"].as_array().unwrap() {
        let rule = e["rule_id"].as_str().unwrap();
        let owner = e["owner"].as_str().unwrap();
        if !rules.insert(rule) {
            h.errors.push(format!("{rule}: listed twice"));
        }
        if !owners.contains(owner) {
            h.errors.push(format!("{rule}: unknown owner {owner}"));
        }
        if e["part"].as_str().is_none_or(str::is_empty) {
            h.errors.push(format!("{rule}: no part"));
        }
        // A split rule names pr-format's part and is a `Rule`; a rule handed
        // off as a whole is neither.
        if e["pr_format_part"].is_string() != own.contains(rule) {
            h.errors.push(format!(
                "{rule}: pr_format_part must be given exactly when pr_format::Rule has the rule"
            ));
        }
        for v in e["vectors"].as_array().unwrap() {
            let v = v.as_str().unwrap().to_string();
            if h.handed_off
                .insert(v.clone(), (rule.into(), owner.into()))
                .is_some()
            {
                h.errors.push(format!("{v}: listed twice"));
            }
        }
    }
    for e in doc["reported_as"].as_array().unwrap() {
        let declared = e["declared"].as_str().unwrap().to_string();
        let ours = e["pr_format"].as_str().unwrap().to_string();
        if !own.contains(ours.as_str()) {
            h.errors
                .push(format!("reported_as: {ours} is not a pr-format rule"));
        }
        h.reported_as
            .insert(e["vector"].as_str().unwrap().into(), (declared, ours));
    }
    for (v, r) in doc["undeclared_rule_ids"]["vectors"].as_object().unwrap() {
        h.undeclared.insert(v.clone(), r.as_str().unwrap().into());
    }
    h
}

#[derive(Default)]
struct Tally {
    structures: usize,
    valid: usize,
    invalid: usize,
    by_stage: BTreeMap<&'static str, usize>,
    handed_off: BTreeMap<String, usize>,
    reported_as: usize,
    failures: Vec<String>,
}

/// The verdict for one invalid vector: `None` if it is as required.
fn judge_invalid(
    h: &HandOff,
    t: &mut Tally,
    case: &str,
    want: Stage,
    rule_id: Option<String>,
    bytes: &[u8],
    out: Roundtrip,
) -> Option<String> {
    if want != Stage::Rule {
        if rule_id.is_some() {
            return Some(String::from(
                "a rule_id on a vector that does not fail at the rule stage",
            ));
        }
        return match out {
            Roundtrip::Rejected(e) if e.stage() == want => {
                *t.by_stage.entry(want.name()).or_default() += 1;
                None
            }
            other => Some(format!("{other:?}, want {want:?}")),
        };
    }
    let declared = match (rule_id, h.undeclared.get(case)) {
        (Some(_), Some(_)) => {
            return Some(String::from(
                "declares its rule_id now: remove it from undeclared_rule_ids",
            ));
        }
        (Some(r), None) => r,
        (None, Some(r)) => r.clone(),
        (None, None) => {
            return Some(String::from(
                "rule vector without rule_id: add it to undeclared_rule_ids",
            ));
        }
    };
    match (out, h.handed_off.get(case), h.reported_as.get(case)) {
        (Roundtrip::Rejected(DecodeError::Rule(got)), None, None) if got.id() == declared => {
            *t.by_stage.entry("rule").or_default() += 1;
            None
        }
        (Roundtrip::Rejected(DecodeError::Rule(got)), None, Some((d, ours)))
            if *d == declared && got.id() == ours =>
        {
            t.reported_as += 1;
            None
        }
        (Roundtrip::Accepted(enc), Some((rule, owner)), None) if *rule == declared => {
            *t.handed_off.entry(owner.clone()).or_default() += 1;
            // Accepted bytes must still round-trip.
            (enc != Ok(bytes.to_vec())).then(|| format!("accepted but re-encodes as {enc:?}"))
        }
        (Roundtrip::Accepted(_), None, _) => Some(format!(
            "accepted; rule {declared} is not handed off for this vector (handed-off-rules.json)"
        )),
        (out, Some(_), _) => Some(format!(
            "listed as handed off, but pr-format gives {out:?}: remove it from handed-off-rules.json"
        )),
        (out, None, _) => Some(format!("{out:?}, want rule {declared}")),
    }
}

fn run_all() -> Tally {
    let h = hand_off();
    let manifest = read_json("spec/vectors/manifest.json");
    let mut t = Tally {
        failures: h
            .errors
            .iter()
            .map(|e| format!("handed-off-rules.json: {e}"))
            .collect(),
        ..Tally::default()
    };
    let mut seen = BTreeSet::new();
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
        let file = read_json(&format!("spec/vectors/{}", entry["file"].as_str().unwrap()));
        for v in file["vectors"].as_array().unwrap() {
            let case = format!("{name}/{}", v["id"].as_str().unwrap());
            seen.insert(case.clone());
            let bytes = hex(v["cbor"].as_str().unwrap());
            let out = roundtrip(name, &bytes).unwrap();
            let profile = validate(&bytes);
            if v["valid"].as_bool().unwrap() {
                t.valid += 1;
                if profile.is_err() {
                    t.failures
                        .push(format!("{case}: profile rejects: {profile:?}"));
                }
                if out != Roundtrip::Accepted(Ok(bytes.clone())) {
                    t.failures.push(format!("{case}: valid vector: {out:?}"));
                }
                continue;
            }
            t.invalid += 1;
            let want = stage_of(v["fails"].as_str().unwrap());
            // The profile check alone must reject exactly the encoding vectors
            // (the id-map limit is a profile rule reported at the rule stage).
            match (&profile, want) {
                (Err(e), _) if e.stage() == want => {}
                (Ok(()), Stage::Cddl | Stage::Rule) => {}
                _ => t.failures.push(format!(
                    "{case}: profile verdict {profile:?}, want {want:?}"
                )),
            }
            let rule_id = v["rule_id"].as_str().map(String::from);
            if let Some(f) = judge_invalid(&h, &mut t, &case, want, rule_id, &bytes, out) {
                t.failures.push(format!("{case}: {f}"));
            }
        }
    }
    let named = h
        .handed_off
        .keys()
        .chain(h.reported_as.keys())
        .chain(h.undeclared.keys());
    for v in named {
        if !seen.contains(v) {
            t.failures.push(format!(
                "handed-off-rules.json names {v}, which spec/vectors/ does not hold"
            ));
        }
    }
    t
}

#[test]
fn every_spec_vector() {
    let t = run_all();
    let rejected: usize = t.by_stage.values().sum();
    let handed: usize = t.handed_off.values().sum();
    println!(
        "spec vectors: {} structures, {} valid round-tripped, {} invalid: {} rejected at the declared stage and rule {:?}, {} rejected by another rule they break, {} accepted and handed off {:?}",
        t.structures, t.valid, t.invalid, rejected, t.by_stage, t.reported_as, handed, t.handed_off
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
