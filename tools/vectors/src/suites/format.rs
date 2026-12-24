// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `pr-format/structures`: every CBOR structure vector of `spec/vectors/`
//! decoded by `pr-format` (work package C-02, ADR 0306, ADR 0521).
//!
//! Valid vectors decode and re-encode byte for byte. Invalid vectors are
//! rejected at the stage they name (`fails`), rule vectors by the rule they
//! declare. The exceptions come from `tools/vectors/handed-off-rules.json`,
//! read as an input like the vectors: a vector handed off to `pr-account` or
//! `pr-vault` must be accepted and round-trip, and one under `reported_as`
//! is rejected by the other rule it breaks. `load` attaches the verdict the
//! file asks for to each case (member `expect_rule`, `handed_off` or
//! `reported_as`), so `check` needs nothing else; it also fails the suite
//! for a file entry that names no vector. `crates/pr-format/tests/
//! spec_vectors.rs` applies the same verdicts natively under coverage.

use crate::json::Value;
use crate::spec_manifest;
use crate::{Case, Source, Suite, hex, quote, read_json};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use pr_format::{DecodeError, Roundtrip, Rule, Stage, roundtrip, validate};

/// The structure vectors of `spec/vectors/` as `pr-format` sees them.
pub struct Structures;

/// The hand-off list (ADR 0521).
pub const HAND_OFF: &str = "tools/vectors/handed-off-rules.json";

/// CBOR vectors in `spec_manifest::PINNED` (valid + invalid, without the
/// six text formats); change together with `PINNED`.
const CBOR_VECTORS: usize = 1376;

fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{HAND_OFF}: missing string {}", quote(k)))
}

fn array<'a>(v: &'a Value, k: &str) -> Result<&'a [Value], String> {
    v.get(k)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{HAND_OFF}: missing array {}", quote(k)))
}

/// What the hand-off file says about one vector.
enum Note {
    /// Handed off: accepted by pr-format, rule id and owner.
    HandedOff(String, String),
    /// Rejected by another rule: declared, pr-format's.
    ReportedAs(String, String),
}

/// Per-vector notes, and the rule ids of rule vectors without `rule_id`.
type HandOff = (BTreeMap<String, Note>, BTreeMap<String, String>);

/// Parses the hand-off file, checking its internal consistency.
fn parse_hand_off(doc: &Value) -> Result<HandOff, String> {
    if text(doc, "format")? != "pr-handed-off-rules/1" {
        return Err(format!("{HAND_OFF}: format must be pr-handed-off-rules/1"));
    }
    let owners: BTreeSet<&str> = array(doc, "owners")?
        .iter()
        .map(|o| text(o, "package"))
        .collect::<Result<_, _>>()?;
    let own: BTreeSet<&str> = Rule::ALL.iter().map(|r| r.id()).collect();
    let mut notes = BTreeMap::new();
    let mut rules = BTreeSet::new();
    for e in array(doc, "handed_off")? {
        let (rule, owner) = (text(e, "rule_id")?, text(e, "owner")?);
        if !rules.insert(rule) {
            return Err(format!("{HAND_OFF}: {rule} listed twice"));
        }
        if !owners.contains(owner) {
            return Err(format!("{HAND_OFF}: {rule}: unknown owner {owner}"));
        }
        if text(e, "part")?.is_empty() {
            return Err(format!("{HAND_OFF}: {rule}: empty part"));
        }
        let split = matches!(e.get("pr_format_part"), Some(Value::Str(_)));
        if split != own.contains(rule) {
            return Err(format!(
                "{HAND_OFF}: {rule}: pr_format_part must be given exactly when pr_format::Rule has the rule"
            ));
        }
        for v in array(e, "vectors")? {
            let id = v.as_str().ok_or("vector ids must be strings")?;
            let note = Note::HandedOff(rule.to_string(), owner.to_string());
            if notes.insert(id.to_string(), note).is_some() {
                return Err(format!("{HAND_OFF}: {id} listed twice"));
            }
        }
    }
    for e in array(doc, "reported_as")? {
        let ours = text(e, "pr_format")?;
        if !own.contains(ours) {
            return Err(format!("{HAND_OFF}: {ours} is not a pr-format rule"));
        }
        let note = Note::ReportedAs(text(e, "declared")?.to_string(), ours.to_string());
        if notes.insert(text(e, "vector")?.to_string(), note).is_some() {
            return Err(format!("{HAND_OFF}: {} listed twice", text(e, "vector")?));
        }
    }
    let mut undeclared = BTreeMap::new();
    let table = doc
        .get("undeclared_rule_ids")
        .and_then(|u| u.get("vectors"))
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{HAND_OFF}: missing undeclared_rule_ids.vectors"))?;
    for (k, v) in table {
        let r = v.as_str().ok_or("rule ids must be strings")?;
        undeclared.insert(k.clone(), r.to_string());
    }
    Ok((notes, undeclared))
}

fn stage(name: &str) -> Result<Stage, String> {
    match name {
        "encoding" => Ok(Stage::Encoding),
        "cddl" => Ok(Stage::Cddl),
        "rule" => Ok(Stage::Rule),
        other => Err(format!("unknown stage {}", quote(other))),
    }
}

fn add(case: &mut Case, key: &str, value: &str) {
    if let Value::Object(members) = &mut case.data {
        members.push((key.to_string(), Value::Str(value.to_string())));
    }
}

impl Suite for Structures {
    fn name(&self) -> &'static str {
        "pr-format/structures"
    }

    fn inputs(&self) -> &'static [&'static str] {
        &[spec_manifest::DIR, HAND_OFF]
    }

    fn min_cases(&self) -> usize {
        CBOR_VECTORS
    }

    fn load(&self, source: &dyn Source) -> Result<Vec<Case>, String> {
        let (mut notes, mut undeclared) = parse_hand_off(&read_json(source, HAND_OFF)?)?;
        let mut cases = Vec::new();
        for mut case in spec_manifest::load(source)? {
            if case.data.get("format").and_then(Value::as_str) != Some("cbor") {
                continue;
            }
            let rule_vector = case.data.get("fails").and_then(Value::as_str) == Some("rule");
            let declared = case.data.get("rule_id").and_then(Value::as_str);
            match (rule_vector, declared, undeclared.remove(&case.id)) {
                (_, Some(_), Some(_)) => {
                    return Err(format!(
                        "{HAND_OFF}: {} declares its rule_id now; remove it from undeclared_rule_ids",
                        case.id
                    ));
                }
                (true, Some(r), None) => {
                    let r = r.to_string();
                    add(&mut case, "expect_rule", &r);
                }
                (true, None, Some(r)) => add(&mut case, "expect_rule", &r),
                (true, None, None) => {
                    return Err(format!(
                        "{}: rule vector without rule_id; add it to undeclared_rule_ids of {HAND_OFF}",
                        case.id
                    ));
                }
                (false, _, Some(_)) => {
                    return Err(format!("{HAND_OFF}: {} is not a rule vector", case.id));
                }
                (false, _, None) => {}
            }
            match notes.remove(&case.id) {
                Some(Note::HandedOff(rule, owner)) => {
                    add(&mut case, "handed_off", &format!("{rule} {owner}"));
                }
                Some(Note::ReportedAs(declared, ours)) => {
                    add(&mut case, "reported_as", &format!("{declared} {ours}"));
                }
                None => {}
            }
            cases.push(case);
        }
        if let Some(id) = notes.keys().chain(undeclared.keys()).next() {
            return Err(format!(
                "{HAND_OFF} names {id}, which spec/vectors/ does not hold"
            ));
        }
        Ok(cases)
    }

    fn check(&self, case: &Case) -> Result<(), String> {
        let d = &case.data;
        let structure = d
            .get("structure")
            .and_then(Value::as_str)
            .ok_or("no structure")?;
        let bytes = hex::decode(d.get("cbor").and_then(Value::as_str).ok_or("no cbor")?)?;
        let out = roundtrip(structure, &bytes)
            .ok_or_else(|| format!("pr-format has no structure {structure}"))?;
        if d.get("valid").and_then(Value::as_bool) == Some(true) {
            validate(&bytes).map_err(|e| format!("profile rejects a valid vector: {e:?}"))?;
            return match out {
                Roundtrip::Accepted(Ok(enc)) if enc == bytes => Ok(()),
                other => Err(format!("valid vector: {other:?}")),
            };
        }
        let want = stage(d.get("fails").and_then(Value::as_str).ok_or("no fails")?)?;
        // The profile alone rejects exactly the encoding vectors.
        match (validate(&bytes), want) {
            (Err(e), _) if e.stage() == want => {}
            (Ok(()), Stage::Cddl | Stage::Rule) => {}
            (p, _) => return Err(format!("profile verdict {p:?}, want {want:?}")),
        }
        let note = |k: &str| d.get(k).and_then(Value::as_str);
        let expect = note("expect_rule");
        match (out, note("handed_off"), note("reported_as")) {
            (Roundtrip::Rejected(e), None, None) if want != Stage::Rule => {
                if e.stage() == want {
                    Ok(())
                } else {
                    Err(format!(
                        "rejected at {:?} ({e:?}), want {want:?}",
                        e.stage()
                    ))
                }
            }
            (Roundtrip::Rejected(DecodeError::Rule(r)), None, None) if Some(r.id()) == expect => {
                Ok(())
            }
            (Roundtrip::Rejected(DecodeError::Rule(r)), None, Some(ra))
                if ra.split_once(' ').is_some_and(|(_, ours)| ours == r.id()) =>
            {
                Ok(())
            }
            (Roundtrip::Accepted(enc), Some(_), None) => match enc {
                Ok(e) if e == bytes => Ok(()),
                other => Err(format!(
                    "handed-off vector accepted but re-encodes as {other:?}"
                )),
            },
            (Roundtrip::Accepted(_), None, _) => Err(format!(
                "invalid vector accepted (fails {want:?}, rule {})",
                expect.unwrap_or("-")
            )),
            (other, Some(h), _) => Err(format!(
                "listed as handed off ({h}), but pr-format gives {other:?}: remove it from {HAND_OFF}"
            )),
            (other, None, _) => Err(format!(
                "{other:?}, want {want:?} rule {}",
                expect.unwrap_or("-")
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Bundle, json, run_suite};

    const MANIFEST: &str = r#"{"format_version": "d", "structures": [
        {"structure": "VerifierUpdateRequest", "file": "v.json", "format": "cbor"},
        {"structure": "Commit", "file": "c.json", "format": "cbor"}]}"#;

    fn hand_off(handed: &str, undeclared: &str) -> String {
        format!(
            r#"{{"format": "pr-handed-off-rules/1", "owners": [{{"package": "C-04", "crate": "pr-vault", "dir": "crates/pr-vault"}}],
            "handed_off": [{handed}], "reported_as": [],
            "undeclared_rule_ids": {{"vectors": {{{undeclared}}}}}}}"#
        )
    }

    fn source(vectors: &str, hand: &str) -> Bundle {
        let mut b = Bundle::default();
        b.insert("spec/vectors/manifest.json", MANIFEST);
        b.insert(
            "spec/vectors/v.json",
            &format!(r#"{{"structure": "VerifierUpdateRequest", "format": "cbor", "vectors": [{vectors}]}}"#),
        );
        b.insert(
            "spec/vectors/c.json",
            r#"{"structure": "Commit", "format": "cbor", "vectors": []}"#,
        );
        b.insert(HAND_OFF, hand);
        b
    }

    const EMPTY_OK: &str = r#"{"id": "empty", "valid": false, "fails": "rule", "reason": "r", "cbor": "a0", "rule_id": "verifier-update"}"#;
    const ONE_KEY: &str = r#"{"id": "one", "valid": true, "cbor": "a201582000000000000000000000000000000000000000000000000000000000000000000358200000000000000000000000000000000000000000000000000000000000000000"}"#;

    #[test]
    fn valid_and_rule_vectors_pass() {
        let r = run_suite(
            &Structures,
            &source(&format!("{ONE_KEY},{EMPTY_OK}"), &hand_off("", "")),
        );
        assert!(r.failures.is_empty(), "{:?}", r.failures);
        assert_eq!(r.cases, 2);
    }

    #[test]
    fn each_failing_vector_is_reported_by_id() {
        // A wrong declared rule, a wrong stage and an accepted invalid vector.
        let bad = [
            EMPTY_OK
                .replace("verifier-update", "id-map-limit")
                .replace("empty", "a"),
            EMPTY_OK
                .replace("\"rule\"", "\"cddl\"")
                .replace(", \"rule_id\": \"verifier-update\"", "")
                .replace("empty", "b"),
            ONE_KEY
                .replace("true", "false, \"fails\": \"cddl\", \"reason\": \"r\"")
                .replace("one", "c"),
        ]
        .join(",");
        let r = run_suite(&Structures, &source(&bad, &hand_off("", "")));
        let ids: Vec<&str> = r.failures.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "VerifierUpdateRequest/a",
                "VerifierUpdateRequest/b",
                "VerifierUpdateRequest/c"
            ]
        );
    }

    #[test]
    fn hand_off_file_is_checked() {
        let accepted = r#"{"id": "x", "valid": false, "fails": "rule", "reason": "r", "cbor": "a201582000000000000000000000000000000000000000000000000000000000000000000358200000000000000000000000000000000000000000000000000000000000000000", "rule_id": "commits-head-hash"}"#;
        let entry = r#"{"rule_id": "commits-head-hash", "owner": "C-04", "part": "p", "pr_format_part": "q", "vectors": ["VerifierUpdateRequest/x"]}"#;
        // Listed: accepted and handed off.
        let r = run_suite(&Structures, &source(accepted, &hand_off(entry, "")));
        assert!(r.failures.is_empty(), "{:?}", r.failures);
        // Not listed: an invalid vector accepted.
        let r = run_suite(&Structures, &source(accepted, &hand_off("", "")));
        assert!(r.failures[0].reason.contains("invalid vector accepted"));
        // Listed but rejected by pr-format: stale entry.
        let entry_empty = entry.replace("/x", "/empty");
        let r = run_suite(&Structures, &source(EMPTY_OK, &hand_off(&entry_empty, "")));
        assert!(r.failures[0].reason.contains("remove it from"));
        // Names a vector that does not exist.
        let r = run_suite(&Structures, &source(EMPTY_OK, &hand_off(entry, "")));
        assert!(
            r.error
                .unwrap()
                .contains("which spec/vectors/ does not hold")
        );
        // A whole-rule hand-off must not be a pr-format rule.
        let whole = entry.replace(r#""q""#, "null");
        let r = run_suite(&Structures, &source(accepted, &hand_off(&whole, "")));
        assert!(r.error.unwrap().contains("pr_format_part must be given"));
        // Rule vector without rule_id and without an entry.
        let bare = EMPTY_OK.replace(", \"rule_id\": \"verifier-update\"", "");
        let r = run_suite(&Structures, &source(&bare, &hand_off("", "")));
        assert!(r.error.unwrap().contains("add it to undeclared_rule_ids"));
        let r = run_suite(
            &Structures,
            &source(
                &bare,
                &hand_off("", r#""VerifierUpdateRequest/empty": "verifier-update""#),
            ),
        );
        assert!(r.failures.is_empty(), "{:?}", r.failures);
        let r = run_suite(
            &Structures,
            &source(
                EMPTY_OK,
                &hand_off("", r#""VerifierUpdateRequest/empty": "verifier-update""#),
            ),
        );
        assert!(r.error.unwrap().contains("declares its rule_id now"));
        assert!(json::parse(&hand_off("", "")).is_ok());
    }
}
