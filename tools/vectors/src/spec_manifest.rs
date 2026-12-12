// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The structure vectors of `spec/vectors/` (work package F-02), read
//! through their manifest.
//!
//! [`load`] turns every vector into a [`Case`] with id
//! `<Structure>/<vector id>`. Its data is the vector object of the file
//! plus two members taken from the manifest: `structure` and `format`. A
//! crate that checks these vectors (C-02 `pr-format` for the CBOR
//! structures) registers a suite whose `load` calls [`load`] and whose
//! `check` decodes the payload; see `tools/vectors/README.md`.
//!
//! [`Inventory`] is the suite that runs today. It checks the shape of every
//! vector, not its meaning: the manifest lists each JSON file exactly once,
//! names and formats agree, each vector has exactly one well-formed payload
//! of the right kind, and invalid vectors say at which stage they fail.

use crate::json::Value;
use crate::{Case, Source, Suite, hex, quote, read_json};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Directory of the structure vectors.
pub const DIR: &str = "spec/vectors/";
/// The manifest inside [`DIR`].
pub const MANIFEST: &str = "spec/vectors/manifest.json";

/// Stages at which an invalid vector may fail (`fails`), as used by F-02.
pub const STAGES: &[&str] = &["cddl", "encoding", "rule", "format"];

/// The payload member a vector of the given manifest `format` must carry.
#[must_use]
pub fn payload_key(format: &str) -> &'static str {
    match format {
        "cbor" => "cbor",
        "padded-plaintext" => "hex",
        _ => "text",
    }
}

/// Reads the manifest and every structure file it lists.
///
/// # Errors
/// A message for an unreadable file, a malformed manifest or file, a file
/// listed twice, a JSON file below [`DIR`] that the manifest does not list,
/// a file whose `structure` or `format` differs from the manifest, or a
/// vector without a string `id`.
pub fn load(source: &dyn Source) -> Result<Vec<Case>, String> {
    let manifest = read_json(source, MANIFEST)?;
    if manifest
        .get("format_version")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err(format!("{MANIFEST}: \"format_version\" is missing"));
    }
    let entries = manifest
        .get("structures")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{MANIFEST}: \"structures\" must be an array"))?;
    let mut listed: Vec<String> = Vec::new();
    let mut cases = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let field = |k: &str| {
            e.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{MANIFEST}: entry {i} has no string {}", quote(k)))
        };
        let (structure, file, fmt) = (field("structure")?, field("file")?, field("format")?);
        let path = format!("{DIR}{file}");
        crate::check_path(&path)?;
        if listed.contains(&path) {
            return Err(format!("{MANIFEST}: {file} is listed twice"));
        }
        listed.push(path.clone());
        let doc = read_json(source, &path)?;
        for (k, want) in [("structure", structure), ("format", fmt)] {
            if doc.get(k).and_then(Value::as_str) != Some(want) {
                return Err(format!(
                    "{path}: {} must be {} as in the manifest",
                    quote(k),
                    quote(want)
                ));
            }
        }
        let vectors = doc
            .get("vectors")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{path}: \"vectors\" must be an array"))?;
        for (j, v) in vectors.iter().enumerate() {
            let id = v
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{path}: vector {j} has no string \"id\""))?;
            let mut members = v
                .as_object()
                .ok_or_else(|| format!("{path}: vector {j} is not an object"))?
                .to_vec();
            members.retain(|(k, _)| k != "structure" && k != "format");
            members.push(("structure".to_string(), Value::Str(structure.to_string())));
            members.push(("format".to_string(), Value::Str(fmt.to_string())));
            cases.push(Case {
                id: format!("{structure}/{id}"),
                data: Value::Object(members),
            });
        }
    }
    for path in source.list(DIR)? {
        if path.ends_with(".json") && path != MANIFEST && !listed.contains(&path) {
            return Err(format!("{path}: not listed in {MANIFEST}"));
        }
    }
    Ok(cases)
}

/// Shape check of every structure vector (see the module documentation).
pub struct Inventory;

impl Suite for Inventory {
    fn name(&self) -> &'static str {
        "spec/inventory"
    }

    fn inputs(&self) -> &'static [&'static str] {
        &[DIR]
    }

    fn min_cases(&self) -> usize {
        // F-02 acceptance: 134 structures, each with at least one valid and
        // three invalid vectors.
        134 * 4
    }

    fn load(&self, source: &dyn Source) -> Result<Vec<Case>, String> {
        load(source)
    }

    fn check(&self, case: &Case) -> Result<(), String> {
        let d = &case.data;
        let fmt = d.get("format").and_then(Value::as_str).unwrap_or_default();
        let valid = d
            .get("valid")
            .and_then(Value::as_bool)
            .ok_or("\"valid\" must be a boolean")?;
        let want = payload_key(fmt);
        let present: Vec<&str> = ["cbor", "text", "hex"]
            .into_iter()
            .filter(|k| d.get(k).is_some())
            .collect();
        if present != [want] {
            return Err(format!(
                "format {} needs exactly the payload member {}, found {:?}",
                quote(fmt),
                quote(want),
                present
            ));
        }
        let payload = d
            .get(want)
            .and_then(Value::as_str)
            .ok_or("payload must be a string")?;
        if want != "text" {
            let bytes = hex::decode(payload)?;
            // Zero bytes are not CBOR; only an invalid vector may carry them.
            if valid && want == "cbor" && bytes.is_empty() {
                return Err(String::from("a valid vector has an empty CBOR payload"));
            }
        }
        let fails = d
            .get("fails")
            .map(|v| v.as_str().ok_or("\"fails\" must be a string"));
        let reason = d
            .get("reason")
            .map(|v| v.as_str().ok_or("\"reason\" must be a string"));
        match (valid, fails, reason) {
            (true, None, None) => Ok(()),
            (true, _, _) => Err(String::from(
                "a valid vector has no \"fails\" or \"reason\"",
            )),
            (false, Some(f), Some(r)) => {
                let f = f?;
                if !STAGES.contains(&f) {
                    return Err(format!("unknown stage {}", quote(f)));
                }
                if r?.is_empty() {
                    return Err(String::from("empty \"reason\""));
                }
                Ok(())
            }
            (false, _, _) => Err(String::from(
                "an invalid vector needs \"fails\" and \"reason\"",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Bundle, run_suite};

    fn source(files: &[(&str, &str)]) -> Bundle {
        let mut b = Bundle::default();
        for (p, t) in files {
            b.insert(p, t);
        }
        b
    }

    const MANIFEST_ONE: &str = r#"{"format_version": "draft-0", "structures": [{"structure": "S", "file": "x/S.json", "format": "cbor"}]}"#;

    fn file(vectors: &str) -> String {
        format!(r#"{{"structure": "S", "format": "cbor", "vectors": [{vectors}]}}"#)
    }

    fn check(vector: &str) -> Result<(), String> {
        let src = source(&[
            (MANIFEST, MANIFEST_ONE),
            ("spec/vectors/x/S.json", &file(vector)),
        ]);
        let cases = load(&src)?;
        Inventory.check(&cases[0])
    }

    #[test]
    fn loads_cases_with_structure_and_format() {
        let src = source(&[
            (MANIFEST, MANIFEST_ONE),
            (
                "spec/vectors/x/S.json",
                &file(r#"{"id": "a", "valid": true, "cbor": "80"}"#),
            ),
        ]);
        let cases = load(&src).unwrap();
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0].id, "S/a");
        assert_eq!(cases[0].data.get("structure").unwrap().as_str(), Some("S"));
        assert_eq!(cases[0].data.get("format").unwrap().as_str(), Some("cbor"));
        assert!(Inventory.check(&cases[0]).is_ok());
        // Too few cases for the real suite.
        let r = run_suite(&Inventory, &src);
        assert!(r.error.unwrap().contains("requires at least 536"));
    }

    #[test]
    fn vector_shape_rules() {
        assert!(
            check(r#"{"id": "a", "valid": false, "fails": "cddl", "reason": "r", "cbor": "80"}"#)
                .is_ok()
        );
        assert!(
            check(r#"{"id": "a", "valid": false, "fails": "encoding", "reason": "r", "cbor": ""}"#)
                .is_ok()
        );
        let bad = [
            (
                r#"{"id": "a", "cbor": "80"}"#,
                "\"valid\" must be a boolean",
            ),
            (
                r#"{"id": "a", "valid": true}"#,
                "needs exactly the payload member",
            ),
            (
                r#"{"id": "a", "valid": true, "cbor": "80", "text": "x"}"#,
                "needs exactly",
            ),
            (
                r#"{"id": "a", "valid": true, "cbor": 1}"#,
                "payload must be a string",
            ),
            (r#"{"id": "a", "valid": true, "cbor": "8"}"#, "odd length"),
            (
                r#"{"id": "a", "valid": true, "cbor": ""}"#,
                "empty CBOR payload",
            ),
            (
                r#"{"id": "a", "valid": true, "cbor": "80", "fails": "cddl"}"#,
                "a valid vector has no",
            ),
            (
                r#"{"id": "a", "valid": false, "cbor": "80"}"#,
                "needs \"fails\" and \"reason\"",
            ),
            (
                r#"{"id": "a", "valid": false, "cbor": "80", "fails": "x", "reason": "r"}"#,
                "unknown stage",
            ),
            (
                r#"{"id": "a", "valid": false, "cbor": "80", "fails": "cddl", "reason": ""}"#,
                "empty \"reason\"",
            ),
            (
                r#"{"id": "a", "valid": false, "cbor": "80", "fails": 1, "reason": "r"}"#,
                "\"fails\" must be a string",
            ),
            (
                r#"{"id": "a", "valid": false, "cbor": "80", "fails": "cddl", "reason": 1}"#,
                "\"reason\" must be a string",
            ),
        ];
        for (v, want) in bad {
            let e = check(v).unwrap_err();
            assert!(e.contains(want), "{v}: {e}");
        }
    }

    #[test]
    fn payload_kinds() {
        assert_eq!(payload_key("cbor"), "cbor");
        assert_eq!(payload_key("padded-plaintext"), "hex");
        assert_eq!(payload_key("kit-link"), "text");
    }

    #[test]
    fn manifest_rules() {
        let ok_file = file(r#"{"id": "a", "valid": true, "cbor": "80"}"#);
        let cases: [(&[(&str, &str)], &str); 8] = [
            (&[(MANIFEST, "{}")], "\"format_version\" is missing"),
            (
                &[(MANIFEST, r#"{"format_version": "d"}"#)],
                "\"structures\" must be an array",
            ),
            (
                &[(
                    MANIFEST,
                    r#"{"format_version": "d", "structures": [{"structure": "S"}]}"#,
                )],
                "entry 0 has no string \"file\"",
            ),
            (
                &[
                    (
                        MANIFEST,
                        r#"{"format_version": "d", "structures": [{"structure": "S", "file": "x/S.json", "format": "cbor"}, {"structure": "S", "file": "x/S.json", "format": "cbor"}]}"#,
                    ),
                    ("spec/vectors/x/S.json", &ok_file),
                ],
                "listed twice",
            ),
            (
                &[(
                    MANIFEST,
                    r#"{"format_version": "d", "structures": [{"structure": "S", "file": "../S.json", "format": "cbor"}]}"#,
                )],
                "not a plain",
            ),
            (
                &[
                    (
                        MANIFEST,
                        r#"{"format_version": "d", "structures": [{"structure": "T", "file": "x/S.json", "format": "cbor"}]}"#,
                    ),
                    ("spec/vectors/x/S.json", &ok_file),
                ],
                "\"structure\" must be \"T\"",
            ),
            (
                &[
                    (MANIFEST, MANIFEST_ONE),
                    (
                        "spec/vectors/x/S.json",
                        r#"{"structure": "S", "format": "cbor"}"#,
                    ),
                ],
                "\"vectors\" must be an array",
            ),
            (
                &[
                    (MANIFEST, MANIFEST_ONE),
                    ("spec/vectors/x/S.json", &ok_file),
                    ("spec/vectors/x/T.json", "{}"),
                ],
                "spec/vectors/x/T.json: not listed",
            ),
        ];
        for (files, want) in cases {
            let e = load(&source(files)).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
        let no_id = source(&[
            (MANIFEST, MANIFEST_ONE),
            ("spec/vectors/x/S.json", &file(r#"{"valid": true}"#)),
        ]);
        assert!(
            load(&no_id)
                .unwrap_err()
                .contains("vector 0 has no string \"id\"")
        );
    }
}
