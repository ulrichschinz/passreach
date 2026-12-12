// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Access to the test vectors of `spec/vectors/` (format: `spec/vectors/README`
//! and `spec/tools/gen_vectors.py`).

use std::path::PathBuf;

use crate::json::{Json, parse};

/// One vector of a structure.
#[derive(Clone, Debug)]
pub struct Vector {
    /// Vector id, unique within the structure.
    pub id: String,
    /// `true` for valid vectors.
    pub valid: bool,
    /// For invalid vectors: `encoding`, `cddl`, `rule` or `rule:<id>`.
    pub fails: Option<String>,
    /// The CBOR bytes.
    pub cbor: Vec<u8>,
}

/// The vectors directory of the repository.
pub fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors")
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".to_owned());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap_or("zz"), 16).map_err(|e| e.to_string()))
        .collect()
}

fn file_of(structure: &str) -> Result<PathBuf, String> {
    let manifest =
        std::fs::read_to_string(dir().join("manifest.json")).map_err(|e| e.to_string())?;
    let m = parse(&manifest)?;
    let list = m
        .get("structures")
        .and_then(Json::as_array)
        .ok_or("manifest has no structures")?;
    for s in list {
        if s.get("structure").and_then(Json::as_str) == Some(structure) {
            let f = s
                .get("file")
                .and_then(Json::as_str)
                .ok_or("manifest entry without file")?;
            return Ok(dir().join(f));
        }
    }
    Err(format!("structure {structure} is not in the manifest"))
}

/// All vectors of a structure.
pub fn all(structure: &str) -> Result<Vec<Vector>, String> {
    let text = std::fs::read_to_string(file_of(structure)?).map_err(|e| e.to_string())?;
    let doc = parse(&text)?;
    let list = doc
        .get("vectors")
        .and_then(Json::as_array)
        .ok_or("no vectors")?;
    list.iter()
        .map(|v| {
            Ok(Vector {
                id: v
                    .get("id")
                    .and_then(Json::as_str)
                    .ok_or("vector without id")?
                    .to_owned(),
                valid: v
                    .get("valid")
                    .and_then(Json::as_bool)
                    .ok_or("vector without valid")?,
                fails: v.get("fails").and_then(Json::as_str).map(str::to_owned),
                cbor: unhex(
                    v.get("cbor")
                        .and_then(Json::as_str)
                        .ok_or("vector without cbor")?,
                )?,
            })
        })
        .collect()
}

/// The bytes of one vector.
pub fn bytes(structure: &str, id: &str) -> Result<Vec<u8>, String> {
    all(structure)?
        .into_iter()
        .find(|v| v.id == id)
        .map(|v| v.cbor)
        .ok_or_else(|| format!("{structure}/{id} not found"))
}
