// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `pr-sigil/sigils`: the fixed sigil and home seal vectors of work package
//! D-02 (`crates/pr-sigil/vectors/sigil-vectors.json`, ADR 0405).
//!
//! The file predates the `pr-vectors/1` layout and belongs to `pr-sigil`,
//! so this suite reads it as it is: case ids are `sigils[<i>]` and
//! `home_seals[<i>]`. `crates/pr-sigil/tests/vectors.rs` regenerates the
//! file natively; this suite checks the same values on every target.

use crate::json::Value;
use crate::{Case, Source, Suite, hex, read_json};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use pr_sigil::{HomeSeal, Kind, Sigil, Theme};
use sha2::{Digest, Sha256};

/// The D-02 vectors.
pub struct Sigils;

const FILE: &str = "crates/pr-sigil/vectors/sigil-vectors.json";

fn kind(name: &str) -> Result<Kind, String> {
    [Kind::Web, Kind::App, Kind::Item, Kind::Brand]
        .into_iter()
        .find(|k| k.name() == name)
        .ok_or_else(|| format!("unknown kind \"{name}\""))
}

fn svg_hash(svg: &str) -> String {
    hex::encode(&Sha256::digest(svg.as_bytes()))
}

fn text<'a>(d: &'a Value, k: &str) -> Result<&'a str, String> {
    d.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string \"{k}\""))
}

fn int(d: &Value, k: &str) -> Result<u64, String> {
    d.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing integer \"{k}\""))
}

/// Compares one observed value with the expected one.
fn same<T: PartialEq + core::fmt::Debug>(what: &str, got: T, want: T) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what}: got {got:?}, expected {want:?}"))
    }
}

fn check_sigil(d: &Value) -> Result<(), String> {
    let key = hex::decode(text(d, "key_hex")?)?;
    let size = u32::try_from(int(d, "size")?).map_err(|_| String::from("size out of range"))?;
    let (s, rehashes) =
        Sigil::derive(kind(text(d, "kind")?)?, &key).map_err(|e| format!("derive: {e}"))?;
    same("rehashes", u64::from(rehashes), int(d, "rehashes")?)?;
    same("tile", u64::from(s.tile().index()), int(d, "tile")?)?;
    same("edges", u64::from(s.edge_bits()), int(d, "edges")?)?;
    let diagonals: Vec<u64> = s.diagonals().iter().map(|x| u64::from(x.bits())).collect();
    let want: Vec<u64> = d
        .get("diagonals")
        .and_then(Value::as_array)
        .ok_or("missing array \"diagonals\"")?
        .iter()
        .map(|v| v.as_u64().ok_or("diagonals must be integers"))
        .collect::<Result<_, _>>()?;
    same("diagonals", diagonals, want)?;
    same(
        "dot_style",
        u64::from(s.dot_style().value()),
        int(d, "dot_style")?,
    )?;
    let braille = s.to_braille().rows;
    let want: Vec<&str> = d
        .get("braille")
        .and_then(Value::as_array)
        .ok_or("missing array \"braille\"")?
        .iter()
        .map(|v| v.as_str().ok_or("braille rows must be strings"))
        .collect::<Result<_, _>>()?;
    same(
        "braille",
        braille.iter().map(String::as_str).collect(),
        want,
    )?;
    same(
        "svg_sha256",
        svg_hash(&s.to_svg(size)).as_str(),
        text(d, "svg_sha256")?,
    )
}

fn check_home_seal(d: &Value) -> Result<(), String> {
    let seed: [u8; 32] = hex::decode(text(d, "seed_hex")?)?
        .try_into()
        .map_err(|_| String::from("seed must be 32 bytes"))?;
    let size = u32::try_from(int(d, "size")?).map_err(|_| String::from("size out of range"))?;
    let h = HomeSeal::from_seed(&seed);
    same("edges", u64::from(h.edge_bits()), int(d, "edges")?)?;
    same(
        "dot_style",
        u64::from(h.dot_style().value()),
        int(d, "dot_style")?,
    )?;
    same(
        "svg_sha256_night",
        svg_hash(&h.to_svg(size, Theme::Night)).as_str(),
        text(d, "svg_sha256_night")?,
    )?;
    same(
        "svg_sha256_paper",
        svg_hash(&h.to_svg(size, Theme::Paper)).as_str(),
        text(d, "svg_sha256_paper")?,
    )
}

impl Suite for Sigils {
    fn name(&self) -> &'static str {
        "pr-sigil/sigils"
    }

    fn inputs(&self) -> &'static [&'static str] {
        &[FILE]
    }

    fn min_cases(&self) -> usize {
        // ADR 0405: 20 sigils and 4 home seals.
        24
    }

    fn load(&self, source: &dyn Source) -> Result<Vec<Case>, String> {
        let doc = read_json(source, FILE)?;
        let mut cases = Vec::new();
        for list in ["sigils", "home_seals"] {
            let items = doc
                .get(list)
                .and_then(Value::as_array)
                .ok_or_else(|| format!("{FILE}: \"{list}\" must be an array"))?;
            for (i, item) in items.iter().enumerate() {
                cases.push(Case {
                    id: format!("{list}[{i}]"),
                    data: item.clone(),
                });
            }
        }
        Ok(cases)
    }

    fn check(&self, case: &Case) -> Result<(), String> {
        if case.id.starts_with("home_seals[") {
            check_home_seal(&case.data)
        } else {
            check_sigil(&case.data)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Sigils, kind};
    use crate::{Bundle, Case, Suite, json, run_suite};

    const SIGIL: &str = r#"{"kind": "web", "key_hex": "6578616d706c652e636f6d", "note": "plain domain", "size": 32, "rehashes": 0, "tile": 7, "edges": 121, "diagonals": [3, 0], "dot_style": 0, "braille": ["⡟⢹⠙⡇", "⠇⠸⠀⠇"], "svg_sha256": "a7595733575013b33b5de313cc26a98b6acfe60f4bbb67d3c71cd3c59a896afb"}"#;

    fn case(id: &str, body: &str) -> Case {
        Case {
            id: id.into(),
            data: json::parse(body).unwrap(),
        }
    }

    #[test]
    fn one_sigil_passes_and_each_field_is_compared() {
        assert!(Sigils.check(&case("sigils[0]", SIGIL)).is_ok());
        let edits = [
            ("\"rehashes\": 0", "\"rehashes\": 1", "rehashes"),
            ("\"tile\": 7", "\"tile\": 8", "tile"),
            ("\"edges\": 121", "\"edges\": 120", "edges"),
            ("[3, 0]", "[3, 1]", "diagonals"),
            ("\"dot_style\": 0", "\"dot_style\": 1", "dot_style"),
            ("⡟⢹⠙⡇", "⡟⢹⠙⠇", "braille"),
            ("a759", "b759", "svg_sha256"),
            ("\"web\"", "\"web2\"", "unknown kind"),
            ("\"size\": 32", "\"size\": 99999999999", "size out of range"),
            ("[3, 0]", "[3, \"0\"]", "diagonals must be integers"),
            ("\"⠇⠸⠀⠇\"", "1", "braille rows must be strings"),
            ("\"key_hex\"", "\"key\"", "missing string \"key_hex\""),
            ("\"edges\"", "\"edge\"", "missing integer \"edges\""),
            (
                "\"diagonals\"",
                "\"diagonal\"",
                "missing array \"diagonals\"",
            ),
            ("\"braille\"", "\"brl\"", "missing array \"braille\""),
            (
                "\"key_hex\": \"6578616d706c652e636f6d\"",
                "\"key_hex\": \"\"",
                "derive",
            ),
        ];
        for (from, to, want) in edits {
            let e = Sigils
                .check(&case("sigils[0]", &SIGIL.replacen(from, to, 1)))
                .unwrap_err();
            assert!(e.contains(want), "{to}: {e}");
        }
    }

    #[test]
    fn home_seal_errors() {
        let e = Sigils
            .check(&case("home_seals[0]", r#"{"seed_hex": "00", "size": 96}"#))
            .unwrap_err();
        assert_eq!(e, "seed must be 32 bytes");
    }

    #[test]
    fn kinds() {
        for k in ["web", "app", "item", "brand"] {
            assert_eq!(kind(k).unwrap().name(), k);
        }
    }

    #[test]
    fn file_shape() {
        let mut b = Bundle::default();
        b.insert(super::FILE, r#"{"sigils": []}"#);
        let r = run_suite(&Sigils, &b);
        assert!(r.error.unwrap().contains("\"home_seals\" must be an array"));
    }
}
