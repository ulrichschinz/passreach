// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Differential check of the profile validator against the spec's reference
//! decoder `spec/tools/strict_cbor.py` (ADR 0306 acceptance criterion 2: an
//! oracle that shares no code with `pr-format`).
//!
//! Inputs: every CBOR spec vector, the minimised corpus of the
//! `differential` fuzz target, and deterministic mutants of each (bit flips,
//! interesting bytes, insertions, deletions, truncation, duplicated slices).
//! Both sides must give the same accept/reject verdict on every input. The
//! only tolerated difference is the id-map limit of rule 5, which the
//! reference decoder does not implement; it is counted and reported.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test: a failed expectation is a test failure"
)]

use pr_format::{DecodeError, Rule, validate};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Mutants per seed; large seeds get fewer so the run stays short.
const MUTANTS: usize = 160;
const MUTANTS_LARGE: usize = 8;
const LARGE: usize = 4096;

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn spec_vectors() -> Vec<Vec<u8>> {
    let dir = crate_dir().join("../../spec/vectors");
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("manifest.json")).unwrap()).unwrap();
    let mut out = Vec::new();
    for entry in manifest["structures"].as_array().unwrap() {
        if entry["format"] != "cbor" {
            continue;
        }
        let file: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join(entry["file"].as_str().unwrap())).unwrap(),
        )
        .unwrap();
        for v in file["vectors"].as_array().unwrap() {
            out.push(hex(v["cbor"].as_str().unwrap()));
        }
    }
    out
}

fn corpus(dir: &Path) -> Vec<Vec<u8>> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries.filter_map(|e| Some(e.ok()?.path())).collect();
    files.sort();
    // A file a running fuzzer just replaced is skipped, not an error.
    files.iter().filter_map(|p| std::fs::read(p).ok()).collect()
}

/// xorshift64*: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n.max(1) as u64)).unwrap()
    }
}

const INTERESTING: &[u8] = &[
    0x00, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1f, 0x20, 0x38, 0x40, 0x50, 0x58, 0x5f, 0x60, 0x78,
    0x7f, 0x80, 0x81, 0x98, 0x9f, 0xa0, 0xa1, 0xb8, 0xbf, 0xc0, 0xd8, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfb, 0xff,
];

fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut m = seed.to_vec();
    for _ in 0..=rng.below(3) {
        let len = m.len();
        match rng.below(7) {
            0 if len > 0 => {
                let i = rng.below(len);
                m[i] ^= 1 << rng.below(8);
            }
            1 if len > 0 => {
                let i = rng.below(len);
                m[i] = INTERESTING[rng.below(INTERESTING.len())];
            }
            2 => {
                let i = rng.below(len + 1);
                m.insert(i, INTERESTING[rng.below(INTERESTING.len())]);
            }
            3 if len > 0 => {
                m.remove(rng.below(len));
            }
            4 if len > 0 => m.truncate(rng.below(len)),
            5 if len > 1 => {
                let a = rng.below(len);
                let b = (a + 1 + rng.below(16)).min(len);
                let slice = m[a..b].to_vec();
                let at = rng.below(len + 1);
                m.splice(at..at, slice);
            }
            _ if len > 0 => {
                let i = rng.below(len);
                m[i] = u8::try_from(rng.next() & 0xff).unwrap();
            }
            _ => m.push(INTERESTING[rng.below(INTERESTING.len())]),
        }
    }
    m
}

#[test]
fn profile_verdicts_match_the_reference_decoder() {
    let mut seeds = spec_vectors();
    let n_vectors = seeds.len();
    seeds.extend(corpus(&crate_dir().join("fuzz/corpus/differential")));
    let n_corpus = seeds.len() - n_vectors;
    let mut rng = Rng(0x5eed_c02f_0f0f_1234);
    let mut inputs = Vec::new();
    for s in &seeds {
        inputs.push(s.clone());
        let k = if s.len() > LARGE {
            MUTANTS_LARGE
        } else {
            MUTANTS
        };
        for _ in 0..k {
            inputs.push(mutate(s, &mut rng));
        }
    }

    let tmp = std::env::temp_dir().join(format!("pr-format-refdiff-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let (in_path, out_path) = (tmp.join("inputs"), tmp.join("verdicts"));
    let mut blob = Vec::new();
    for i in &inputs {
        blob.extend_from_slice(&u32::try_from(i.len()).unwrap().to_be_bytes());
        blob.extend_from_slice(i);
    }
    std::fs::write(&in_path, &blob).unwrap();
    let status = Command::new("python3")
        .arg(crate_dir().join("tests/reference_verdicts.py"))
        .arg(&in_path)
        .arg(&out_path)
        .status()
        .expect("python3 is required for the reference-decoder check");
    assert!(status.success(), "reference decoder run failed");
    let verdicts = std::fs::read_to_string(&out_path).unwrap();
    std::fs::remove_dir_all(&tmp).ok();
    assert_eq!(verdicts.len(), inputs.len(), "one verdict per input");

    let (mut accepted, mut id_map_limit, mut disagreements) = (0usize, 0usize, Vec::new());
    for (i, (input, r)) in inputs.iter().zip(verdicts.bytes()).enumerate() {
        let ours = validate(input);
        match (r, &ours) {
            (b'1', Ok(())) => accepted += 1,
            (b'0', Err(_)) => {}
            (b'1', Err(DecodeError::Rule(Rule::IdMapLimit))) => id_map_limit += 1,
            _ => disagreements.push(format!(
                "input {i} ({} bytes, {:02x?}…): reference {}, pr-format {ours:?}",
                input.len(),
                &input[..input.len().min(24)],
                char::from(r)
            )),
        }
    }
    println!(
        "reference decoder: {} inputs ({n_vectors} spec vectors, {n_corpus} corpus files, {} mutants), {accepted} accepted by both, {id_map_limit} id-map-limit only, {} disagreements",
        inputs.len(),
        inputs.len() - seeds.len(),
        disagreements.len()
    );
    for d in disagreements.iter().take(20) {
        println!("DISAGREE {d}");
    }
    assert!(
        disagreements.is_empty(),
        "{} disagreements",
        disagreements.len()
    );
    assert!(inputs.len() >= 200_000, "too few inputs: {}", inputs.len());
}
