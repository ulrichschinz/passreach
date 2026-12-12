// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Fixed vectors: input → abstract sigil, Braille and SHA-256 of the SVG.
//! The JSON file is regenerated with `PR_SIGIL_BLESS=1 cargo test -p
//! pr-sigil --test vectors`; without it the test compares byte for byte.

mod common;

use common::{hex, inputs, seeds};
use pr_sigil::{HomeSeal, Sigil, Theme};
use sha2::{Digest, Sha256};
use std::fmt::Write;

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/sigil-vectors.json");

fn sha256(s: &str) -> String {
    hex(&Sha256::digest(s.as_bytes()))
}

fn render() -> String {
    let mut j = String::new();
    j.push_str("{\n  \"description\": \"pr-sigil fixed vectors: docs/09-design-system.md section 5, ADRs 0400-0405. key_hex is the exact key; svg_sha256 is SHA-256 of the UTF-8 SVG returned for size.\",\n  \"sigils\": [\n");
    let all = inputs();
    for (i, v) in all.iter().enumerate() {
        // A key that fails is left out; `vector_set_covers_the_grammar` fails then.
        let Ok((s, rehashes)) = Sigil::derive(v.kind, &v.key) else {
            continue;
        };
        let d = s.diagonals();
        let b = s.to_braille();
        let svg = s.to_svg(v.size);
        let _ = writeln!(
            j,
            "    {{\"kind\": \"{}\", \"key_hex\": \"{}\", \"note\": \"{}\", \"size\": {}, \"rehashes\": {}, \"tile\": {}, \"edges\": {}, \"diagonals\": [{}, {}], \"dot_style\": {}, \"braille\": [\"{}\", \"{}\"], \"svg_sha256\": \"{}\"}}{}",
            v.kind.name(),
            hex(&v.key),
            v.note,
            v.size,
            rehashes,
            s.tile().index(),
            s.edge_bits(),
            d[0].bits(),
            d[1].bits(),
            s.dot_style().value(),
            b.rows[0],
            b.rows[1],
            sha256(&svg),
            if i + 1 < all.len() { "," } else { "" }
        );
    }
    j.push_str("  ],\n  \"home_seals\": [\n");
    let seeds = seeds();
    for (i, seed) in seeds.iter().enumerate() {
        let h = HomeSeal::from_seed(seed);
        let _ = writeln!(
            j,
            "    {{\"seed_hex\": \"{}\", \"size\": 96, \"edges\": {}, \"dot_style\": {}, \"svg_sha256_night\": \"{}\", \"svg_sha256_paper\": \"{}\"}}{}",
            hex(seed),
            h.edge_bits(),
            h.dot_style().value(),
            sha256(&h.to_svg(96, Theme::Night)),
            sha256(&h.to_svg(96, Theme::Paper)),
            if i + 1 < seeds.len() { "," } else { "" }
        );
    }
    j.push_str("  ]\n}\n");
    j
}

#[test]
fn fixed_vectors() {
    let got = render();
    if std::env::var_os("PR_SIGIL_BLESS").is_some() {
        std::fs::write(PATH, &got).unwrap();
    }
    let want = std::fs::read_to_string(PATH).unwrap();
    assert_eq!(got, want, "vectors changed; see the module comment");
    assert_eq!(inputs().len(), 20);
}

#[test]
fn vector_set_covers_the_grammar() {
    let sigils: Vec<(Sigil, u8)> = inputs()
        .iter()
        .map(|v| Sigil::derive(v.kind, &v.key).unwrap())
        .collect();
    let rehashes: Vec<u8> = sigils.iter().map(|s| s.1).collect();
    assert!(rehashes.contains(&1) && rehashes.contains(&2) && rehashes.iter().any(|&r| r >= 3));
    for style in 0..3 {
        assert!(
            sigils.iter().any(|s| s.0.dot_style().value() == style),
            "dot style {style}"
        );
    }
    for d in 0..4 {
        assert!(
            sigils
                .iter()
                .any(|s| s.0.diagonals().iter().any(|x| x.bits() == d)),
            "diagonal {d}"
        );
    }
    assert!(
        sigils.iter().any(|s| s.0.tile().index() == 10),
        "light-stroke tile"
    );
}
