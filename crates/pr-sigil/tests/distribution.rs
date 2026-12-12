// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Distribution over 100 000 deterministic domain names: collision rate of
//! abstract sigils and spread of the tile colours (chi-squared). Run with
//! `--nocapture` to see the numbers; ADR 0405 records them.

use pr_sigil::{Kind, Sigil};
use std::collections::{HashMap, HashSet};

const NAMES: usize = 100_000;

/// Chi-squared critical value for 11 degrees of freedom at p = 0.001.
const CHI2_11_P001: f64 = 31.264;

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Registrable domains: a label of 3–15 characters from `a-z0-9` with
/// inner hyphens, under one of 20 public suffixes. Unique by construction.
fn domain_names() -> Vec<String> {
    const SUFFIXES: [&str; 20] = [
        "com", "de", "org", "net", "io", "co.uk", "fr", "nl", "ch", "at", "eu", "info", "app",
        "dev", "it", "es", "pl", "se", "com.au", "co.jp",
    ];
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = SplitMix(0x7061_7373_7265_6163); // "passreac"
    let mut seen = HashSet::with_capacity(NAMES);
    let mut out = Vec::with_capacity(NAMES);
    while out.len() < NAMES {
        let len = 3 + rng.below(13) as usize;
        let mut label = String::with_capacity(len);
        for i in 0..len {
            let inner = i > 0 && i + 1 < len && !label.ends_with('-');
            if inner && rng.below(20) == 0 {
                label.push('-');
            } else {
                label.push(char::from(
                    ALPHABET[rng.below(ALPHABET.len() as u64) as usize],
                ));
            }
        }
        let name = format!("{label}.{}", SUFFIXES[rng.below(20) as usize]);
        if seen.insert(name.clone()) {
            out.push(name);
        }
    }
    out
}

fn chi2(counts: &[u64], expected: &[f64]) -> f64 {
    counts
        .iter()
        .zip(expected)
        .map(|(&c, &e)| (c as f64 - e).powi(2) / e)
        .sum()
}

#[test]
fn distribution_over_100k_domains() {
    let names = domain_names();
    let n = names.len() as f64;
    let mut tiles = [0u64; 12];
    let mut groups: HashMap<Sigil, u64> = HashMap::new();
    let mut rehashed = 0u64;
    for name in &names {
        let (s, r) = Sigil::derive(Kind::Web, name.as_bytes()).unwrap();
        tiles[usize::from(s.tile().index())] += 1;
        *groups.entry(s).or_default() += 1;
        rehashed += u64::from(r > 0);
    }

    // Tile colours: `digest[0] mod 12` gives 22/256 to indices 0–3 and
    // 21/256 to 4–11 (256 = 21·12 + 4).
    let p_tile: Vec<f64> = (0..12)
        .map(|i| if i < 4 { 22.0 } else { 21.0 } / 256.0)
        .collect();
    let exact: Vec<f64> = p_tile.iter().map(|p| p * n).collect();
    let uniform = vec![n / 12.0; 12];
    let chi2_exact = chi2(&tiles, &exact);
    let chi2_uniform = chi2(&tiles, &uniform);

    // Collisions. Model: tile as above, 99 edge patterns with ≥ 3 of 7 bits
    // (uniform after rehashing), 16 diagonal pairs, dot style 86/85/85.
    let p_dots = [86.0 / 256.0, 85.0 / 256.0, 85.0 / 256.0];
    let sum_sq = p_tile.iter().map(|p| p * p).sum::<f64>()
        * (1.0 / 99.0)
        * (1.0 / 16.0)
        * p_dots.iter().map(|p| p * p).sum::<f64>();
    let space = 12 * 99 * 16 * 3;
    let expected_pairs = n * (n - 1.0) / 2.0 * sum_sq;
    let pairs: u64 = groups.values().map(|&k| k * (k - 1) / 2).sum();
    let distinct = groups.len();
    let shared: u64 = groups.values().filter(|&&k| k > 1).sum();
    let largest = groups.values().copied().max().unwrap_or(0);
    let expected_distinct = space as f64 * (1.0 - (1.0 - 1.0 / space as f64).powf(n));

    println!("names:                    {}", names.len());
    println!("tile counts:              {tiles:?}");
    println!(
        "chi2 vs exact mod-12:     {chi2_exact:.2} (11 df, critical {CHI2_11_P001} at p=0.001)"
    );
    println!("chi2 vs uniform 1/12:     {chi2_uniform:.2}");
    println!(
        "rehashed:                 {rehashed} ({:.2} %, model 29/128 = 22.66 %)",
        100.0 * rehashed as f64 / n
    );
    println!("sigil space:              {space}");
    println!("distinct sigils:          {distinct} (uniform model {expected_distinct:.0})");
    println!(
        "names sharing a sigil:    {shared} ({:.2} %)",
        100.0 * shared as f64 / n
    );
    println!("colliding pairs:          {pairs} (model {expected_pairs:.0})");
    println!(
        "pair collision rate:      {:.3e} (model {sum_sq:.3e})",
        pairs as f64 / (n * (n - 1.0) / 2.0)
    );
    println!("largest group:            {largest}");

    assert_eq!(names.len(), NAMES);
    assert!(
        chi2_exact < CHI2_11_P001,
        "tile colours deviate from the mod-12 model"
    );
    let ratio = pairs as f64 / expected_pairs;
    assert!(
        (0.97..1.03).contains(&ratio),
        "pair collisions off the model: {ratio}"
    );
    let rate = rehashed as f64 / n;
    assert!((0.22..0.233).contains(&rate), "rehash rate {rate}");
    assert!(largest < 15, "largest group {largest}");
}
