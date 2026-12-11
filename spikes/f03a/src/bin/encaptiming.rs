//! dudect-style timing test for ML-KEM-1024 encapsulation: one fixed, validated
//! encapsulation key; class 0 uses one fixed message `m`, class 1 random messages.
//! `m` (and everything derived from it: the shared secret and the re-encryption
//! randomness) is secret; the key is public and identical in both classes.
//!
//! Adapted from the F-03a security critique's experiment. Same statistics as
//! `timing.rs` (Welch's t over the raw data and six upper-tail crops, interleaved
//! chunks, random class order). The key check is done once outside the timed region,
//! so only `Encaps_internal` is measured.
//!
//!   cargo run --release --bin encaptiming -- [--n 1000000] [--seed 1]

use f03a::MlKem1024;
use f03a::prng::SplitMix64;
use libcrux_ml_kem::mlkem1024::{self, MlKem1024PublicKey};
use ml_kem::EncapsulationKey1024;
use ml_kem::kem::TryKeyInit;
use std::hint::black_box;
use std::time::Instant;

const POOL: usize = 256;
const CHUNK: usize = 5_000;

type Measure = Box<dyn Fn(&[u8; 32]) -> u64>;

fn welch(a: &[u32], b: &[u32], cut: u32) -> (f64, f64) {
    let stats = |v: &[u32]| {
        let (mut n, mut s, mut q) = (0f64, 0f64, 0f64);
        for &x in v.iter().filter(|&&x| x <= cut) {
            let x = x as f64;
            n += 1.0;
            s += x;
            q += x * x;
        }
        let m = s / n;
        (n, m, (q - s * m) / (n - 1.0))
    };
    let (na, ma, va) = stats(a);
    let (nb, mb, vb) = stats(b);
    let se = (va / na + vb / nb).sqrt();
    ((ma - mb) / se, se)
}

fn report(name: &str, a: &[u32], b: &[u32]) {
    let mut all: Vec<u32> = a.iter().chain(b).copied().collect();
    all.sort_unstable();
    let pct = |p: f64| all[((all.len() - 1) as f64 * p) as usize];
    let (t_raw, _) = welch(a, b, u32::MAX);
    let (t99, se99) = welch(a, b, pct(0.99));
    let mut t_max = t_raw;
    let mut crops = Vec::new();
    for p in [0.50, 0.75, 0.90, 0.95, 0.99, 0.999] {
        let (t, _) = welch(a, b, pct(p));
        crops.push(format!("p{}:{:+.2}", p * 100.0, t));
        if t.is_finite() && t.abs() > t_max.abs() {
            t_max = t;
        }
    }
    println!(
        "TIMING enc  | {:32} | n={} ({}+{}) | median {} ns | t_raw {:+6.2} | t_p99 {:+6.2} (se {:.1} ns, 4.5*se {:.1} ns) | max|t| {:6.2}",
        name,
        a.len() + b.len(),
        a.len(),
        b.len(),
        pct(0.5),
        t_raw,
        t99,
        se99,
        4.5 * se99,
        t_max.abs()
    );
    println!("             crops: {}", crops.join(" "));
}

fn timed<R>(f: impl FnOnce() -> R) -> u64 {
    let t0 = Instant::now();
    let r = f();
    let dt = t0.elapsed().as_nanos() as u64;
    black_box(r);
    dt
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let n: usize = arg("--n").map(|v| v.parse().unwrap()).unwrap_or(1_000_000);
    let seed: u64 = arg("--seed").map(|v| v.parse().unwrap()).unwrap_or(1);
    println!(
        "dudect-style timing test, ML-KEM-1024 encapsulation, fixed vs random m (fixed ek), {n} measurements per implementation, seed {seed}, pool {POOL}"
    );

    let mut rng = SplitMix64::new(seed ^ 0x00E1_CA95);
    let mut kseed = [0u8; 64];
    rng.fill(&mut kseed);
    let (ek, _) = f03a::rc::RustCrypto::keygen(&kseed).unwrap();
    let mut m0 = [0u8; 32];
    rng.fill(&mut m0);
    // Interleave the allocations of both classes in random order (as in timing.rs).
    let mut ms: [Vec<Box<[u8; 32]>>; 2] = [Vec::new(), Vec::new()];
    for _ in 0..POOL {
        let first = (rng.next_u64() & 1) as usize;
        for class in [first, 1 - first] {
            let m = if class == 0 {
                m0
            } else {
                let mut m = [0u8; 32];
                rng.fill(&mut m);
                m
            };
            ms[class].push(Box::new(m));
        }
    }

    let pk = MlKem1024PublicKey::from(ek);
    assert!(mlkem1024::validate_public_key(&pk));
    let rek = EncapsulationKey1024::new_from_slice(&ek).unwrap();
    let pk2 = pk.clone();
    let subjects: Vec<(&str, Measure)> = vec![
        (
            "ml-kem",
            Box::new(move |m| timed(|| rek.encapsulate_deterministic(black_box(&(*m).into())))),
        ),
        (
            "libcrux-ml-kem",
            Box::new(move |m| timed(|| mlkem1024::encapsulate(black_box(&pk), black_box(*m)))),
        ),
        (
            "libcrux-ml-kem (portable)",
            Box::new(move |m| {
                timed(|| mlkem1024::portable::encapsulate(black_box(&pk2), black_box(*m)))
            }),
        ),
    ];
    let mut samples: Vec<[Vec<u32>; 2]> = subjects
        .iter()
        .map(|_| {
            [
                Vec::with_capacity(n / 2 + n / 8),
                Vec::with_capacity(n / 2 + n / 8),
            ]
        })
        .collect();
    let mut sched = SplitMix64::new(seed.wrapping_mul(0x1234_5678_9ABC_DEF1) ^ 0xE);
    for (_, f) in &subjects {
        for i in 0..2_000 {
            black_box(f(&ms[i & 1][i % POOL]));
        }
    }
    let mut done = 0;
    while done < n {
        let chunk = CHUNK.min(n - done);
        for (k, (_, f)) in subjects.iter().enumerate() {
            for _ in 0..chunk {
                let r = sched.next_u64();
                let c = (r & 1) as usize;
                let i = ((r >> 8) % POOL as u64) as usize;
                let ns = f(&ms[c][i]);
                samples[k][c].push(ns.min(u32::MAX as u64) as u32);
            }
        }
        done += chunk;
    }
    for (k, (name, _)) in subjects.iter().enumerate() {
        report(name, &samples[k][0], &samples[k][1]);
    }
}
