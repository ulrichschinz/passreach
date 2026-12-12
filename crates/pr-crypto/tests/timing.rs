// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Timing tests, dudect style (C-01 "Timing-Test in CI"; ADR 0301, 0305,
//! method and decision rule in ADR 0545).
//!
//! Each test measures one operation for two input classes that differ only
//! in **secret** data, interleaved in random order, and computes Welch's t
//! on the raw times (`t_raw`) and on the times cropped at the 99th
//! percentile of both classes (`t_p99`).
//!
//! **Decision rule (ADR 0545).** Every test is measured with
//! [`SEEDS`]` = 4` independent seeds of `n` measurements per class. A test
//! fails when, for `t_raw` or for `t_p99`, at least [`NEEDED`]` = 3` of the
//! four seeds show |t| > [`PER_SEED`]` = 3.0` **with the same sign**. A real
//! effect has the same sign on every seed and grows with √n; a load spike
//! hits one seed in one direction. There is no early exit, so a real effect
//! near the threshold cannot pass by one lucky run: an effect whose expected
//! t per seed is 4.5 (the old single-run threshold) fails with
//! probability ≈ 0.98, one at 3.0 with ≈ 0.31; pure Gaussian noise fails
//! with ≈ 2·10⁻⁸ per statistic.
//!
//! **DIT.** Arm's Data-Independent Timing bit is off by default and is
//! never set by browsers, WASM engines or Rust's standard library, so the
//! gate measures with DIT off. On aarch64 with FEAT_DIT,
//! `PR_CRYPTO_TIMING_DIT=on` (`just crypto-timing-dit`) repeats every test
//! with DIT on as a control (helper crate `pr-test-dit`, ADR 0547). The
//! low-entropy-key test is a **known effect** with DIT off (about 1 ns of
//! 1050 ns, ADR 0545): it is bounded in nanoseconds with DIT off and held to
//! the full rule with DIT on.
//!
//! Classes follow ADR 0301: no fixed-vs-random *key* test on libcrux's
//! packed API (it re-samples the public matrix from `rho` on every
//! decapsulation, which is public and would always cross); `z` alone, which
//! leaves `rho` unchanged, is tested.
//!
//! "Fixed vs random" classes read their input from pools of the same size
//! and layout (the fixed class from a pool of copies), so that the two
//! classes differ only in the values, not in the memory access pattern; a
//! single fixed buffer against a pool crosses on cache effects alone.
//!
//! The tests are `#[ignore]`: they need an optimised build and a quiet,
//! single-threaded run. `just crypto-timing` runs them with
//! `--release --test-threads=1`; `PR_CRYPTO_TIMING_N` sets the measurements
//! per class and seed (default 100 000; the two hybrid decapsulation tests,
//! at about 0.7 ms per call, use half of it).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_precision_loss,
    reason = "integration test: a failed check aborts the test; times are converted to f64 for statistics"
)]

mod common;

use std::hint::black_box;
use std::time::Instant;

use common::Prng;
use pr_crypto::hazmat;
use pr_crypto::{KemPrivateKey, SymmetricKey, aead_open};

/// Independent seeds per test (interleaving order of the classes).
const SEEDS: [u64; 4] = [0x7131, 0x9e37_79b9, 0x1234_5678, 0xdead_beef];
/// Per-seed |t| that counts towards a finding.
const PER_SEED: f64 = 3.0;
/// Seeds that must exceed [`PER_SEED`] with the same sign for a finding.
const NEEDED: usize = 3;

fn n() -> usize {
    std::env::var("PR_CRYPTO_TIMING_N")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000)
}

/// `PR_CRYPTO_TIMING_DIT=on`: run with Arm DIT set (control run).
fn dit_requested() -> bool {
    std::env::var("PR_CRYPTO_TIMING_DIT").is_ok_and(|v| v == "on")
}

/// Sets DIT for the current thread and clears it again on drop.
struct Dit;

impl Dit {
    /// `None` when the CPU has no FEAT_DIT.
    fn on() -> Option<Self> {
        if pr_test_dit::set(true) {
            assert_eq!(pr_test_dit::get(), Some(true));
            Some(Self)
        } else {
            None
        }
    }
}

impl Drop for Dit {
    fn drop(&mut self) {
        pr_test_dit::set(false);
    }
}

/// Welch's t of two samples.
fn welch(a: &[f64], b: &[f64]) -> f64 {
    let (ma, va, na) = stats(a);
    let (mb, vb, nb) = stats(b);
    (ma - mb) / (va / na + vb / nb).sqrt()
}

/// Mean, sample variance and size.
fn stats(v: &[f64]) -> (f64, f64, f64) {
    let n = v.len() as f64;
    let mean = v.iter().sum::<f64>() / n;
    let var = v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
    (mean, var, n)
}

/// One measurement run.
#[derive(Clone, Copy)]
struct Run {
    t_raw: f64,
    t_p99: f64,
    /// Mean of class 0 minus mean of class 1 after cropping, in ns.
    diff_ns: f64,
    /// Mean of both classes after cropping, in ns.
    mean_ns: f64,
}

/// One run: `op(class, i)` is timed `n` times per class.
fn run(seed: u64, n: usize, op: &mut dyn FnMut(usize, usize)) -> Run {
    let mut p = Prng::new(seed);
    let mut times = [Vec::with_capacity(n), Vec::with_capacity(n)];
    // Warm-up.
    for i in 0..1000 {
        op(i % 2, i);
    }
    let mut i = 0;
    while times[0].len() < n || times[1].len() < n {
        let class = usize::from(p.next() & 1 == 1);
        if times[class].len() == n {
            continue;
        }
        let t0 = Instant::now();
        op(class, i);
        let dt = t0.elapsed().as_nanos() as f64;
        times[class].push(dt);
        i += 1;
    }
    let t_raw = welch(&times[0], &times[1]);
    let mut all: Vec<f64> = times.iter().flatten().copied().collect();
    all.sort_by(f64::total_cmp);
    let cut = all[all.len() * 99 / 100];
    let crop = |v: &[f64]| v.iter().copied().filter(|x| *x <= cut).collect::<Vec<_>>();
    let (c0, c1) = (crop(&times[0]), crop(&times[1]));
    let (m0, m1) = (stats(&c0).0, stats(&c1).0);
    Run {
        t_raw,
        t_p99: welch(&c0, &c1),
        diff_ns: m0 - m1,
        mean_ns: (m0 + m1) / 2.0,
    }
}

/// The decision rule: at least [`NEEDED`] of the per-seed t values beyond
/// ±[`PER_SEED`] with the same sign.
fn finding(ts: &[f64]) -> bool {
    let pos = ts.iter().filter(|t| **t > PER_SEED).count();
    let neg = ts.iter().filter(|t| **t < -PER_SEED).count();
    pos >= NEEDED || neg >= NEEDED
}

fn fmt(ts: &[f64]) -> String {
    ts.iter()
        .map(|t| format!("{t:+.2}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Measures all seeds and prints them; returns whether the rule found an
/// effect and the mean cropped difference in ns.
fn measure(name: &str, dit: bool, op: &mut dyn FnMut(usize, usize)) -> (bool, f64) {
    measure_n(name, dit, n(), op)
}

fn measure_n(name: &str, dit: bool, n: usize, op: &mut dyn FnMut(usize, usize)) -> (bool, f64) {
    let runs: Vec<Run> = SEEDS.iter().map(|s| run(*s, n, op)).collect();
    let raw: Vec<f64> = runs.iter().map(|r| r.t_raw).collect();
    let p99: Vec<f64> = runs.iter().map(|r| r.t_p99).collect();
    let diff = runs.iter().map(|r| r.diff_ns).sum::<f64>() / runs.len() as f64;
    let mean = runs.iter().map(|r| r.mean_ns).sum::<f64>() / runs.len() as f64;
    let found = finding(&raw) || finding(&p99);
    println!(
        "{name} [DIT {}]: n = {n} per class x {} seeds; t_raw = {}; t_p99 = {}; \
         diff = {diff:+.2} ns of {mean:.0} ns; {}",
        if dit { "on" } else { "off" },
        SEEDS.len(),
        fmt(&raw),
        fmt(&p99),
        if found { "EFFECT" } else { "no effect" }
    );
    (found, diff)
}

/// Runs the test under the decision rule, with DIT off, or with DIT on when
/// `PR_CRYPTO_TIMING_DIT=on` (skipped without FEAT_DIT).
fn check(name: &str, op: &mut dyn FnMut(usize, usize)) {
    check_n(name, n(), op);
}

/// [`check`] with `n` measurements per class and seed.
fn check_n(name: &str, n: usize, op: &mut dyn FnMut(usize, usize)) {
    if dit_requested() {
        let Some(_dit) = Dit::on() else {
            println!("{name}: DIT control skipped, this CPU has no FEAT_DIT");
            return;
        };
        let (found, _) = measure_n(name, true, n, op);
        assert!(!found, "{name}: timing effect with DIT on (ADR 0545 rule)");
        return;
    }
    let (found, _) = measure_n(name, false, n, op);
    assert!(!found, "{name}: timing effect (ADR 0545 rule)");
}

/// The hybrid decapsulation takes about 0.7 ms: those two tests use n / 2
/// per class and seed (4 × n / 2 = 2 n per class in total; about 5 minutes
/// each at the default n on an Apple M5).
fn n_decap() -> usize {
    n() / 2
}

/// A known effect with DIT off (ADR 0545): bounded by `max_ns` in absolute
/// size; with DIT on (always measured when the CPU has FEAT_DIT) the full
/// rule applies.
fn check_known(name: &str, max_ns: f64, op: &mut dyn FnMut(usize, usize)) {
    if !dit_requested() {
        let (found, diff) = measure(name, false, op);
        if found {
            println!("{name}: known effect with DIT off (ADR 0545), bound {max_ns} ns");
        }
        assert!(
            diff.abs() <= max_ns,
            "{name}: effect of {diff:.2} ns with DIT off exceeds the known bound of {max_ns} ns"
        );
    }
    match Dit::on() {
        Some(_dit) => {
            let (found, _) = measure(name, true, op);
            assert!(!found, "{name}: timing effect with DIT on (ADR 0545 rule)");
        }
        None => println!("{name}: DIT control skipped, this CPU has no FEAT_DIT"),
    }
}

/// Null control: both classes are the same operation on the same input.
/// A crossing here means the machine is too noisy for the other results.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn null_control() {
    let key = SymmetricKey::from_bytes(&[7; 32]);
    let s = hazmat::aead_seal_with_nonce(&key, &[1; 24], b"aad", &[0; 64]).unwrap();
    check("null control (aead_open, same input)", &mut |_, _| {
        black_box(aead_open(&key, b"aad", &s.commit, &s.nonce, &s.ct)).ok();
    });
}

/// ADR 0305: rejection at the commitment does not depend on where the
/// commitment differs (constant-time comparison), i.e. on how close a
/// guessed key is.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn aead_commit_mismatch_position() {
    let key = SymmetricKey::from_bytes(&[7; 32]);
    let s = hazmat::aead_seal_with_nonce(&key, &[1; 24], b"aad", &[0; 64]).unwrap();
    let mut first = s.commit;
    first[0] ^= 1;
    let mut last = s.commit;
    last[31] ^= 1;
    check(
        "aead_open, commit differs in byte 0 vs byte 31",
        &mut |c, _| {
            let commit = if c == 0 { &first } else { &last };
            black_box(aead_open(&key, b"aad", commit, &s.nonce, &s.ct)).ok();
        },
    );
}

/// ADR 0305: wrong keys are rejected in the same time whatever the key.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn aead_wrong_key_fixed_vs_random() {
    let key = SymmetricKey::from_bytes(&[7; 32]);
    let s = hazmat::aead_seal_with_nonce(&key, &[1; 24], b"aad", &[0; 64]).unwrap();
    let mut p = Prng::new(5);
    let one: [u8; 32] = p.arr();
    let fixed: Vec<SymmetricKey> = (0..1024).map(|_| SymmetricKey::from_bytes(&one)).collect();
    let random: Vec<SymmetricKey> = (0..1024)
        .map(|_| SymmetricKey::from_bytes(&p.arr()))
        .collect();
    check("aead_open, wrong key fixed vs random", &mut |c, i| {
        let k = if c == 0 {
            &fixed[i % 1024]
        } else {
            &random[i % 1024]
        };
        black_box(aead_open(k, b"aad", &s.commit, &s.nonce, &s.ct)).ok();
    });
}

/// As above with a low-entropy wrong key (every byte 0x08): hardware that
/// shortcuts on special operand values would show here, and does: with DIT
/// off this class differs by about 1 ns of 1050 ns on Apple M-series cores,
/// replicable and growing with √n, gone with DIT on (ADR 0545). Bounded at
/// 4 ns with DIT off; the full rule with DIT on.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn aead_wrong_key_constant_bytes_vs_random() {
    let key = SymmetricKey::from_bytes(&[7; 32]);
    let s = hazmat::aead_seal_with_nonce(&key, &[1; 24], b"aad", &[0; 64]).unwrap();
    let mut p = Prng::new(6);
    let fixed: Vec<SymmetricKey> = (0..1024)
        .map(|_| SymmetricKey::from_bytes(&[8; 32]))
        .collect();
    let random: Vec<SymmetricKey> = (0..1024)
        .map(|_| SymmetricKey::from_bytes(&p.arr()))
        .collect();
    check_known("aead_open, wrong key 0x08.. vs random", 4.0, &mut |c, i| {
        let k = if c == 0 {
            &fixed[i % 1024]
        } else {
            &random[i % 1024]
        };
        black_box(aead_open(k, b"aad", &s.commit, &s.nonce, &s.ct)).ok();
    });
}

/// The Poly1305 tag check after a matching commitment: tag wrong in its
/// first vs its last byte.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn aead_tag_mismatch_position() {
    let key = SymmetricKey::from_bytes(&[7; 32]);
    let s = hazmat::aead_seal_with_nonce(&key, &[1; 24], b"aad", &[0; 64]).unwrap();
    let mut first = s.ct.clone();
    first[64] ^= 1;
    let mut last = s.ct.clone();
    last[79] ^= 1;
    check(
        "aead_open, tag differs in byte 0 vs byte 15",
        &mut |c, _| {
            let ct = if c == 0 { &first } else { &last };
            black_box(aead_open(&key, b"aad", &s.commit, &s.nonce, ct)).ok();
        },
    );
}

fn kem_fixture() -> (KemPrivateKey, Vec<[u8; 1665]>, Vec<[u8; 1665]>) {
    let sk = KemPrivateKey::from_seed(&[3; 32]).unwrap();
    let mut p = Prng::new(11);
    let mut valid = Vec::new();
    let mut rejected = Vec::new();
    for _ in 0..256 {
        let mut r = p.arr::<80>();
        r[32] &= 0x7f;
        let (_, ct) = hazmat::kem_encap_with_randomness(sk.public_key(), &r).unwrap();
        let mut bad = ct;
        p.flip(&mut bad[..1568], 0);
        valid.push(ct);
        rejected.push(bad);
    }
    (sk, valid, rejected)
}

/// ADR 0301 T1: decapsulation of valid vs implicitly rejected ciphertexts
/// (ML-KEM part changed). The FO re-encryption comparison and the
/// selection of the rejection secret must not depend on the outcome.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn kem_decap_valid_vs_rejected() {
    let (sk, valid, rejected) = kem_fixture();
    check_n(
        "kem_decap, valid vs rejected ciphertext",
        n_decap(),
        &mut |c, i| {
            let ct = if c == 0 {
                &valid[i % 256]
            } else {
                &rejected[i % 256]
            };
            black_box(pr_crypto::kem_decap(&sk, ct)).ok();
        },
    );
}

/// ADR 0301 T3: one fixed valid ciphertext vs varying valid ciphertexts.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn kem_decap_fixed_vs_random_ciphertext() {
    let (sk, valid, _) = kem_fixture();
    let fixed = vec![valid[0]; valid.len()];
    check_n(
        "kem_decap, fixed vs random ciphertext",
        n_decap(),
        &mut |c, i| {
            let ct = if c == 0 {
                &fixed[i % 256]
            } else {
                &valid[i % 256]
            };
            black_box(pr_crypto::kem_decap(&sk, ct)).ok();
        },
    );
}

/// ADR 0301 "fixed vs random m": ML-KEM encapsulation with a fixed vs a
/// varying message (the secret of the encapsulation).
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn mlkem_encaps_fixed_vs_random_m() {
    let (ek, _) = hazmat::mlkem_keygen(&[9; 64]);
    let mut p = Prng::new(13);
    let ms: Vec<[u8; 32]> = (0..1024).map(|_| p.arr()).collect();
    let fixed = vec![ms[0]; ms.len()];
    check("ML-KEM encaps, fixed vs random m", &mut |c, i| {
        let m = if c == 0 {
            &fixed[i % 1024]
        } else {
            &ms[i % 1024]
        };
        black_box(hazmat::mlkem_encaps(&ek, m)).ok();
    });
}

/// ADR 0301 open item "fixed vs random z": decapsulation of an implicitly
/// rejected ciphertext with keys `d ‖ z` that share `d` (so `rho` and the
/// public matrix are the same) and differ only in the rejection secret `z`.
/// Production path (`mlkem_decaps_seed`).
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn mlkem_decaps_fixed_vs_random_z() {
    let d = [21u8; 32];
    let mut p = Prng::new(17);
    let with_z = |z: [u8; 32]| {
        let mut dz = [0u8; 64];
        dz[..32].copy_from_slice(&d);
        dz[32..].copy_from_slice(&z);
        dz
    };
    let one = with_z(p.arr());
    let fixed = vec![one; 256];
    let random: Vec<[u8; 64]> = (0..256).map(|_| with_z(p.arr())).collect();
    let (ek, _) = hazmat::mlkem_keygen(&one);
    let (mut ct, _) = hazmat::mlkem_encaps(&ek, &p.arr()).unwrap();
    ct[0] ^= 1;
    check(
        "ML-KEM decaps (rejected ct), fixed vs random z",
        &mut |c, i| {
            let dz = if c == 0 {
                &fixed[i % 256]
            } else {
                &random[i % 256]
            };
            black_box(hazmat::mlkem_decaps_seed(dz, &ct)).ok();
        },
    );
}
