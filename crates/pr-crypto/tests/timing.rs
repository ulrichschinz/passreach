// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Timing tests, dudect style (C-01 "Timing-Test in CI"; ADR 0301, 0305,
//! method in ADR 0545).
//!
//! Each test measures one operation for two input classes that differ only
//! in **secret** data, interleaved in random order, and computes Welch's t
//! on the raw times (`t_raw`) and on the times cropped at the 99th
//! percentile of both classes (`t_p99`). |t| > 4.5 counts as a crossing. A
//! crossing is re-measured once with a fresh seed, and the test fails only
//! if the second run crosses as well: isolated crossings were seen on
//! every implementation and on the null control in F-03a (ADR 0301), a
//! replicated one is a finding.
//!
//! Classes follow ADR 0301: no fixed-vs-random *key* test on libcrux's
//! packed API (it re-samples the public matrix from `rho` on every
//! decapsulation, which is public and would always cross).
//!
//! "Fixed vs random" classes read their input from pools of the same size
//! and layout (the fixed class from a pool of copies), so that the two
//! classes differ only in the values, not in the memory access pattern; a
//! single fixed buffer against a pool crosses on cache effects alone.
//!
//! The tests are `#[ignore]`: they need an optimised build and a quiet,
//! single-threaded run. `just crypto-timing` runs them with
//! `--release --test-threads=1`; `PR_CRYPTO_TIMING_N` sets the measurements
//! per class (default 100 000).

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

const THRESHOLD: f64 = 4.5;

fn n() -> usize {
    std::env::var("PR_CRYPTO_TIMING_N")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000)
}

/// Welch's t of two samples.
fn welch(a: &[f64], b: &[f64]) -> f64 {
    let stats = |v: &[f64]| {
        let n = v.len() as f64;
        let mean = v.iter().sum::<f64>() / n;
        let var = v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
        (mean, var, n)
    };
    let (ma, va, na) = stats(a);
    let (mb, vb, nb) = stats(b);
    (ma - mb) / (va / na + vb / nb).sqrt()
}

/// `(t_raw, t_p99)` of one run: `op(class, i)` is timed `n` times per class.
fn run(seed: u64, n: usize, op: &mut dyn FnMut(usize, usize)) -> (f64, f64) {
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
    let t_p99 = welch(&crop(&times[0]), &crop(&times[1]));
    (t_raw, t_p99)
}

/// Runs, re-runs once on a crossing, and fails only on a replicated crossing.
fn check(name: &str, op: &mut dyn FnMut(usize, usize)) {
    let n = n();
    let crossed = |(a, b): (f64, f64)| a.abs() > THRESHOLD || b.abs() > THRESHOLD;
    let first = run(0x7131, n, op);
    println!(
        "{name}: n = {n} per class, t_raw = {:.2}, t_p99 = {:.2}",
        first.0, first.1
    );
    if !crossed(first) {
        return;
    }
    let second = run(0x9e37_79b9, n, op);
    println!(
        "{name}: re-run, t_raw = {:.2}, t_p99 = {:.2}",
        second.0, second.1
    );
    assert!(
        !crossed(second),
        "{name}: replicated crossing of |t| > {THRESHOLD}"
    );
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
/// shortcuts on special operand values would show here.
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
    check("aead_open, wrong key 0x08.. vs random", &mut |c, i| {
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
    check("kem_decap, valid vs rejected ciphertext", &mut |c, i| {
        let ct = if c == 0 {
            &valid[i % 256]
        } else {
            &rejected[i % 256]
        };
        black_box(pr_crypto::kem_decap(&sk, ct)).ok();
    });
}

/// ADR 0301 T3: one fixed valid ciphertext vs varying valid ciphertexts.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn kem_decap_fixed_vs_random_ciphertext() {
    let (sk, valid, _) = kem_fixture();
    let fixed = vec![valid[0]; valid.len()];
    check("kem_decap, fixed vs random ciphertext", &mut |c, i| {
        let ct = if c == 0 {
            &fixed[i % 256]
        } else {
            &valid[i % 256]
        };
        black_box(pr_crypto::kem_decap(&sk, ct)).ok();
    });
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
