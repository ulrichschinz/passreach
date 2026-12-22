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
//! four seeds show |t| > [`PER_SEED`]` = 3.0` **with the same sign**. A
//! systematic effect has the same sign on every seed and grows with √n; a
//! load spike hits one seed in one direction. There is no early exit, so an
//! effect near the threshold cannot pass by one lucky run: an effect whose
//! expected t per seed is 4.5 fails with probability ≈ 0.98, one at 3.0
//! with ≈ 0.31; pure Gaussian noise fails with ≈ 2·10⁻⁸ per statistic.
//!
//! **Harness (ADR 0545, correction of 2026-12-14).** Sign consistency and √n
//! growth separate load spikes from systematic effects, but not an effect of
//! the secret data from a bias of the harness itself: an earlier version
//! chose the class input with a branch (`if c == 0 { &fixed } else
//! { &random }`) inside the timed region, and the mispredictions of that
//! branch made class 0 about 0.2–0.5 ns slower on an Apple M4, systematic
//! and growing with √n. Therefore:
//! - the operation never sees the class: it gets the selected input
//!   (`FnMut(&T)`), so no test can branch on the class;
//! - [`Classes`] keeps both pools in one array and selects with one index
//!   computation, without a branch, **before** the timer starts; only the
//!   operation is timed;
//! - the operation reads every input at **one address**: the selected input
//!   is swapped into one buffer before the timer and back after it, the
//!   order of classes is drawn before the run, and all times go to one list
//!   (ADR 0545, correction of 2026-12-22). Before, each class had its own
//!   addresses, and on AMD EPYC 9V74 the distance between them alone made
//!   0.3 to 8 ns, also in the controls without a secret difference;
//! - [`harness_control`] runs the same selection code and the same rule on
//!   classes without a secret difference: two random pools, and the
//!   two more random pools in both slot orders (a data effect changes sign
//!   with the slot order, a harness bias does not). A crossing there fails
//!   the run: the harness is biased and the other results are void.
//!   [`run`] is monomorphised per input type, so in machine code the
//!   control shares its loop only with the other `SymmetricKey` tests; the
//!   other instances rely on having no class branch in the timed region
//!   (checked in the disassembly, ADR 0545).
//!
//! **Resolution.** A planted secret-dependent delay showed the detection
//! floor on a loaded Apple M4: about 4 ns per call is caught reliably at
//! n = 100 000, about 1 ns only at n = 400 000 (ADR 0545). A green run means
//! "nothing above that floor", not "constant time".
//! - [`null_control`] (same operation, same input) shows whether the
//!   machine is too noisy.
//!
//! **DIT.** Arm's Data-Independent Timing bit is off by default and is
//! never set by browsers, WASM engines or Rust's standard library, so the
//! gate measures with DIT off. On aarch64 with FEAT_DIT,
//! `PR_CRYPTO_TIMING_DIT=on` (`just crypto-timing-dit`) repeats every test
//! with DIT on as a control (helper crate `pr-test-dit`, ADR 0547). On a CPU
//! without FEAT_DIT that request **fails**: a control that was not measured
//! is never reported as a pass.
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
//! at about 0.7 ms per call, use half of it; the harness control, on the
//! fastest operation, four times as many).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_precision_loss,
    reason = "integration test: a failed check aborts the test; times are converted to f64 for statistics"
)]

mod common;

use std::hint::black_box;
use std::sync::atomic::{Ordering, fence};
use std::time::Instant;

use common::Prng;
use pr_crypto::hazmat;
use pr_crypto::{AeadSealed, KemPrivateKey, SymmetricKey, aead_open};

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

/// The DIT mode of this run: `Some` (DIT on until dropped) when
/// `PR_CRYPTO_TIMING_DIT=on`. A requested control that cannot be measured
/// fails the test instead of passing it.
fn dit_mode(name: &str) -> Option<Dit> {
    if !dit_requested() {
        return None;
    }
    let Some(dit) = Dit::on() else {
        panic!(
            "{name}: PR_CRYPTO_TIMING_DIT=on, but this CPU has no FEAT_DIT; \
             the DIT control was not measured (not a pass, ADR 0547)"
        );
    };
    Some(dit)
}

/// The inputs of both classes in one array, in random places: input `i` of
/// class `c` is `inputs[place[c * pool + i mod pool]]`.
struct Classes<T> {
    inputs: Vec<Option<T>>,
    place: Vec<usize>,
    pool: usize,
    /// The one address the measured operation reads from.
    slot: Option<T>,
}

impl<T> Classes<T> {
    fn new(class0: Vec<T>, class1: Vec<T>) -> Self {
        assert!(!class0.is_empty(), "empty class pool");
        assert_eq!(
            class0.len(),
            class1.len(),
            "both classes need pools of the same size"
        );
        let pool = class0.len();
        let inputs: Vec<_> = class0.into_iter().chain(class1).map(Some).collect();
        let place = (0..inputs.len()).collect();
        Self {
            inputs,
            place,
            pool,
            slot: None,
        }
    }

    /// Moves every input to a random place.
    fn shuffle(&mut self, p: &mut Prng) {
        // at[x]: which input lies at place x.
        let mut at = vec![0; self.place.len()];
        for (input, x) in self.place.iter().enumerate() {
            at[*x] = input;
        }
        for i in (1..at.len()).rev() {
            let j = p.below(i + 1);
            self.inputs.swap(i, j);
            at.swap(i, j);
        }
        for (x, input) in at.iter().enumerate() {
            self.place[*input] = x;
        }
    }

    /// Swaps the `i`-th input of `class` with the slot; the same call again
    /// swaps it back. One index computation, no branch on the class
    /// (ADR 0545, correction of 2026-12-14).
    fn swap(&mut self, class: usize, i: usize) {
        let x = self.place[class * self.pool + i % self.pool];
        std::mem::swap(&mut self.inputs[x], &mut self.slot);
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
    /// Difference of the class means: all times, and cropped at p99.
    raw_ns: f64,
    diff_ns: f64,
    /// Mean of both classes after cropping, in ns.
    mean_ns: f64,
}

/// One run: `op` is timed `n` times per class, always on the input
/// that [`Classes::swap`] put into the slot before the timer started.
fn run<T>(seed: u64, n: usize, classes: &mut Classes<T>, op: &mut dyn FnMut(&T)) -> Run {
    let mut p = Prng::new(seed);
    classes.shuffle(&mut p);
    // The order of the classes: n of each, shuffled.
    let mut order: Vec<bool> = (0..2 * n).map(|i| i % 2 == 1).collect();
    for i in (1..order.len()).rev() {
        order.swap(i, p.below(i + 1));
    }
    let mut time = |class: usize, i: usize| {
        classes.swap(class, i);
        // Nothing of the swap may still be under way when the timer starts.
        fence(Ordering::SeqCst);
        let x = black_box(classes.slot.as_ref().unwrap());
        let t0 = Instant::now();
        op(x);
        let dt = t0.elapsed().as_nanos() as f64;
        classes.swap(class, i);
        dt
    };
    // Warm-up.
    for i in 0..1000 {
        time(i % 2, i);
    }
    let mut all_times = vec![0.0; 2 * n];
    for (i, class) in order.iter().enumerate() {
        all_times[i] = time(usize::from(*class), i);
    }
    let mut times = [Vec::with_capacity(n), Vec::with_capacity(n)];
    for (dt, class) in all_times.iter().zip(&order) {
        times[usize::from(*class)].push(*dt);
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
        raw_ns: stats(&times[0]).0 - stats(&times[1]).0,
        t_p99: welch(&c0, &c1),
        diff_ns: m0 - m1,
        mean_ns: (m0 + m1) / 2.0,
    }
}

/// One run per seed.
fn runs<T>(n: usize, mut classes: Classes<T>, op: &mut dyn FnMut(&T)) -> Vec<Run> {
    SEEDS.iter().map(|s| run(*s, n, &mut classes, op)).collect()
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

fn dit_label(dit: bool) -> &'static str {
    if dit { "on" } else { "off" }
}

/// Measures all seeds and prints them; returns whether the rule found an
/// effect, and how large it is in ns: the mean difference of the statistic
/// that crossed, the larger one if both did.
fn measure_n<T>(
    name: &str,
    dit: bool,
    n: usize,
    classes: Classes<T>,
    op: &mut dyn FnMut(&T),
) -> (bool, f64) {
    let runs = runs(n, classes, op);
    let raw: Vec<f64> = runs.iter().map(|r| r.t_raw).collect();
    let p99: Vec<f64> = runs.iter().map(|r| r.t_p99).collect();
    let diff = runs.iter().map(|r| r.diff_ns).sum::<f64>() / runs.len() as f64;
    let mean = runs.iter().map(|r| r.mean_ns).sum::<f64>() / runs.len() as f64;
    let raw_diff = runs.iter().map(|r| r.raw_ns).sum::<f64>() / runs.len() as f64;
    let size = |crossed: bool, ns: f64| if crossed { ns.abs() } else { 0.0 };
    let effect = size(finding(&raw), raw_diff).max(size(finding(&p99), diff));
    let found = finding(&raw) || finding(&p99);
    println!(
        "{name} [DIT {}]: n = {n} per class x {} seeds; t_raw = {}; t_p99 = {}; \
         raw diff = {raw_diff:+.2}, \
         diff = {diff:+.2} ns of {mean:.0} ns; {}",
        dit_label(dit),
        SEEDS.len(),
        fmt(&raw),
        fmt(&p99),
        if found { "EFFECT" } else { "no effect" }
    );
    (found, effect)
}

/// Runs the test under the decision rule, with DIT off, or with DIT on when
/// `PR_CRYPTO_TIMING_DIT=on`.
fn check<T>(name: &str, classes: Classes<T>, op: &mut dyn FnMut(&T)) {
    check_n(name, n(), classes, op);
}

/// Floor of [`check_repeated_key`] in ns on AMD family 19h (Zen 3, Zen 4).
/// There a key that repeats and keys that change differ by 0.2 to 11 ns of
/// 3 400 ns, mostly with a sign that changes from process to process. The
/// cause is not known; `secret_flow.rs` shows that it is no branch and no
/// address in this path (ADR 0702).
const RESIDUAL_NS: f64 = 15.0;

/// Whether this is Linux on an AMD CPU of family 19h. Anything else, and
/// anything unreadable, gets no floor.
fn has_residual() -> bool {
    let info = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let field = |name: &str| {
        info.lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim() == name)
            .map(|(_, v)| v.trim())
    };
    field("vendor_id") == Some("AuthenticAMD") && field("cpu family") == Some("25")
}

/// [`check`] for a repeated key against changing ones: on the CPUs of
/// [`has_residual`] an effect counts only above [`RESIDUAL_NS`].
fn check_repeated_key(
    name: &str,
    classes: Classes<SymmetricKey>,
    op: &mut dyn FnMut(&SymmetricKey),
) {
    let dit = dit_mode(name);
    let floor = if has_residual() { RESIDUAL_NS } else { 0.0 };
    let (found, effect) = measure_n(name, dit.is_some(), n(), classes, op);
    if found && effect <= floor {
        println!(
            "{name}: accepted below {floor} ns on this CPU; needs `just crypto-secret-flow` (ADR 0702)"
        );
    }
    assert!(
        !found || effect > 0.0 && effect <= floor,
        "{name}: timing effect of {effect:.2} ns with DIT {} (ADR 0545 rule, floor {floor} ns)",
        dit_label(dit.is_some())
    );
}

/// [`check`] with `n` measurements per class and seed.
fn check_n<T>(name: &str, n: usize, classes: Classes<T>, op: &mut dyn FnMut(&T)) {
    let dit = dit_mode(name);
    let (found, _) = measure_n(name, dit.is_some(), n, classes, op);
    assert!(
        !found,
        "{name}: timing effect with DIT {} (ADR 0545 rule)",
        dit_label(dit.is_some())
    );
}

/// The hybrid decapsulation takes about 0.7 ms: those two tests use n / 2
/// per class and seed (4 × n / 2 = 2 n per class in total; about 5 minutes
/// each at the default n on an Apple M5).
fn n_decap() -> usize {
    n() / 2
}

/// A wrong-key fixture for `aead_open`: the key the box was sealed with
/// and the sealed box.
fn aead_fixture() -> (SymmetricKey, AeadSealed) {
    let key = SymmetricKey::from_bytes(&[7; 32]);
    let s = hazmat::aead_seal_with_nonce(&key, &[1; 24], b"aad", &[0; 64]).unwrap();
    (key, s)
}

/// Pool size of the `aead_open` tests and of the harness control. Tests
/// whose classes are two single values use pools of copies of this size,
/// so that every class reads the same memory pattern as in the harness
/// control. With one value per class at a fixed address,
/// `aead_commit_mismatch_position` showed a bias whose sign changed from
/// process to process (heap layout) and crossed once with DIT on (t_p99
/// +5.2 +5.1 +4.4 +2.4 on an Apple M4); with pools of copies it did not
/// (|t_p99| ≤ 1.5 in four runs).
const POOL: usize = 1024;

fn keys(bytes: &[[u8; 32]]) -> Vec<SymmetricKey> {
    bytes.iter().map(SymmetricKey::from_bytes).collect()
}

/// Null control: both classes are the same operation on the same input.
/// A crossing here means the machine is too noisy for the other results.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn null_control() {
    let (key, s) = aead_fixture();
    check(
        "null control (aead_open, same input)",
        Classes::new(vec![()], vec![()]),
        &mut |()| {
            black_box(aead_open(&key, b"aad", &s.commit, &s.nonce, &s.ct)).ok();
        },
    );
}

/// Harness control (ADR 0545, correction of 2026-12-14): the selection code
/// and the decision rule of every test, on classes without a secret
/// difference, on the fastest operation (wrong-key `aead_open`, where a
/// sub-nanosecond bias weighs most) with 4 n per class and seed.
///
/// - A: two pools of random wrong keys.
/// - B: two other random pools once in each slot order. Per seed,
///   (t(x, y) + t(y, x)) / √2 cancels any effect of the key values and keeps
///   any effect of the class slot; it is standard normal when the harness is
///   unbiased. Until 2026-12-22 one pool held copies of one key; on Zen 3
///   and Zen 4 the unexplained residual ([`RESIDUAL_NS`]) crossed there.
///
/// A crossing of A or B fails the run: the harness is biased and the
/// results of every timing test in the run are void.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn harness_control() {
    let name = "harness control";
    let dit = dit_mode(name);
    let on = dit.is_some();
    let n = 4 * n();
    let (_, s) = aead_fixture();
    let mut open = |k: &SymmetricKey| {
        black_box(aead_open(k, b"aad", &s.commit, &s.nonce, &s.ct)).ok();
    };
    let mut p = Prng::new(23);
    let pool_a: Vec<[u8; 32]> = (0..POOL).map(|_| p.arr()).collect();
    let pool_b: Vec<[u8; 32]> = (0..POOL).map(|_| p.arr()).collect();
    let pool_c: Vec<[u8; 32]> = (0..POOL).map(|_| p.arr()).collect();

    let (found_a, _) = measure_n(
        "harness control A, random pool vs random pool",
        on,
        n,
        Classes::new(keys(&pool_a), keys(&pool_b)),
        &mut open,
    );

    let fwd = runs(n, Classes::new(keys(&pool_c), keys(&pool_a)), &mut open);
    let rev = runs(n, Classes::new(keys(&pool_a), keys(&pool_c)), &mut open);
    let comb = |f: fn(&Run) -> f64, sign: f64| -> Vec<f64> {
        fwd.iter()
            .zip(&rev)
            .map(|(a, b)| (f(a) + sign * f(b)) / std::f64::consts::SQRT_2)
            .collect()
    };
    let (slot_raw, slot_p99) = (comb(|r| r.t_raw, 1.0), comb(|r| r.t_p99, 1.0));
    let (data_raw, data_p99) = (comb(|r| r.t_raw, -1.0), comb(|r| r.t_p99, -1.0));
    let slot_ns = fwd
        .iter()
        .zip(&rev)
        .map(|(a, b)| (a.diff_ns + b.diff_ns) / 2.0)
        .sum::<f64>()
        / SEEDS.len() as f64;
    let found_b = finding(&slot_raw) || finding(&slot_p99);
    println!(
        "harness control B, slot order (x, y) + (y, x) [DIT {}]: \
         n = {n} per class x {} seeds x 2 orders; slot t_raw = {}; slot t_p99 = {}; \
         slot diff = {slot_ns:+.2} ns; {} (for information, key effect: t_raw = {}; t_p99 = {})",
        dit_label(on),
        SEEDS.len(),
        fmt(&slot_raw),
        fmt(&slot_p99),
        if found_b { "BIASED" } else { "no bias" },
        fmt(&data_raw),
        fmt(&data_p99),
    );

    assert!(
        !found_a && !found_b,
        "harness control crossed with DIT {}: the timing harness is biased (class selection \
         or layout), so the results of every timing test in this run are void (ADR 0545)",
        dit_label(on)
    );
}

/// Sensitivity control: the harness must see a planted delay that depends
/// on the input (14 to 24 ns, a few black-boxed steps after the operation).
/// If it does not, a green run says nothing.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn planted_delay_is_found() {
    let name = "sensitivity control (planted delay)";
    let dit = dit_mode(name);
    let (key, s) = aead_fixture();
    let (found, _) = measure_n(
        name,
        dit.is_some(),
        n(),
        Classes::new(vec![60_u32; POOL], vec![0; POOL]),
        &mut |steps| {
            black_box(aead_open(&key, b"aad", &s.commit, &s.nonce, &s.ct)).ok();
            for i in 0..*steps {
                black_box(i);
            }
        },
    );
    assert!(found, "{name}: the harness missed it (ADR 0545)");
}

/// ADR 0305: rejection at the commitment does not depend on where the
/// commitment differs (constant-time comparison), i.e. on how close a
/// guessed key is.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn aead_commit_mismatch_position() {
    let (key, s) = aead_fixture();
    let mut first = s.commit;
    first[0] ^= 1;
    let mut last = s.commit;
    last[31] ^= 1;
    check(
        "aead_open, commit differs in byte 0 vs byte 31",
        Classes::new(vec![first; POOL], vec![last; POOL]),
        &mut |commit| {
            black_box(aead_open(&key, b"aad", commit, &s.nonce, &s.ct)).ok();
        },
    );
}

/// ADR 0305: wrong keys are rejected in the same time whatever the key.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn aead_wrong_key_fixed_vs_random() {
    let (_, s) = aead_fixture();
    let mut p = Prng::new(5);
    let one: [u8; 32] = p.arr();
    let random: Vec<[u8; 32]> = (0..POOL).map(|_| p.arr()).collect();
    check_repeated_key(
        "aead_open, wrong key fixed vs random",
        Classes::new(keys(&vec![one; POOL]), keys(&random)),
        &mut |k| {
            black_box(aead_open(k, b"aad", &s.commit, &s.nonce, &s.ct)).ok();
        },
    );
}

/// As above with a low-entropy wrong key (every byte 0x08): hardware that
/// shortcuts on special operand values would show here. An effect of about
/// 1 ns reported on an Apple M5 with DIT off was measured with the biased
/// harness and is unconfirmed (ADR 0545, correction of 2026-12-14); on an
/// Apple M4 the corrected harness shows none. Held to the full rule except on
/// the CPUs of [`has_residual`].
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn aead_wrong_key_constant_bytes_vs_random() {
    let (_, s) = aead_fixture();
    let mut p = Prng::new(6);
    let random: Vec<[u8; 32]> = (0..POOL).map(|_| p.arr()).collect();
    check_repeated_key(
        "aead_open, wrong key 0x08.. vs random",
        Classes::new(keys(&vec![[8; 32]; POOL]), keys(&random)),
        &mut |k| {
            black_box(aead_open(k, b"aad", &s.commit, &s.nonce, &s.ct)).ok();
        },
    );
}

/// The Poly1305 tag check after a matching commitment: tag wrong in its
/// first vs its last byte.
#[test]
#[ignore = "timing: run with `just crypto-timing`"]
fn aead_tag_mismatch_position() {
    let (key, s) = aead_fixture();
    // Arrays, not `Vec`s: a `Vec` in the slot would still point elsewhere.
    let ct: [u8; 80] = s.ct.as_slice().try_into().unwrap();
    let mut first = ct;
    first[64] ^= 1;
    let mut last = ct;
    last[79] ^= 1;
    check(
        "aead_open, tag differs in byte 0 vs byte 15",
        Classes::new(vec![first; POOL], vec![last; POOL]),
        &mut |ct| {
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
        Classes::new(valid, rejected),
        &mut |ct| {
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
        Classes::new(fixed, valid),
        &mut |ct| {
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
    check(
        "ML-KEM encaps, fixed vs random m",
        Classes::new(fixed, ms),
        &mut |m| {
            black_box(hazmat::mlkem_encaps(&ek, m)).ok();
        },
    );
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
        Classes::new(fixed, random),
        &mut |dz| {
            black_box(hazmat::mlkem_decaps_seed(dz, &ct)).ok();
        },
    );
}
