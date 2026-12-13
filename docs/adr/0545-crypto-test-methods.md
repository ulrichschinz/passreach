# 0545 — How pr-crypto is tested: vectors on three platforms, oracles, timing, fuzzing

- Status: accepted; corrected 2026-12-12 (C-01 fix round 1: timing finding, decision rule, DIT control, fuzz gate)
- Date: 2026-12-12
- Work package: C-01

## Context
The C-01 card asks for ACVP/Wycheproof per primitive, own vectors,
differential tests against the oracles (10 000 random cases), negative
tests, a timing test in CI and vectors identical on native, Node-WASM and
browser-WASM. ADRs 0301–0305 add gates per construction. Several of these
are slow in debug builds and noisy on shared machines.

## Decision
- **Vectors:** one harness (`crates/pr-crypto/kat`) embeds every file and
  hashes every computed value into a per-suite transcript; `just
  crypto-vectors` requires the native, Node, Chromium and Firefox reports to
  be byte-identical. Own KATs are produced by oracles that share no code
  with pr-crypto's construction and are regenerated and compared on every
  `just test`.
- **Differential and exhaustive negative tests** run with 10 000 cases each
  and every byte position in an optimised build (`just crypto-diff`); a
  debug build (`just test`, coverage) runs 300 cases and every 13th byte,
  because generic curve and lattice code is monomorphised into the
  unoptimised test crate.
- **Timing (dudect style):** classes differ only in secrets (ADR 0301: no
  fixed-vs-random key on libcrux's packed API; fixed vs random `z`, which
  leaves `rho` alone, is tested). "Fixed" inputs come from a pool of copies
  with the same size and layout as the "random" pool: in a first run a
  single fixed key against a 1024-key pool crossed at t_p99 ≈ −27 and
  replicated, an effect of the memory access pattern, which disappeared
  with equal pools **for a random fixed key** (same stack slot for both
  classes: |t_p99| ≤ 2.41 on four seeds at n = 400 000, critique round 1).
  Welch's t on raw times and on times cropped at the 99th percentile.
- **Correction (fix round 1): the low-entropy-key class shows a real
  effect.** The first version of this ADR said the 0x08 key showed nothing
  with equal pools. That was wrong. `aead_open` with a wrong key of 32 bytes
  0x08 against random wrong keys, Apple M5, Arm DIT off:
  - pool layout, n = 100 000: t_p99 −9.74, −5.75, −6.53, −0.39 (four seeds);
    n = 400 000: −14.65, −15.16, −14.94, −9.19 (grows with √n);
    same stack slot for both classes, n = 400 000: −4.90 … −9.87;
  - fix round 1, new rule, n = 100 000: t_p99 −7.85, −6.74, −9.29, −7.02,
    mean difference −1.30 ns of 1 033 ns;
  - with DIT on (`msr DIT, #1`): critique ≤ 1.87 on 8 seeds; fix round 1
    −2.33, −1.22, −3.39, +0.22, −0.27 ns: no effect.
  So about 1 ns of 1 050 ns, replicable, operand-dependent timing of the
  CPU's arithmetic (DIT removes it), not a branch or memory access in our
  code. Browsers and WASM engines never set DIT. The effect and its
  residual risk go to the threat model via SCR-07 item 7.
- **CPU-model dependent (critique round 2).** All numbers above are the
  builder's, on an Apple M5. On an Apple M4 under load from other jobs
  (about 1 650 ns per `aead_open`) the critic saw no effect: DIT off
  t_p99 +0.23 +0.28 −1.05 +1.51, mean difference +0.60 ns, and in an
  earlier run +1.21 +0.96 +0.86 +0.13 (+1.18 ns); DIT on −1.35 +0.09
  +0.58 −0.29. So the effect depends on the CPU model (or is hidden by the
  noise of a loaded M4); it is not confirmed on other hardware. The rule
  and the 4 ns bound below apply unchanged on every CPU.
- **Decision rule (replaces "re-run once, fail only if both cross").** The
  old rule let a real effect near the threshold pass about half the time
  (each run crossing with p ≈ 0.5 fails only with p ≈ 0.25). Now every test
  is measured on **k = 4 seeds** of n per class each, always (no early
  exit), and **fails if at least 3 of the 4 seeds show |t| > 3.0 with the
  same sign**, for `t_raw` or `t_p99`. Why this and not "re-run at 4 n and
  check √n growth": a real effect has the same sign on every seed and a
  load spike hits one seed in one direction, so sign consistency separates
  them, while a single 4 n re-run cannot tell a spike from an effect; and
  there is no first run that can pass by luck. Probabilities for one
  statistic with Gaussian t: an effect with expected t = 4.5 per seed fails
  with ≈ 0.98, one at 3.0 with ≈ 0.31; no effect fails with ≈ 2·10⁻⁸;
  one load spike alone never fails. Cost: 4 × n per class; the two hybrid
  decapsulation tests (≈ 0.7 ms per call) use n / 2 per seed, the whole
  run takes about 12 minutes at n = 100 000 on an Apple M5.
- **Known effect, bounded:** the 0x08-key test is held to a bound of
  4 ns on the mean difference with DIT off (≈ 3× the measured 1.3 ns, so
  it detects growth, e.g. a new dependency version with a larger
  operand-dependent path), and to the full rule with DIT on, measured in
  the same test whenever the CPU has FEAT_DIT.
- **DIT control (ADR 0547):** `just crypto-timing-dit` repeats every test
  with DIT on (aarch64 with FEAT_DIT; elsewhere the tests say "skipped").
  A test that crosses with DIT off and not with DIT on points to the CPU,
  one that crosses with both to the code.
- 100 000 measurements per class and seed in CI; `just crypto-timing`
  prints `uptime` before and after, so the load is on record.
- **Fuzzing:** seven cargo-fuzz targets on the dated nightly; 5 minutes
  each per merge (`just crypto-fuzz 300`), longer runs with `just
  fuzz-long`.

- **Fuzzing gate (fix round 1):** `crates/pr-crypto/fuzz/run.sh` fails
  when a target does not build, when `cargo fuzz list` does not name the
  seven expected targets, when any `cargo fuzz run` exits non-zero, or when
  a run has no "Done N runs" line with N > 0.

## Consequences
CI gets a `crypto` job of about an hour. A false positive now needs three
of four seeds beyond ±3 in one direction; the null control in the same run
shows whether the machine was too noisy.

## Open items
1. Timing in WASM (Node, Chromium, Firefox) is not measured; there DIT is
   never set, and timers are coarse, so a native measurement with DIT off
   is the closest proxy (ADR 0301 open item 5).
2. Timing of key generation (ADR 0301 open item 3) is not measured.
3. x86_64 is measured only on the shared ubuntu CI runner, which is weak
   evidence (noisy neighbours, no DOITM); the DIT control does not exist
   there.
4. CI timing on shared runners can only find large effects; the
   sub-nanosecond class above was found on a quiet local machine.
