# 0545 — How pr-crypto is tested: vectors on three platforms, oracles, timing, fuzzing

- Status: accepted; corrected 2026-12-12 (C-01 fix round 1: timing finding, decision rule, DIT control, fuzz gate); amended 2026-12-14 (harness bias in the timing tests, harness control; the 0x08 "known effect" is unconfirmed; detection floor, M5 procedure, residual slot bias; see "Amendment 2026-12-14")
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

## Amendment 2026-12-14: the timing harness was biased
- **Finding.** On an Apple M4, `aead_wrong_key_fixed_vs_random`,
  `aead_wrong_key_constant_bytes_vs_random` and
  `aead_commit_mismatch_position` crossed intermittently, with DIT off
  **and** on. The cause was the harness, not `pr-crypto`: the timed
  closure chose the class input with a branch (`if c == 0 { &fixed } else
  { &random }`) inside the timed region. The class order is random, so the
  branch mispredicts, and when the two pools differ this cost class 0
  about 0.2–0.5 ns. The bias had the same sign on every seed, grew with
  √n and showed with DIT on and off, which is exactly the signature this
  ADR took for a real effect. The slower class followed the class slot,
  not the data (swapping the pools between the slots kept slot 0 slower);
  two random pools showed nothing in the investigation (but see the
  planted demonstration below); selecting from one array by index
  (`inputs[c · pool + i mod pool]`, no branch) removed it: 38 of 38 runs
  green at load 4–5, |t| < 2.6 at n = 400 000 with DIT on and off, and no
  0x08 effect on the M4 above the detection floor below (about 4 ns per
  call at n = 100 000, about 1 ns at n = 400 000).
- **Detection floor (measured, critique round 1 of the follow-up).** A
  planted, reverted secret-dependent delay inside the timed `aead_open`
  (an extra spin loop when the commitment's byte 0 differs; Apple M4, load
  4–5, about 1 280 ns per call) gives the gate's resolution:
  - about 4 ns per call (planted k = 16; 4.2–4.4 ns DIT off, about 9 ns DIT
    on) is caught reliably at the gate's n = 100 000: 6 of 6 runs red;
  - about 0.5–1.3 ns per call (k = 4) **passes** the rule at n = 100 000
    (t_p99 +7.84 +6.08 +1.31 +1.17 and +9.36 +2.54 +2.52 +6.29 with DIT
    off, +3.36 +2.86 +2.01 +0.92 and +3.20 +1.53 +1.24 +5.68 with DIT on)
    and is caught at n = 400 000 (0.8 ns DIT off, 1.0 ns DIT on, one run
    each); about 0.3–0.6 ns (k = 2) is caught at n = 400 000 in one of two
    runs; about 0.1–0.2 ns (k = 1) is not caught.
  So a green gate (n = 100 000) means "no effect above about 4 ns per call
  on this CPU at this load", and n = 400 000 resolves about 1 ns. Every
  negative result in this ADR is read with that floor; on a quiet machine
  the floor is lower, under load higher.
- **What the decision rule can and cannot separate.** Sign consistency
  over seeds and growth with √n separate load spikes from systematic
  effects. They do **not** separate an effect of the secret data from a
  systematic bias of the harness (class selection, memory layout of the
  pools): both are systematic. The earlier text above ("a real effect has
  the same sign on every seed") is corrected accordingly. Telling the two
  apart rests first on the structure of the harness (the operation cannot
  see the class, the selection has no branch and runs before the timer;
  checked in the disassembly, see below) and only second on the harness
  control below, which is a sensitivity check for one instance of the
  harness code: a crossing proves a bias, a pass does not prove the harness
  unbiased (its measured sensitivity is below). The null control (same
  operation, same input, class ignored) cannot see a bias in the class
  selection.
- **Harness, corrected** (`crates/pr-crypto/tests/timing.rs`): the timed
  operation never sees the class; it gets the selected input
  (`FnMut(&T)`), so no test can branch on the class. Both pools live in
  one array and the input is selected with one index computation, without
  a branch, **before** the timer starts; only the operation is timed. This
  applies to every test (all `aead_*`, `kem_*` and `mlkem_*` tests).
- **Same memory pattern as the control.** The two position tests
  (`aead_commit_mismatch_position`, `aead_tag_mismatch_position`) read one
  value per class at a fixed address. In the verification runs the commit
  test showed a bias whose sign changed from process to process (heap
  layout) and crossed once with DIT on (t_p99 +5.2 +5.1 +4.4 +2.4,
  +0.35 ns); four more runs of that layout stayed below the rule with
  mostly negative t. With 1024 copies per class, the pool shape the
  harness control runs, four runs with DIT on gave |t_p99| ≤ 1.5. Every
  `aead_open` test now uses pools of 1024.
- **Harness control** (`harness_control`, part of every run, with DIT on
  in `just crypto-timing-dit`): the same selection code and the same
  decision rule on classes without a secret difference, on the fastest
  operation (wrong-key `aead_open`) with 4 n per class and seed:
  (A) two random wrong-key pools; (B) the fixed-vs-random wrong-key pools
  in both slot orders, combined per seed as
  (t(fixed, random) + t(random, fixed)) / √2, which cancels any effect of
  the key values and keeps any effect of the class slot. (B) exists
  because the investigation saw the branch bias only with two different
  pools. A crossing of A or B **fails the run** with the message that the
  harness is biased; all results of that run are void.
- **What the harness control can vouch for.** Two planted, reverted
  changes measured its sensitivity on the loaded Apple M4, at the default
  n = 100 000 (control 4 n = 400 000 per class and seed), each run once
  with DIT on and once with DIT off, three times (6 runs per variant):
  - v4, the current control code over a harness with two separate pools
    and the branchy selection inside the timed region: the control crossed
    in **1 of 6 runs** (DIT on, A t_p99 +3.61 +3.90 +2.26 +3.60); in the
    other five, A and B stayed below the rule, several with one sign on
    all four seeds (for example B −1.59 −1.26 −0.88 −1.08 with DIT off).
  - v5, the old harness restored with the control written in the same old
    shape: the control crossed in **1 of 6 runs** (DIT on, B slot t_p99
    −5.38 −0.29 −3.74 −3.12); in the other five, t_p99 was mostly
    negative (a signed bias) but below the 3-of-4 rule. Its sign differed
    from that of the test closure (control negative, the wrong-key test
    positive).

  So a control of this power catches a bias of the old size in about one
  run in six (2 of 12 runs over both variants), and a pass says little.
  The bias belongs to each piece of generated code, not to the idea
  "branch on the class": a control can vouch only for the code it runs.
  The **primary safeguard** is therefore structural: the corrected harness
  has **one** selection path in the source, shared by every test and outside
  the timed region, and the operation cannot see the class. In machine
  code that path is not one: `run<T>` is monomorphised per input type, so
  the control (wrong-key `aead_open`, `T = SymmetricKey`) shares its
  generated code only with the other `SymmetricKey` tests
  (`aead_wrong_key_fixed_vs_random`,
  `aead_wrong_key_constant_bytes_vs_random`). The instances for the commit
  (`[u8; 32]`), tag (`Vec<u8>`), null (`()`), KEM (`[u8; 1665]`) and
  ML-KEM `z` (`[u8; 64]`) tests are separate code, and in the tag, null and
  `z` instances the operation is inlined or devirtualised into the loop (no
  indirect call between the two `Instant::now` calls). Those instances
  rely on the structural guarantee instead: the critique checked their
  disassembly and found no class-dependent branch in any timed region. A
  change to `run`, to the selection or to an operation's inlining needs
  that check again; a test that times its own selection code is not
  covered by the control and must not be written. The harness control is
  thus a sensitivity check for the `SymmetricKey` instance only, and a
  weak one (above); its pass is necessary for a valid run, not sufficient
  for an unbiased harness.
- **How to repeat the disassembly check** (manual, Apple silicon, no
  recipe): build with `cargo test --release -p pr-crypto --all-features
  --locked --test timing --no-run`, which prints the test executable's
  path, and disassemble it with `otool -tV <path>`. The release binary has
  no symbols, so find `Instant::now` as the small function that calls the
  `_clock_gettime` stub, then every `bl` to it: the timed regions are the
  pairs of such calls a few instructions apart, shortly after the xorshift
  of the PRNG (`eor … lsr #12`, `lsl #25`, `lsr #27`); on 2026-12-14 there
  were six, one per `run<T>` instance, and the other calls belong to the
  test framework. For each pair check (a) before the first call: the
  class bit from the PRNG (`tst w.., #0x1`) feeds only a `csel` (class 0
  offset or the pool size), followed by the `i % pool` arithmetic
  (`udiv`/`msub`, or `bfxil` when the pool size is a constant power of
  two), an `add` and the bounds check to the panic path (the null
  instance has no selection at all), with no conditional
  branch (`b.cond`, `cbz`/`cbnz`, `tbz`/`tbnz`) on the class between the
  `csel` and the call; the `csel` plus `b.eq` loop just before it is the
  skip of a full class, outside the timed region; (b) between the two
  calls: an indirect call (`blr`) or a direct `bl` to the operation, or
  the inlined operation, with no load or branch that depends on the class.
- **The 0x08 "known effect" is unconfirmed.** The M5 numbers in the
  correction of fix round 1 above (about 1 ns, 0x08 faster with DIT off)
  were measured with the same branchy harness. The direction (class 0
  faster) differs from the M4 bias (class 0 slower), so the M5 result may
  still be real, but it cannot be separated from harness bias without a
  re-measurement on an M5 with the corrected harness and a passing harness
  control; no M5 is available to this work. Until then it is not a known
  effect: the 0x08 test is held to the full rule with DIT off and on, and
  the 4 ns bound is withdrawn. The "known effect, bounded" bullet above is
  superseded.
- **The gate does not decide the M5 question.** The reported effect (about
  1 ns of 1 050 ns) is at the gate's resolution (detection floor above:
  about 4 ns reliably at n = 100 000), so a green `just crypto-timing` on an
  M5 neither confirms nor rules it out, and a red one is not proof either.
  The decision needs a dedicated M5 re-measurement: n ≥ 400 000 per class
  and seed, DIT off and DIT on (`just crypto-timing 400000` and `just
  crypto-timing-dit 400000`), and only from runs whose harness control
  passes in the same DIT mode.
- **Procedure when the 0x08 test goes red (on an M5 or elsewhere).**
  Without the old bound the reference M5 may turn `just crypto-timing`,
  and so `just ci`, red. Then:
  1. keep the log (`uptime`, all t values) and check that the harness
     control and the null control passed in that run; if the harness
     control crossed, the run is void (harness bias), and if only the null
     control is near the rule, re-run on a quieter machine;
  2. re-measure as above (n ≥ 400 000, DIT off and on, passing harness
     control), twice;
  3. if the 0x08 class crosses with the same sign in both re-measurements
     with DIT off and not with DIT on, the effect is confirmed: restore a
     documented bound for that test with DIT off (an amendment here with
     the measured mean difference and the bound, as in fix round 1), keep
     the full rule with DIT on, and change SCR-07 item 7 and ADR 0301 open
     item 6 to "confirmed on the M5";
  4. if it crosses with DIT on as well, treat it as an effect of the code
     (or of the harness) and investigate before any bound;
  5. if the re-measurements do not cross, record the red run as load or
     harness noise in this ADR and leave the test on the full rule.
- **Skips never pass (load hygiene decided).** `PR_CRYPTO_TIMING_DIT=on`
  on a CPU without FEAT_DIT now fails each test instead of printing
  "skipped" and passing. No load-threshold skip is added: a skip that is
  not a pass would have to fail, which on shared runners and on the
  integrator's machine would turn load into red runs without better
  evidence; the decision rule, the null control and the harness control
  already handle noise, and `just crypto-timing` keeps `uptime` on record.

## Consequences
CI gets a `crypto` job of about an hour. A false positive now needs three
of four seeds beyond ±3 in one direction; the null control in the same run
shows whether the machine was too noisy, and the harness control
(amendment 2026-12-14) catches a gross harness bias in the `SymmetricKey`
instance (a pass does not prove the harness unbiased; the structural
guarantee and the disassembly check are the primary safeguard); a crossing
of the harness control fails the run. A green run says only that no effect
above the detection floor (about 4 ns per call at n = 100 000 on a loaded
Apple M4) was seen.

## Open items
1. Timing in WASM (Node, Chromium, Firefox) is not measured; there DIT is
   never set, and timers are coarse, so a native measurement with DIT off
   is the closest proxy (ADR 0301 open item 5).
2. Timing of key generation (ADR 0301 open item 3) is not measured.
3. x86_64 is measured only on the shared ubuntu CI runner, which is weak
   evidence (noisy neighbours, no DOITM); the DIT control does not exist
   there.
4. CI timing on shared runners can only find large effects; the
   sub-nanosecond class above was reported (now unconfirmed) on a quiet
   local machine, and even a loaded local M4 resolves only about 4 ns per
   call at n = 100 000 (detection floor, amendment 2026-12-14).
5. **Residual slot bias in the corrected harness (added 2026-12-14).** The
   corrected harness is not shown to be unbiased, only to stay below the
   rule. In a DIT-on run of the follow-up critique the harness control gave
   A t_p99 −1.90 −4.60 −1.93 −1.88 and B slot t_p99 −2.27 −2.40 −3.69
   −2.32 at 4 n = 400 000: all eight negative, a mean difference of about
   −0.08 to −0.11 ns (class 0 faster); a DIT-off run of the builder showed
   slot t_p99 −2.84 −2.52 −2.75 −0.19. Without a bias these would scatter
   around 0 with both signs. At the tests' n (100 000) such a bias is about
   t ≈ −1.3 and harmless, but it keeps the control (4 n) close to false
   reds and blocks raising the control's power or the tests' n. Cause not
   known; hypothesis: the class-1 half of the shared pool array
   (`Classes::inputs`, class 1 after class 0) sits at higher addresses and
   so on other pages, TLB entries or cache sets than class 0 (the
   `SymmetricKey` entries hold their key bytes inline, so this is the
   array itself; only the tag test's `Vec<u8>` entries have separate heap
   buffers, class 0's allocated before class 1's); a
   second candidate is the per-class `times` vector written after each
   measurement. To check: put class 1 first in memory while keeping the
   class labels, or interleave the two classes' entries.
   **Closed 2026-12-22**, see the correction below.

## Correction 2026-12-22: one address for both classes
The timing step failed on GitHub in 4 of 9 runs of the same pr-crypto code. Ten
runners at once showed the pattern: all four with an AMD EPYC 9V74 failed,
one of the six others did, there in the null control. Open item 5 had the
cause: each class had its own addresses for the inputs and for the list of
times. Now the selected input is swapped into one buffer before the timer
(with a memory fence), the inputs lie in random places that change with every
seed, the order of the classes is drawn before the run, and all times go to
one list. The decision rule is unchanged. Old and new harness one after the
other on the same 16 runners, two rounds each: tag and commitment tests,
harness control A and null control crossed 15 times with the old harness and
never with the new one. `planted_delay_is_found` is new: the harness has to
find a planted delay of 14 to 24 ns.

Left over on AMD Zen 3 (EPYC 7763) and Zen 4 (9V74) only: a repeated key
against changing keys, 0.2 to 11 ns of 3 400 ns, in `aead_open` with a sign
changing from process to process; random against random keys never crossed
(96 runs). The cause is not known. ADR 0702 shows that it is no branch and no
address in the code, sets a floor for these two tests on these CPUs and names
what that gives up.

Harness control B compares two random pools since this correction, no longer
copies of one key with random keys: on Zen 3 and Zen 4 the residual crossed
there. This makes B weaker: the amendment of 2026-12-14 chose copies against
random because an earlier bias showed only between two different pools, and
its measured sensitivity (2 of 12 runs) belongs to the old B. The run numbers
are in ADR 0702.
