# F-03a (K-01) — results: `ml-kem` vs `libcrux-ml-kem` for ML-KEM-1024

Decision: see `docs/adr/0301-ml-kem-primary-implementation.md`.
Raw outputs of the runs reported here: `results/`.

## Setup

| | |
|---|---|
| Dates | 2026-12-11 (first round, machine shared with compiling agents, load average 4–22) and 2026-12-12 (fix round, quiet machine, load average 1.7–3.3). Every timing file logs the load. |
| Machine | Apple M5, 10 cores, macOS (Darwin 27.2) |
| Toolchain | rustc / cargo 1.100.1, targets `aarch64-apple-darwin` and `wasm32-unknown-unknown`; Node v26.12.1 (arm64); `wasm-opt` version 134 (already present on the machine in the fix round) |
| Crates | `ml-kem` =0.3.7 (features `alloc`, `hazmat`, `zeroize`; `hazmat` only for deterministic encapsulation in KATs) · `libcrux-ml-kem` =0.0.13 (`default-features = false`, feature `mlkem1024`), packaged from libcrux commit `764247886d3f` (per its `.cargo_vcs_info.json`). Both are the newest on crates.io on 2026-12-11. |
| Profiles | `release`: opt-level 3, fat LTO, 1 codegen unit. `wasm-size`: as release with opt-level "z", panic=abort, strip. |
| Vectors | NIST ACVP-Server (keyGen, encapDecap, ML-KEM-1024 groups) and C2SP Wycheproof (4 ML-KEM-1024 files); provenance and SHA-256 in `vectors/README.md`, checksums verified (`shasum -a 256 -c SHA256SUMS`: all OK). |

Implementations measured:
- `ml-kem`.
- `libcrux-ml-kem` through its default entry points, which use runtime dispatch: NEON on aarch64, portable code on wasm32.
- `libcrux-ml-kem (portable)`: the portable code pinned on native, i.e. the code that runs in WASM.
- `libcrux-ml-kem (port., unpacked)`: libcrux's "unpacked" key API, used only to explain the T2 result.

**Portable-only native build.** `LIBCRUX_DISABLE_SIMD128=1` is read by the
build scripts of `libcrux-ml-kem`, `libcrux-sha3` and `libcrux-intrinsics`. It
stops them from setting `feature="simd128"`, so the NEON instantiations are
not compiled. I checked this on the `bench` binary with `ci/check-no-neon.sh`,
which counts *demangled* symbols (`nm -C`) matching
`neon|simd128|simd::arm64|uint64x2`. Raw v0-mangled names contain
`instantiations4neon`, so matching `instantiations::neon` on them always
passes. Output: `results/neon-gate.txt`.

| Build | Matching demangled symbols | Gate |
|---|---:|---|
| default (positive control) | 8 (e.g. `libcrux_ml_kem::ind_cca::instantiations::neon::decapsulate`, `libcrux_sha3::generic_keccak::simd128::keccak2`) | control OK |
| `LIBCRUX_DISABLE_SIMD128=1` in the shell | 0 | exit 0 |
| `[env] LIBCRUX_DISABLE_SIMD128 = "1"` in `.cargo/config.toml` (`ci/env-config/`), nothing in the shell | 0 | exit 0 |
| default build passed as "portable-only" (negative test) | 8 | exit 1, as intended |

So `[env]` in `.cargo/config.toml` does reach libcrux's build scripts.

In that build, the default libcrux entry points run the portable code.

## 1. Build and known-answer tests

Both crates build for native and `wasm32-unknown-unknown` (the WASM module has
no imports). Each run covers 660 ML-KEM-1024 cases per implementation. All
runs were repeated in the fix round with the same result:

| Suite | Cases | ml-kem native | libcrux native, default build (NEON / portable / unpacked) | libcrux native, `LIBCRUX_DISABLE_SIMD128=1` (default entry / portable / unpacked) | ml-kem wasm32 | libcrux wasm32 |
|---|---:|---|---|---|---|---|
| ACVP keyGen | 25 | 25 | 25 / 25 / 25 | 25 / 25 / 25 | 25 | 25 |
| ACVP encapDecap (encaps AFT, decaps VAL, both key checks) | 55 | 55 | 55 / 55 / 55 | 55 / 55 / 55 | 55 | 55 |
| Wycheproof `mlkem_1024_test` | 202 | 202 | 202 each | 202 each | 202 | 202 |
| Wycheproof `mlkem_1024_encaps_test` | 269 | 269 | 269 each | 269 each | 269 | 269 |
| Wycheproof `mlkem_1024_keygen_seed_test` | 100 | 100 | 100 each | 100 each | 100 | 100 |
| Wycheproof `mlkem_1024_semi_expanded_decaps_test` | 9 | 9 | 9 each | 9 each | 9 | 9 |
| **Total passed / failed** | **660** | **660 / 0** | **660 / 0 each** | **660 / 0 each** | **660 / 0** | **660 / 0** |

"Pass" for invalid cases means the input was rejected. The spike only checks
that *some* error is returned. `pr-crypto` must assert the specific error kind
per case (wrong length vs failed key check), so that a length bug cannot hide
behind a key-check rejection.

**Differential cross-check.** `cross_check` runs 10 000 pseudo-random cases per
row. Per case it checks:
- ek and expanded dk are identical when derived from the same seed;
- ciphertext and secret are identical when encapsulating the same `m`;
- each implementation decapsulates the other's ciphertext with a seed-derived handle and with an expanded-key handle;
- the implicit-rejection output is identical for a ciphertext with one flipped bit.

| Pair | Build | Mismatches |
|---|---|---:|
| ml-kem vs libcrux (NEON dispatch) | native default | 0 / 10 000 |
| ml-kem vs libcrux (portable) | native default | 0 / 10 000 |
| ml-kem vs libcrux (default entry = portable) | native, `LIBCRUX_DISABLE_SIMD128=1` | 0 / 10 000 |
| ml-kem vs libcrux (portable) | native, `LIBCRUX_DISABLE_SIMD128=1` | 0 / 10 000 |
| ml-kem vs libcrux | wasm32 (Node 26) | 0 / 10 000 |

## 2. Seed format

Both crates accept the 64-byte FIPS 203 seed `d ‖ z` and derive the same keys
from it. The `seed_format_*` tests check the order via the position of `z` in
the expanded key, and check that 0-, 32-, 63-, 65- and 96-byte seeds are
rejected.

| | `ml-kem` 0.3.7 | `libcrux-ml-kem` 0.0.13 |
|---|---|---|
| Key from 64-byte `d ‖ z` | yes, `DecapsulationKey::from_seed` | yes, `generate_key_pair([u8; 64])` (the "randomness" argument is exactly `d ‖ z`) |
| Seed recoverable from the key object | yes, `to_seed()` | no; the private key is the 3168-byte expanded key |
| Expanded-key (3168 B) import | deprecated, still available | yes; the caller adds `validate_private_key_only` (hash check) |
| Encapsulation key check | inside `EncapsulationKey::new_from_slice` | **not** inside `encapsulate`; caller must call `validate_public_key` |

For PassReach the stored form is neither of these. ADR 0303 makes `DK_kem` and
`IK_kem` MLKEM1024-P384 keys stored as one **32-byte hybrid seed**.
`SHAKE256(seed, 112)` yields `d ‖ z` (64 B) and the P-384 scalar (48 B). The
64 bytes are derived at use, passed to `generate_key_pair`, and zeroised. It
therefore does not matter that libcrux cannot return the seed.

## 3. Timing tests (dudect-style)

`src/bin/timing.rs` (decapsulation) and `src/bin/encaptiming.rs`
(encapsulation) work as follows:
- Welch's t-test between two input classes, 10^6 measurements per implementation and test.
- Classes are drawn in random order, and the two classes' pool entries are allocated in random order.
- Implementations are interleaved in chunks of 5 000.
- `max|t|` is the largest |t| over the raw data and six upper-tail crops (p50 … p99.9), as in dudect.
- The clock is `std::time::Instant`, which ticks every 41.67 ns on this machine.
- The usual threshold for evidence of a leak is |t| > 4.5.

**Operations covered:**
- *Decapsulation:*
  - **T0** null control: both classes identical.
  - **T1** valid vs rejected ciphertext.
  - **T2** fixed vs random key; rho differs too.
  - **T2z** fixed vs random implicit-rejection secret z: same d, same invalid ciphertext.
  - **T3** fixed vs random valid ciphertext under a fixed key.
- *Encapsulation:* fixed vs random `m` under one fixed, already validated ek. The ek check runs outside the timed region.
- *Not covered:*
  - **Key generation.** A meaningful test needs fixed rho with random secret (s, e, z). With the seed API, rho = G(d) changes whenever d does, so only z can vary while rho stays fixed. That needs an internal API that neither crate exposes. This is an open caveat.
  - Key validation, which only processes public data.
  - WASM, x86_64, and Android ABIs.

### 3.1 Decapsulation, loaded machine (runs 1 and 2, all five tests)

`max|t|`, run 1 (seed 1) / run 2 (seed 2):

| Test | ml-kem | libcrux (NEON) | libcrux portable | libcrux portable unpacked |
|---|---|---|---|---|
| T0 control | 2.71 / 1.65 | 1.31 / 1.35 | 2.84 / 1.14 | 1.55 / 0.47 |
| T1 valid vs rejected | 1.55 / 2.51 | 1.12 / 2.20 | 1.46 / 0.65 | 1.86 / 1.24 |
| T2 fixed vs random key | 2.59 / 3.05 | **1159.83 / 805.69** | **740.88 / 675.14** | 1.50 / 0.83 |
| T2z fixed vs random z | 1.13 / 1.54 | 1.39 / 2.03 | 1.61 / 1.82 | 1.68 / 2.00 |
| T3 fixed vs random ct | 1.74 / 2.17 | 1.57 / 0.81 | 1.81 / 2.47 | 1.56 / 1.38 |

Smallest detectable mean shift: 4.5 × the standard error at the p99 crop,
with the standard error derived from d/t in the logs. It is 13–22 ns for
ml-kem, 20–30 ns for libcrux NEON, 29–45 ns for unpacked and 49–79 ns for
portable. That is about 0.1–0.3 % of the operation time.

### 3.2 Decapsulation, quiet machine (run 3 all tests, runs 4–5 T0/T1/T3)

On the quiet machine the median decapsulation time is 8.0 µs for ml-kem,
12.0 µs for NEON, 21.1 µs for portable and 11.4 µs for unpacked. The
smallest detectable shift at the p99 crop drops to about **1.5–3 ns**
(standard error 0.36–0.71 ns). That is below one clock tick; the test still
resolves it because noise spreads the samples across ticks.

`t_p99` ; `max|t|` for seeds 3 / 4 / 5 (T2 and T2z: seed 3 only):

| Test | ml-kem | libcrux (NEON) | libcrux portable | libcrux unpacked |
|---|---|---|---|---|
| T0 control | −1.89;5.41 / +3.39;4.36 / +2.48;**7.20** | +1.39;1.69 / −1.03;2.39 / −3.02;4.48 | −1.12;2.47 / −1.94;1.94 / +0.48;1.12 | −1.30;2.03 / −1.10;2.52 / +2.04;2.51 |
| T1 valid vs rejected | **−18.21;18.21** / −1.00;**13.37** / +0.58;2.18 | −0.39;1.16 / **−4.62;4.62** / +0.06;1.91 | **−4.61;7.69** / −2.98;3.43 / +0.17;1.33 | −2.33;2.33 / **−4.67;4.67** / −1.34;1.34 |
| T2 fixed vs random key | −0.14;2.10 | **−2279.73** | **−2245.05** | −0.92;1.44 |
| T2z fixed vs random z | −1.50;2.11 | −2.57;2.98 | −0.93;1.38 | −1.66;1.66 |
| T3 fixed vs random ct | +0.72;**7.63** / +2.07;**9.98** / −0.30;**7.65** | +0.39;1.75 / −0.14;1.61 / −1.46;2.02 | +0.19;3.06 / +1.26;1.88 / +0.57;2.11 | +0.22;3.03 / −3.83;3.83 / −0.23;3.07 |

### 3.3 Encapsulation (fixed vs random m), quiet machine

| | median | run 1: t_p99 ; max\|t\| | run 2: t_p99 ; max\|t\| | smallest detectable shift (p99) |
|---|---:|---|---|---:|
| ml-kem | 4.8 µs | −0.31 ; 1.45 | −0.31 ; 1.08 | 0.5 ns |
| libcrux (NEON) | 10.7–11.0 µs | −1.10 ; 1.10 | −0.21 ; 2.13 | 1.3–1.4 ns |
| libcrux portable | 17.5–18.1 µs | +0.69 ; 1.44 | +1.21 ; 1.62 | 2.4–2.6 ns |

No evidence of an `m`-dependent difference in any implementation. The security
critique's independent measurement at n = 2·10^5 agrees: max|t| 0.79/1.49
(ml-kem), 1.21/1.59 (NEON), 0.85/1.21 (portable).

### 3.4 Reading

- **Loaded machine:** every secret-dependent test is below 4.5 for every implementation. The detectable shift (13–80 ns) is coarse.
- **Quiet machine:** the test is about ten times more sensitive, and the crop statistic is no longer calibrated.
  - The null control exceeds 4.5 for ml-kem in 2 of 3 runs (5.41 and 7.20). Both exceedances are at the p50/p75 crops.
  - ml-kem's distribution is only a few 41.67 ns ticks wide (median 191–194 ticks). A crop that cuts through a heavily populated tick turns sub-nanosecond differences in tick frequencies into large |t|.
  - ml-kem's T3 values of 7.6–10.0 sit at the same crops and are of the same kind. The robust statistics `t_raw` and `t_p99` for T3 stay below 2.1.
- **T1 (valid vs rejected) is the test that comes nearest a real signal.**
  - ml-kem, seed 3: `t_raw` −7.97, `t_p99` −18.21; rejected ciphertexts were 8.1 ns (0.1 %) slower.
  - libcrux NEON (seed 4), libcrux portable (seed 3) and libcrux unpacked (seed 4) reach `t_p99` −4.6 to −4.7, with shifts of 1.5–2.4 ns.
  - None of these repeats under another seed: ml-kem's T1 is −1.00 and +0.58 for seeds 4 and 5.
  - The class pools are allocated once per run, so a memory-layout effect specific to one seed is the likely cause. This is not proven.
  - Both crates select the result in constant time at the source level: `ml-kem` uses `ct_select` over `ct_eq` from `ctutils`.
- **T2, libcrux packed API:** |t| is in the hundreds to thousands in all three runs, with random keys 3.4–6.8 µs slower. The unpacked variant of the same code shows nothing. The packed API re-samples the public matrix A from rho on every decapsulation, so the timing depends on the **public** key only. FIPS 203 permits this; no secret leaks.
- **Verdict:** the timing tests do **not** rank the two crates.
  - No secret-dependent difference replicates across seeds for either crate.
  - Each crate shows isolated threshold crossings, and so does the null control.
  - Read at face value, the quiet runs look worse for ml-kem (T1 seed 3), which would favour libcrux and give the same decision as the tie-breaker.
  - The round-2 critique reran seed 3 twice and seeds 6–11. All had max|t| ≤ 2.92, so the seed-3 crossing is a run artefact.
  - Open item, and a precondition for any fallback-A ADR before `ml-kem` ships: a T1 run with more seeds, pools re-allocated per chunk, a cycle counter, and Apple's DIT bit enabled.
- **CI guidance:** the `pr-crypto` CI timing test must not use plain fixed-vs-random-key (T2) with libcrux's packed API. That test flags the public rho re-sampling forever and would train people to ignore red runs. Use classes that keep rho fixed and vary only secrets (T1, T2z, T3), or run key-class tests on the unpacked API. Gate on `t_raw` and `t_p99`, not on the low crops of a coarse clock.

## 4. Speed

Microseconds per operation, best of several rounds, run 1 / run 2.

**Quiet machine (2026-12-12)**

Native aarch64, `bench`, 5000 iterations × 9 rounds:

| Operation | ml-kem | libcrux NEON (default build) | libcrux portable-only (`LIBCRUX_DISABLE_SIMD128=1`) | libcrux portable unpacked |
|---|---|---|---|---|
| keygen (seed → ek, dk) | 18.5 / 18.7 | 13.6 / 13.7 | 20.5 / 20.8 | 20.7 / 20.8 |
| encaps (incl. ek check) | 15.9 / 16.1 | 11.0 / 11.1 | 18.8 / 19.0 | 19.0 / 19.1 |
| decaps (prepared key) | 7.8 / 7.9 | 11.6 / 11.8 | 20.6 / 20.8 | 11.5 / 11.3 |
| seed → key → decaps | 25.5 / 25.9 | 29.1 / 29.5 | 45.2 / 45.6 | 31.7 / 31.8 |

The portable-only build is 1.5× (keygen), 1.7× (encaps) and 1.8× (decaps)
slower than NEON, and 2.7× slower than ml-kem at decapsulation. Every
operation stays below 50 µs.

wasm32, Node v26.12.1, 2000 iterations, best of 5:

| Operation | ml-kem | libcrux (portable in WASM) |
|---|---|---|
| keygen | 47.8 / 47.7 | 31.0 / 30.9 |
| encaps (incl. ek check) | 48.4 / 48.5 | 31.6 / 31.6 |
| decaps (prepared key) | 30.7 / 30.6 | 37.2 / 37.2 |
| seed → key → decaps | 77.4 / 77.0 | 72.8 / 72.7 |

**Loaded machine (2026-12-11), for reference.** These were about 2× slower
and noisy; one native series in run 2 was disturbed.

| Operation | ml-kem native | libcrux NEON native | libcrux portable native | ml-kem wasm32 | libcrux wasm32 |
|---|---|---|---|---|---|
| keygen | 40.6 / 41.7 | 28.7 / 27.3 | 43.6 / 75.4 | 87.5 / 93.7 | 65.0 / 61.6 |
| encaps | 37.0 / 33.1 | 23.0 / 22.4 | 41.3 / 41.5 | 99.7 / 97.0 | 70.3 / 61.9 |
| decaps | 16.7 / 18.5 | 24.6 / 53.2 | 42.2 / 46.6 | 63.0 / 62.8 | 82.8 / 73.6 |

## 5. WASM size

The modules are built with `cargo build --lib --target wasm32-unknown-unknown
--no-default-features --features <set>`, each in its own target directory,
then run through `wasm-opt -Oz` (binaryen 134). The spike's export layer
(`src/wasm.rs`) is in every build. With no feature it compiles to an almost
empty module, because nothing reaches the allocator. Sizes in bytes:

| Feature set | opt-z raw | opt-z + `wasm-opt -Oz` | its gzip -9 | opt-3 raw | opt-3 + `wasm-opt -Oz` |
|---|---:|---:|---:|---:|---:|
| none (baseline) | 197 | 189 | 176 | 483 | 420 |
| `rustcrypto` only | 60 683 | **49 915** | 21 670 | 64 757 | 49 392 |
| `libcrux` only | 125 019 | **103 673** | 30 760 | 240 315 | 224 594 |
| both | 167 344 | **139 692** | 44 937 | 286 950 | 263 549 |

Each crate's contribution at opt-z + `wasm-opt -Oz`, in bytes:
- ml-kem alone, minus the baseline: 49 726 (21 494 gzip).
- libcrux alone, minus the baseline: 103 484 (30 584 gzip).
- ml-kem added on top of libcrux: 36 019.
- libcrux added on top of ml-kem: 89 777.

The single-crate figures include the allocator and the slice glue. The
critique's numbers (49 915, 103 673 and 139 692 B) agree exactly. libcrux's
`simd128` feature for WASM was not measured.

## 6. Other properties

| | `ml-kem` 0.3.7 | `libcrux-ml-kem` 0.0.13 |
|---|---|---|
| `#![no_std]` | yes | yes |
| `unsafe` | none in the crate itself; dependency `cmov` (constant-time select) uses inline assembly | `#![deny(unsafe_code)]` with local exceptions for SIMD dispatch and intrinsics (≈105 occurrences, mostly AVX2) |
| Dependencies on wasm32 | RustCrypto stack: `sha3`, `shake`, `keccak`, `module-lattice`, `hybrid-array`, `kem`, `rand_core`, `zeroize`, `ctutils`, `cmov`, … (17 crates incl. `ml-kem`) | `libcrux-sha3`, `-intrinsics`, `-platform`, `-secrets`, `-traits`, `rand`, `rand_core`, `libc` (9 crates incl. `libcrux-ml-kem`) |
| Zeroisation | with feature `zeroize` | private key types implement `Drop` with zeroisation |
| Audit | README: "never been independently audited" | no independent audit |
| Verification | none | **partial**, see below |
| Release churn | three security releases 0.3.5–0.3.7 on 2026-12-08 (timing fixes for Cortex-M3 and RV32I), after 0.3.3 on 2026-10-17 | pre-release (< 0.1), API churn, repository moved to `celabshq/libcrux` |

**Scope of libcrux's verification.** Per `proofs/verification_status.md`,
re-read by the round-2 security critique at commit `764247886d3f` (the commit
the pinned crate was packaged from):
- **Portable backend fully proven:** arithmetic 13/13, ntt 10/10, serialize 22/22, compress 6/6, sampling 1/1.
- **Generic code:** `ind_cca` 27/27 panic-free and 26/27 correct, `hash_functions` 49/49, `constant_time_ops` 7/7, `polynomial` 35/35 and 34/35, `mlkem*` 134/134 and 128/134.
- **Gaps in the generic code:** `ind_cpa` 0/21, `sampling` 0/5, `matrix` 0/5 correct, `serialize` 2/20 correct, `ntt` 4/8, `invert_ntt` 4/6.
- **NEON backend:** 0 of 39 for arithmetic, ntt, compress and serialize; sampling 1/1.
- **Secret independence:** this is a best-effort, type-level check behind the opt-in `check-secret-independence` feature, not an F* proof.
- **Advisories:** RUSTSEC-2025-0133, RUSTSEC-2026-0212, RUSTSEC-2026-0074/0207 and RUSTSEC-2026-0625 all affected unverified code on aarch64. The locked versions are patched.

## Reproduce

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cd spikes/f03a
(cd vectors && shasum -a 256 -c SHA256SUMS)

# KATs, seed-format tests, cross-check (native, default build)
cargo test --release --locked -- --nocapture --test-threads=1
# The same with libcrux restricted to portable code (no NEON)
LIBCRUX_DISABLE_SIMD128=1 cargo test --release --locked --target-dir target/nosimd -- --nocapture --test-threads=1
# Confirm the flag: no NEON instantiations in the binary
cargo build --release --locked --bins
LIBCRUX_DISABLE_SIMD128=1 cargo build --release --locked --bins --target-dir target/nosimd
ci/check-no-neon.sh target/nosimd/release/bench target/release/bench   # control 8, portable 0
# The same via [env] in .cargo/config.toml instead of the shell variable
(cd ci/env-config && cargo build --release --locked --bins --manifest-path ../../Cargo.toml --target-dir ../../target/envcfg)
ci/check-no-neon.sh target/envcfg/release/bench target/release/bench

# KATs and cross-check in WASM
cargo build --release --locked --target wasm32-unknown-unknown --lib
node wasm/run.mjs kat cross

# Decapsulation timing (a full run took ~18 min on the loaded machine, less when quiet)
./target/release/timing --n 1000000 --seed 1        # seeds 1, 2, 3: all tests
./target/release/timing --n 1000000 --seed 4 --tests t0,t1,t3   # seeds 4, 5
# Encapsulation timing
./target/release/encaptiming --n 1000000 --seed 1   # seeds 1, 2

# Speed
./target/release/bench
./target/nosimd/release/bench
F03A_BENCH_ITERS=2000 node wasm/run.mjs bench

# WASM size per feature set
for prof in release wasm-size; do
  for feat in "" rustcrypto libcrux rustcrypto,libcrux; do
    td=target/size-${feat:-none}
    cargo build -q --locked --profile $prof --target wasm32-unknown-unknown --lib \
      --no-default-features --features "$feat" --target-dir "$td"
    w=$td/wasm32-unknown-unknown/$prof/f03a.wasm
    wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-mutable-globals \
      --enable-nontrapping-float-to-int "$w" -o /tmp/opt.wasm
    echo "$prof ${feat:-none} raw=$(wc -c < $w) oz=$(wc -c < /tmp/opt.wasm) oz_gz=$(gzip -9c /tmp/opt.wasm | wc -c)"
  done
done
```
