# F-03a (K-01) — results: `ml-kem` vs `libcrux-ml-kem` for ML-KEM-1024

Decision: see `docs/adr/0301-ml-kem-primary-implementation.md`.
Raw outputs of the runs reported here: `results/`.

## Setup

| | |
|---|---|
| Date | 2026-12-11 |
| Machine | Apple M5, 10 cores, macOS (Darwin 27.2). **Shared**: other agents were compiling at the same time; load average 4–22 during the runs (logged in each timing file). |
| Toolchain | rustc / cargo 1.100.1, targets `aarch64-apple-darwin` and `wasm32-unknown-unknown`; Node v26.12.1 (arm64) |
| Crates | `ml-kem` =0.3.7 (features `alloc`, `hazmat`, `zeroize`; `hazmat` only for deterministic encapsulation in KATs) · `libcrux-ml-kem` =0.0.13 (`default-features = false`, feature `mlkem1024`). Both are the newest on crates.io on 2026-12-11. |
| Profiles | `release`: opt-level 3, fat LTO, 1 codegen unit. `wasm-size`: as release with opt-level "z", panic=abort, strip. |
| Vectors | NIST ACVP-Server (keyGen, encapDecap, ML-KEM-1024 groups) and C2SP Wycheproof (4 ML-KEM-1024 files); provenance and SHA-256 in `vectors/README.md`, checksums verified before the run (`shasum -a 256 -c SHA256SUMS`: all OK). |

Implementations measured: `ml-kem`; `libcrux-ml-kem` through its default
entry points (runtime dispatch: NEON on aarch64, portable code on wasm32);
`libcrux-ml-kem (portable)`, the portable code pinned on native, i.e. the code
that runs in WASM; and `libcrux-ml-kem (port., unpacked)`, libcrux's "unpacked"
key API, used only to explain the T2 result below.

## 1. Build and known-answer tests

Both crates build for native and `wasm32-unknown-unknown` (the WASM module has
no imports). Per crate and platform, 660 ML-KEM-1024 cases:

| Suite | Cases | ml-kem native | libcrux native (dispatch / portable / unpacked) | ml-kem wasm32 | libcrux wasm32 |
|---|---:|---|---|---|---|
| ACVP keyGen | 25 | 25 pass | 25 / 25 / 25 pass | 25 pass | 25 pass |
| ACVP encapDecap (encaps AFT, decaps VAL, both key checks) | 55 | 55 pass | 55 / 55 / 55 pass | 55 pass | 55 pass |
| Wycheproof `mlkem_1024_test` | 202 | 202 pass | 202 / 202 / 202 pass | 202 pass | 202 pass |
| Wycheproof `mlkem_1024_encaps_test` | 269 | 269 pass | 269 / 269 / 269 pass | 269 pass | 269 pass |
| Wycheproof `mlkem_1024_keygen_seed_test` | 100 | 100 pass | 100 / 100 / 100 pass | 100 pass | 100 pass |
| Wycheproof `mlkem_1024_semi_expanded_decaps_test` | 9 | 9 pass | 9 / 9 / 9 pass | 9 pass | 9 pass |
| **Total** | **660** | **660 / 0 fail** | **660 / 0 fail each** | **660 / 0 fail** | **660 / 0 fail** |

"Pass" for invalid cases means the input was rejected (wrong length, unreduced
encapsulation key, failed hash check).

**Differential cross-check** (`cross_check`, 10 000 pseudo-random cases each;
per case: identical ek and expanded dk from the same seed, identical ciphertext
and secret from the same `m`, each decapsulates the other's ciphertext with a
seed-derived and an expanded-key handle, identical implicit-rejection output
for a one-bit-flipped ciphertext):

| Pair | Platform | Mismatches |
|---|---|---:|
| ml-kem vs libcrux (NEON dispatch) | native | 0 / 10 000 |
| ml-kem vs libcrux (portable) | native | 0 / 10 000 |
| ml-kem vs libcrux | wasm32 (Node 26) | 0 / 10 000 |

## 2. Seed format (08 §2: private key = 64-byte seed `d ‖ z`)

Both crates accept the 64-byte FIPS 203 seed `d ‖ z` and produce the same keys
from it (test `seed_format_*` checks the order via the position of `z` in the
expanded key, and that 0/32/63/65/96-byte seeds are rejected).

| | `ml-kem` 0.3.7 | `libcrux-ml-kem` 0.0.13 |
|---|---|---|
| Key from 64-byte seed | yes, `DecapsulationKey::from_seed` | yes, `generate_key_pair([u8; 64])` (the "randomness" argument is exactly `d ‖ z`) |
| Seed recoverable from the key object | yes, `to_seed()` returns the 64 bytes | no; the private key is the 3168-byte expanded key. The caller keeps the seed and re-derives (one keygen, see §4) |
| Expanded-key (3168 B) import | deprecated, still available | yes; we add `validate_private_key_only` (hash check) ourselves |
| Encapsulation key check | inside `EncapsulationKey::new_from_slice` | **not** inside `encapsulate`; caller must call `validate_public_key` (our adapter does) |

## 3. Timing test (dudect-style, decapsulation)

`src/bin/timing.rs`: Welch's t-test between two input classes, 10^6
measurements per implementation and test, classes in random order, all
implementations interleaved in chunks of 5 000 so that machine noise hits them
alike; `max|t|` is the largest |t| over the raw data and six upper-tail crops
(p50 … p99.9), as in dudect. Threshold for evidence of a leak: |t| > 4.5.

Tests: **T0** null control (both classes identical, so any |t| is harness or
machine noise); **T1** valid vs rejected ciphertext; **T2** fixed vs random key
(note: the public matrix seed rho differs too); **T2z** fixed vs random
implicit-rejection secret z (same d, same invalid ciphertext); **T3** fixed vs
random valid ciphertext under a fixed key.

`max|t|`, run 1 (seed 1) / run 2 (seed 2):

| Test | ml-kem | libcrux (NEON) | libcrux portable | libcrux portable unpacked |
|---|---|---|---|---|
| T0 control | 2.71 / 1.65 | 1.31 / 1.35 | 2.84 / 1.14 | 1.55 / 0.47 |
| T1 valid vs rejected | 1.55 / 2.51 | 1.12 / 2.20 | 1.46 / 0.65 | 1.86 / 1.24 |
| T2 fixed vs random key | 2.59 / 3.05 | **1159.83 / 805.69** | **740.88 / 675.14** | 1.50 / 0.83 |
| T2z fixed vs random z | 1.13 / 1.54 | 1.39 / 2.03 | 1.61 / 1.82 | 1.68 / 2.00 |
| T3 fixed vs random ct | 1.74 / 2.17 | 1.57 / 0.81 | 1.81 / 2.47 | 1.56 / 1.38 |
| Max over secret-dependent tests (T1, T2z, T3) | 1.74 / 2.51 | 1.57 / 2.20 | 1.81 / 2.47 | 1.86 / 2.00 |

Median decapsulation time in T0: ml-kem 11.5 / 16.5 µs, libcrux 16.8 / 23.5 µs
(run 2 ran at load average 11–22 against 5–11 in run 1, hence ~40 % slower).

Reading:

- **Noise floor.** The null control reaches |t| = 2.84, and between the two
  runs the same cell moves by up to 1.9 (ml-kem T1 1.55 → 2.51, libcrux T1 1.12
  → 2.20). Every difference between the two crates on T0, T1, T2z and T3 is
  smaller than that spread.
- **No evidence of a secret-dependent leak in either crate** on this machine:
  all secret-dependent tests stay below 4.5 in both runs, for both crates.
- **T2, libcrux default and portable API: |t| in the hundreds, random keys
  ~5.4–6.8 µs slower.** The unpacked variant of the same portable code shows no
  difference (1.50 / 0.83). The packed API re-samples the public matrix A from
  rho (rejection sampling on public data) on every decapsulation; the unpacked
  API and `ml-kem` (which caches A in the key object) do not. The dependence is
  on the public part of the key, which FIPS 203 permits, not on a secret. It is
  still a measurable key-dependent timing difference, and it is the only
  result above the threshold.
- **Verdict under the rule:** the timing test does **not** separate the two
  crates. Both pass the secret-dependent tests, and their differences lie
  inside the noise floor of a shared, loaded machine. This counts as
  inconclusive for choosing between them; the decision falls to the
  tie-breakers (ADR 0301).
- Not covered: timing in WASM (Node's `performance.now()` is too coarse for
  this), x86_64/AVX2, and other compilers and CPUs. The December `ml-kem`
  fixes (Cortex-M3, RV32I) show that leaks can depend on the target.

Earlier runs by the previous agent (before the harness gained the null control
and random allocation order; not in `results/`) showed the same pattern: T2
for libcrux 600–1500, everything else below 4.5 except ml-kem T2/T2z once
at 8.1 / 5.9. That harness had no control and is superseded; the two runs
above use the fixed harness.

## 4. Speed

Microseconds per operation, best of several rounds, run 1 / run 2. Machine
under load (see above): read differences under ~30 % as noise. Run 2 of the
native benchmark had at least one disturbed series (libcrux decaps 24.6 → 53.2).

**Native, aarch64 (`src/bin/bench.rs`, 5000 iterations × 9 rounds, best):**

| Operation | ml-kem | libcrux (NEON) | libcrux portable | libcrux portable unpacked |
|---|---|---|---|---|
| keygen (seed → ek, dk) | 40.6 / 41.7 | 28.7 / 27.3 | 43.6 / 75.4 | 44.6 / 44.7 |
| encaps (incl. ek check) | 37.0 / 33.1 | 23.0 / 22.4 | 41.3 / 41.5 | 44.4 / 44.4 |
| decaps (prepared key) | 16.7 / 18.5 | 24.6 / 53.2 | 42.2 / 46.6 | 26.2 / 28.4 |
| seed → key → decaps | 55.1 / 53.9 | 61.4 / 134.6 | 99.1 / 98.2 | 72.4 / 68.5 |

**wasm32, Node v26.12.1 (`wasm/run.mjs bench`, 2000 iterations, best of 5):**

| Operation | ml-kem | libcrux (portable in WASM) |
|---|---|---|
| keygen (seed → ek, dk) | 87.5 / 93.7 | 65.0 / 61.6 |
| encaps (incl. ek check) | 99.7 / 97.0 | 70.3 / 61.9 |
| decaps (prepared key) | 63.0 / 62.8 | 82.8 / 73.6 |
| seed → key → decaps | 157.0 / 155.7 | 149.7 / 145.3 |

libcrux is faster at keygen and encapsulation, `ml-kem` at decapsulation with a
prepared key (cached matrix). For PassReach all values are far below a
millisecond; speed is irrelevant to the decision.

## 5. WASM size

`cargo build --lib --target wasm32-unknown-unknown --no-default-features
--features <set>`, separate target directories. The spike's export layer
(`src/wasm.rs`) is in every build; with no feature it compiles to an almost
empty module because nothing reaches the allocator.

| Feature set | `wasm-size` (opt z) raw | gzip -9 | `release` (opt 3) raw | gzip -9 |
|---|---:|---:|---:|---:|
| none (baseline) | 197 | 168 | 483 | 372 |
| `rustcrypto` only | 60 683 | 22 007 | 64 757 | 22 776 |
| `libcrux` only | 125 019 | 32 798 | 240 315 | 68 285 |
| both | 167 344 | 46 344 | 286 950 | 82 355 |

Contribution of each crate (bytes):

| | opt z, raw | opt z, gzip | opt 3, raw | opt 3, gzip |
|---|---:|---:|---:|---:|
| ml-kem alone (minus baseline; includes allocator and slice glue) | 60 486 | 21 839 | 64 274 | 22 404 |
| libcrux alone (minus baseline; includes allocator and slice glue) | 124 822 | 32 630 | 239 832 | 67 913 |
| ml-kem added to a libcrux build | 42 325 | 13 546 | 46 635 | 14 070 |
| libcrux added to an ml-kem build | 106 661 | 24 337 | 222 193 | 59 579 |

`ml-kem` is about half the size of `libcrux-ml-kem` at opt-level z and a
quarter at opt-level 3. Not measured: `wasm-opt` (binaryen is not installed and
installing it was out of scope) and libcrux's `simd128` feature.

## 6. Other properties (from the crate sources in the cargo registry)

| | `ml-kem` 0.3.7 | `libcrux-ml-kem` 0.0.13 |
|---|---|---|
| `#![no_std]` | yes | yes |
| `unsafe` | none in the crate | `#![deny(unsafe_code)]` with local exceptions for SIMD dispatch and intrinsics (≈105 occurrences, mostly AVX2) |
| Dependencies on wasm32 (this feature set) | RustCrypto stack: `sha3`, `shake`, `keccak`, `module-lattice`, `hybrid-array`, `kem`, `rand_core`, `zeroize`, `ctutils`, `cmov`, … (17 crates incl. `ml-kem`) | `libcrux-sha3`, `-intrinsics`, `-platform`, `-secrets`, `-traits`, `rand`, `rand_core`, `libc` (9 crates incl. `libcrux-ml-kem`) |
| Zeroisation | with feature `zeroize` | private key types implement `Drop` with zeroisation |
| Audit / verification | README: "never been independently audited" | formally verified with hax/F* (panic freedom, functional correctness, secret independence at source level); README: binaries not verified side-channel resistant; pre-release (< 0.1) |

## Reproduce

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cd spikes/f03a
(cd vectors && shasum -a 256 -c SHA256SUMS)

# KATs, seed-format tests, cross-check (native)
cargo test --release --locked -- --nocapture --test-threads=1

# KATs and cross-check in WASM
cargo build --release --locked --target wasm32-unknown-unknown --lib
node wasm/run.mjs kat cross

# Timing test, twice (each run ~18 min on an M5)
cargo build --release --locked --bins
./target/release/timing --n 1000000 --seed 1
./target/release/timing --n 1000000 --seed 2

# Speed
./target/release/bench
F03A_BENCH_ITERS=2000 node wasm/run.mjs bench

# WASM size per feature set
for prof in release wasm-size; do
  for feat in "" rustcrypto libcrux rustcrypto,libcrux; do
    td=target/size-${feat:-none}
    cargo build -q --locked --profile $prof --target wasm32-unknown-unknown --lib \
      --no-default-features --features "$feat" --target-dir "$td"
    w=$td/wasm32-unknown-unknown/$prof/f03a.wasm
    echo "$prof ${feat:-none} raw=$(wc -c < $w) gzip9=$(gzip -9c $w | wc -c)"
  done
done
```
