# ADR 0301 — Primary ML-KEM-1024 implementation (spike F-03a, K-01)

- Status: accepted by the owner 2026-12-28. The 🔐 security critique round 1 found no blockers and five majors, all fixed. Round 2 found no blockers and no majors; its minors are fixed in this revision.
- Date: 2026-12-11, revised 2026-12-12
- Spike: `spikes/f03a/`. Numbers are in `spikes/f03a/RESULTS.md`, raw logs in `spikes/f03a/results/`.
- Related: `03` (crypto table, hybrid KEM row, K-01), `08` §2 (`seal_to`, key formats), `08` §7.1 (pairing), ADR 0303 / F-03c (`seal_to` construction), `research/05-pq.md`

## Context

`pr-crypto` needs ML-KEM-1024 (FIPS 203) on native targets and in
`wasm32-unknown-unknown`. In PassReach, ML-KEM is used only as the PQ half of
the hybrid KEM MLKEM1024-P384 (ADR 0303). That covers `seal_to` and pairing
(`08` §7.1, which uses the hybrid KEM directly with `DK_kem`); there is no
bare ML-KEM-1024 anywhere. Two pure-Rust candidates exist:

- **`ml-kem` 0.3.7 (RustCrypto).**
  - Pure Rust and `no_std`. The crate itself contains no `unsafe`; its dependency `cmov` uses inline assembly for constant-time selection.
  - Never independently audited and not verified.
  - Four timing-side-channel fixes since October 2026: 0.3.3 on 2026-10-17, then three releases (0.3.5–0.3.7) on 2026-12-08.
- **`libcrux-ml-kem` 0.0.13 (now `celabshq/libcrux`), packaged from commit `764247886d3f`.**
  - Portable code plus NEON and AVX2 paths, `no_std`, pre-release (< 0.1). No independent audit.
  - Its verification is **partial**. Per `proofs/verification_status.md`, re-read by the round-2 critique at commit `764247886d3f`:
    - **Portable backend fully proven:** arithmetic 13/13, ntt 10/10, serialize 22/22, compress 6/6, sampling 1/1.
    - **Generic code largely proven:** `ind_cca` 27/27 panic-free and 26/27 correct, `hash_functions` 49/49, `constant_time_ops` 7/7, `polynomial` 35/35 and 34/35, `mlkem*` 134/134 and 128/134.
    - **Gaps in the generic code:** `ind_cpa` 0/21, `sampling` 0/5, `matrix` 0/5 correct, `serialize` 2/20 correct, `ntt` 4/8, `invert_ntt` 4/6.
    - **NEON backend:** 0 of 39 for arithmetic, ntt, compress and serialize; sampling 1/1.
  - "Secret independence" is a best-effort, type-level check behind the opt-in `check-secret-independence` feature, not an F* proof.
  - RUSTSEC-2025-0133, RUSTSEC-2026-0212, RUSTSEC-2026-0074/0207 and RUSTSEC-2026-0625 hit unverified code on aarch64. The locked versions are patched.
  - Kobeissi (ePrint 2026/192) found three bugs in its ML-KEM spec/proof code.

The rule from `05` §4:

1. Both must build for native and wasm32 and pass the ACVP and Wycheproof
   vectors.
2. The primary is the one with the better result in a dudect-style timing
   test with 10^6 measurements; the other becomes the test oracle.
3. If machine noise makes the timing inconclusive, decide by audit or
   verification status, then maintenance, then `no_std`/WASM fitness, then
   code size, in that order.

## Results (summary; details in RESULTS.md)

| Criterion | `ml-kem` 0.3.7 | `libcrux-ml-kem` 0.0.13 |
|---|---|---|
| Builds native (aarch64) and wasm32 | yes | yes; also native with `LIBCRUX_DISABLE_SIMD128=1` |
| ACVP + Wycheproof, 660 ML-KEM-1024 cases | 660/660 native, 660/660 wasm32 | 660/660 native (NEON, portable, unpacked; also in the portable-only build), 660/660 wasm32 |
| Cross-check, 10 000 cases per pair | 0 mismatches in all 5 pairings (native default, native portable-only, wasm32) | same |
| Decapsulation timing, loaded machine (2 runs, 5 tests) | all secret-dependent tests below 4.5 | all secret-dependent tests below 4.5; T2 in the hundreds (public rho) |
| Decapsulation timing, quiet machine (3 runs) | isolated crossings, including the null control; T1 seed 3 at t_p99 −18 (8 ns), not replicated | isolated crossings at t_p99 ≈ −4.6 (1.5–2.4 ns), not replicated; T2 in the thousands (public rho) |
| Encapsulation timing, fixed vs random m (2 runs) | max\|t\| 1.45 / 1.08 | NEON 1.10 / 2.13, portable 1.44 / 1.62 |
| Speed native, quiet: keygen / encaps / decaps (µs) | 18.5 / 15.9 / 7.8 | NEON 13.6 / 11.0 / 11.6; portable-only 20.5 / 18.8 / 20.6 |
| Speed wasm32, Node 26, quiet (µs) | 47.8 / 48.4 / 30.7 | 31.0 / 31.6 / 37.2 |
| WASM contribution, opt-z + `wasm-opt -Oz` (gzip) | 49.7 KB (21.5 KB) | 103.5 KB (30.6 KB) |
| Audit / verification | none / none | none / partial, see Context |

## Decision

**`libcrux-ml-kem` =0.0.13 becomes the primary ML-KEM-1024 implementation.
`ml-kem` =0.3.7 becomes the test oracle.**
**On native targets, libcrux is built with only its portable backend
(`LIBCRUX_DISABLE_SIMD128=1`).**

How the rule gets there:

1. **Both crates pass the gate.** Both build for both targets and pass all
   660 vectors, also with the NEON backend disabled. 0 mismatches in
   5 × 10 000 differential cases.
2. **Timing is inconclusive: the timing test does not rank the two
   crates.**
   - On the loaded machine, no secret-dependent test crosses 4.5 for either crate.
   - On the quiet machine the test resolves about 2 ns, and every implementation shows isolated crossings, as does the null control. None of them replicates across seeds.
   - The largest crossing is ml-kem's T1 in one run. Read at face value it would favour libcrux, which leads to the same decision.
   - Encapsulation shows nothing for either crate.
   - libcrux's T2 result depends only on the **public** matrix seed rho: the packed API re-samples A on every decapsulation, and the unpacked API shows no difference. FIPS 203 allows this, and it is not counted against libcrux.
3. **Tie-breakers, in order.**
   - *Audit or verification status* decides. Neither crate is audited. libcrux's verification is partial. The portable backend is fully proven, and most of the generic code is proven. Still unproven: generic `ind_cpa`, `sampling` and `matrix` (correctness), parts of the generic `serialize`, `ntt` and `invert_ntt`, the NEON backend, and secret independence. That is still more than `ml-kem`, which has none. Partial verification beats no verification, so the decision stands, on a narrower basis than the first version of this ADR claimed.
   - The remaining criteria would favour `ml-kem`. They are recorded here but not used:
     - *Maintenance:* `ml-kem` has a stable 0.3 API and fast security releases; libcrux is pre-release with API churn.
     - *`no_std`/WASM fitness:* both are `no_std` and both pass in WASM; `ml-kem` has no `unsafe` in the crate.
     - *Code size:* `ml-kem` adds about half as many bytes.

**Portable backend on native (coordinator decision, 2026-12-12).** The NEON
backend has no proofs, and the aarch64 advisories hit unverified code. Native
aarch64 builds therefore set `LIBCRUX_DISABLE_SIMD128=1`, which keeps them
inside the fully proven portable backend. WASM runs portable code anyway.
- The flag is read by the build scripts of `libcrux-ml-kem`, `libcrux-sha3` and `libcrux-intrinsics`.
- With the flag, the NEON code is gone from the binary. Demangled symbols matching the gate pattern drop from 8 to 0.
- With the flag, all KATs and the cross-check pass.
- Cost on the quiet M5: decapsulation 11.6 → 20.6 µs (1.8×), encapsulation 1.7× and keygen 1.5× slower than NEON. Everything stays under 50 µs, far below 1 ms. Security ranks above speed (`05` §2.4).

## Consequences

### Key storage (aligned with ADR 0303)

`DK_kem` and `IK_kem` are MLKEM1024-P384 keys. Their **stored form is one
32-byte hybrid seed**.
- `SHAKE256(seed, 112)` yields `d ‖ z` (64 B) and the P-384 scalar `dk_T` (48 B).
- Both are derived at use. `d ‖ z` goes to libcrux `generate_key_pair`, then both are zeroised. Neither is ever stored or transmitted.
- libcrux's inability to return the 64-byte seed therefore does not matter.
- This closes the first version's open question 1; see ADR 0303, "Required spec edits", item 1.

What `08` §2 must say (SCR-01 applies it):
- KEM private keys are **one 32-byte seed** (HPKE `Nsk` = 32), expanded per draft-irtf-cfrg-concrete-hybrid-kems-04 (`SHAKE256(seed, 112)` = `d ‖ z` ‖ `dk_T`).
- "ML-KEM 64 B" applies to **no stored key**.
- "P-384 48 B" applies only to the ECDSA leg of signature keys.
- Key generation redraws the seed when `dk_T = 0` or `dk_T ≥ n`.
- `key_id` is taken over the full **1665-byte hybrid public key** (`ek_PQ ‖ ek_T`).

### The `hpke` coupling (`seal_to` and pairing)

`hpke` 0.15.2's built-in MLKEM1024-P384 is hard-wired to RustCrypto `ml-kem`
(`hpke/src/kem/mlkem_nistp.rs`). Both `seal_to` and pairing use the hybrid KEM
MLKEM1024-P384, so the question is only which ML-KEM sits under that one
hybrid KEM.

- **Option B (chosen; ADR 0303 row 2): libcrux under our own hybrid KEM.**
  - `pr-crypto` implements MLKEM1024-P384 itself: SHAKE256 seed expansion, P-384 leg, C2PRI combiner. That is about as much code as `hpke`'s roughly 570-line macro for both curves.
  - `pr-crypto` also implements `hpke::Kem` (id `0x0051`) on top of it. The trait uses `#[doc(hidden)]` items (`decap`, `NSecret`, `SharedSecret`), so `hpke` is pinned to `=0.15.2`.
  - Pairing calls the same hybrid KEM directly, so all ML-KEM runs on libcrux.
  - `hpke`'s `mlkem` feature, and with it `ml-kem`, is enabled only in dev/test builds, where it serves as oracle.
  - Acceptance gates, from ADR 0303:
    1. the draft-ietf-hpke-pq-05 A.6 vector, derived fully from `ikm`;
    2. a byte-identical differential of at least 10 000 cases against `hpke`'s built-in `MlKem1024P384`, including implicit rejection;
    3. an independent security critique.
- **Option A: `ml-kem` under `hpke`'s existing glue.** No own combiner code. libcrux is then unused in production, and this ADR's choice would not take effect.
- **Fallback, if a gate of B fails:** `seal_to`, and therefore all ML-KEM (pairing uses the same hybrid KEM), runs on `ml-kem` through `hpke`'s built-in KEM. That is option A, recorded in its own ADR. ADR 0303 lists Variant B (own construction without HPKE) only as the last resort.

### Requirements for `pr-crypto`

- **Pin exactly.**
  - Production: `libcrux-ml-kem = "=0.0.13"` with `default-features = false` and `features = ["mlkem1024"]`, so no `rand`.
  - Dev only: `ml-kem = "=0.3.7"` as oracle.
  - Every bump of either reruns the vectors and the differential test on native and WASM.
- **Portable backend only.**
  - Set `LIBCRUX_DISABLE_SIMD128 = "1"` in the workspace `.cargo/config.toml` under `[env]`. That this reaches libcrux's build scripts is an assumption, and the gate below enforces it. It was verified once in the spike: building from `spikes/f03a/ci/env-config/` with only the config file and no shell variable gives 0 NEON symbols (`results/neon-gate.txt`).
  - **NEON gate in CI.** The check must work on *demangled* names, with `nm -C` or `llvm-nm --demangle`, and match `neon|simd128|simd::arm64|uint64x2`. Rust v0-mangled names contain `instantiations4neon`, not `instantiations::neon`, so a check on raw names always passes.
  - The gate needs a **positive control**: it must find such symbols in a build without the variable, otherwise it fails.
  - Reference implementation: `spikes/f03a/ci/check-no-neon.sh <portable-only binary> <default binary>`. In the spike the control had 8 matching symbols; the env-var build and the `[env]`-config build had 0 (exit 0); the default build given as "portable-only" failed (exit 1).
  - Without the gate, a build that forgets the variable silently re-enables NEON.
  - **Amendment 2026-12-15 (x86_64 precision).** On x86_64, RustCrypto `keccak` (pulled in by `sha3`, not libcrux) always compiles an AVX2 backend that it selects at run time, so `keccak::x86_avx2::*` and the `core::core_arch::x86::avx2::_mm256_*` intrinsics it calls are in every build and made the gate fail falsely. The gate (`tools/ci/check-libcrux-portable.sh`) now allows exactly that module and the intrinsics named in keccak's source; any symbol naming libcrux, any NEON symbol, and any other AVX2 intrinsic still fails (libcrux's `libcrux_intrinsics::avx2` wrappers are inlined and leave bare `core::core_arch` names such as `_mm256_madd_epi16`, so the gate does not rely on the libcrux prefix alone). The pattern also covers `libcrux_intrinsics::arm64`, whose names contain neither `neon` nor a vector type. The positive control must now also show libcrux-named symbols of the host's backend (avx2/simd256 on x86_64, neon/simd128 on aarch64), and a self-test with fixed sample names checks the classification. The Cargo-feature check fails if `cargo tree` fails (it used to pass silently on a stale fuzz lockfile). This does not cover keccak's own SIMD use, which is outside this ADR.
  - x86_64 needs the same decision for AVX2 (`LIBCRUX_DISABLE_SIMD256`). The AVX2 backend's proof status is not summarised in this ADR and the backend was not measured; see open items.
- **Check keys yourself.** libcrux's `encapsulate` does **not** check the encapsulation key. The wrapper must call `validate_public_key` on import and before every use (ADR 0303's validation section). On import of an expanded private key, if that path exists at all, it must call `validate_private_key_only`.
- **Assert error kinds.** Wycheproof invalid cases must assert the specific error kind (wrong length vs failed key check). The spike only asserts "some error".
- **Timing tests in CI.** Do not use plain fixed-vs-random-key with libcrux's packed API: it flags the public rho re-sampling forever and teaches people to ignore red runs. Use classes that fix rho and vary only secrets (valid vs rejected ciphertext, fixed vs random z, fixed vs random ciphertext, fixed vs random m), or the unpacked API for key classes. Gate on `t_raw` and `t_p99`, because low-percentile crops on a 41.67 ns clock are not calibrated (the null control crossed 4.5 at p50/p75).
- **API choice.** Prefer the packed API unless profiling shows a need. The unpacked API removes the public-data timing difference and halves decapsulation time, but it keeps more expanded secret state in memory.
- **`unsafe` bookkeeping.** `#![forbid(unsafe_code)]` (`05` §2.3) covers our crates only. libcrux keeps local `unsafe` in its dispatch code; note it in `supply-chain/` (cargo-vet).

## Open items (CI and follow-up)

1. **x86_64 build** with the AVX2 path, and the decision for `LIBCRUX_DISABLE_SIMD256`: run the KATs, the cross-check and the timing tests (03 K-01).
2. **Android ABI builds:** `aarch64-linux-android` (portable-only via the same flag), `armv7-linux-androideabi`, `x86_64-linux-android` and `i686-linux-android`. Run the KATs and the cross-check on each (03 K-01). None was built here; the Android targets are not installed.
3. **Timing of key generation.** This needs a harness with fixed rho and random secret, which the public seed APIs cannot express (rho = G(d)). It needs an internal or hazmat entry point.
4. **T1 follow-up (valid vs rejected ciphertext).**
   - Current evidence that ml-kem's seed-3 crossing (t_p99 −18.2) is a run artefact:
     - this spike's seeds 4 and 5 gave t_p99 −1.00 and +0.58;
     - the round-2 critique reran seed 3 twice and seeds 6–11, all with max|t| ≤ 2.92.
   - **Precondition:** any fallback-A ADR (shipping `ml-kem` under `hpke`) requires this follow-up before `ml-kem` ships. That means a quiet-machine T1 run with more seeds, pools re-allocated per chunk, a cycle counter instead of `Instant`, and Apple's DIT bit enabled.
5. **Timing in WASM** and on x86_64 is not measured.
6. **CPU data-independent timing (added 2026-12-12, C-01 fix round 1; amended 2026-12-14).** C-01 fix round 1 reported that with Arm DIT off, `aead_open` with a low-entropy key (32 × 0x08) is about 1 ns of 1 050 ns faster than with random keys on an Apple M5, growing with √n and gone with DIT on. **Unconfirmed (2026-12-14):** those numbers were measured with a biased timing harness (class chosen by a branch inside the timed region); with the corrected harness an Apple M4 shows no 0x08 effect above the gate's detection floor (about 4 ns per call at n = 100 000, about 1 ns at n = 400 000), and the M5 needs a dedicated re-measurement (ADR 0545, amendment 2026-12-14; SCR-07 item 7). Browsers and WASM engines never set DIT (or Intel's DOITM), so the browser extension runs with the CPU's operand-dependent timing; native clients could set DIT per thread (C-07 decision). Threat-model text and residual risk: SCR-07 item 7, applied by SCR-08 as `spec/threat-model.md` §7 item 19. The timing gate now has a DIT-on control (ADR 0547).
7. **"Fixed vs random z" in C-01 (added 2026-12-12).** The spike's T2z class is now a C-01 timing test (`mlkem_decaps_fixed_vs_random_z`, production path `d ‖ z`, rejected ciphertext); no effect at n = 100 000 × 4 seeds. Key-generation timing (item 3) is still open.
8. **CI timing is weak evidence (added 2026-12-12).** Shared CI runners find only large effects, and the x86_64 runner has no DIT-like control; the sub-nanosecond class of item 6 was reported (unconfirmed, see item 6) on a quiet local machine, and the gate's detection floor is about 4 ns per call at n = 100 000 on a loaded Apple M4 (ADR 0545).

## Caveats

- **Machine:** all timing comes from one Apple M5 (aarch64), measured natively with `std::time::Instant` (41.67 ns ticks).
  - Two runs were on a machine loaded by compiling agents. The smallest detectable shift there was 13–80 ns.
  - Three runs were on a quiet machine, with a smallest detectable shift of about 0.5–3 ns.
  - "No leak" here means no replicated secret-dependent difference in decapsulation (T1, T2z, T3) and encapsulation (m). It is not proof of constant time, and it says nothing about key generation, WASM or other CPUs.
- **Verification:** the scope comes from `verification_status.md`, re-read by the round-2 critique at commit `764247886d3f`. It covers source modules, not the binary, and not our wrapper.
- **Speeds:** irrelevant to the decision. Only the portable-only slowdown matters, and it is acceptable.
- **`no_std`:** checked from the sources (`#![no_std]`); no bare-metal target was built.
- **Spike code:** the adapters are spike code, not `pr-crypto`. They use `unwrap` and `static mut` in the WASM shim.
