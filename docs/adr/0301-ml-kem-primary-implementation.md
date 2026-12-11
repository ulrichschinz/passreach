# ADR 0301 — Primary ML-KEM-1024 implementation (spike F-03a, K-01)

- Status: proposed (spike result; needs the 🔐 security critique of `05` §2.2)
- Date: 2026-12-11
- Spike: `spikes/f03a/`, numbers in `spikes/f03a/RESULTS.md`, raw logs in `spikes/f03a/results/`
- Related: `03` (crypto table, hybrid KEM row), `08` §2 (`seal_to`, seed formats), `08` §7.1 (pairing), ADR 0303 / F-03c (`seal_to` via HPKE), `research/05-pq.md`

## Context

`pr-crypto` needs ML-KEM-1024 (FIPS 203) on native targets and in
`wasm32-unknown-unknown`. Two pure-Rust candidates exist:

- `ml-kem` 0.3.7 (RustCrypto): pure Rust, no `unsafe`, `no_std`, never
  independently audited, three timing-side-channel fixes between October and
  December 2026.
- `libcrux-ml-kem` 0.0.13 (Cryspen, now `celabshq/libcrux`): portable code plus
  NEON/AVX2 paths, `no_std`, formally verified with hax/F* (panic freedom,
  functional correctness, secret independence at the source level),
  pre-release (< 0.1); its README says compiled binaries are not verified to be
  side-channel resistant. Kobeissi (ePrint 2026/192) found three bugs in its
  ML-KEM spec/proof code.

The rule from `05` §4:

1. Both must build for native and wasm32 and pass the ACVP and Wycheproof vectors.
2. The primary is the one with the better result in a dudect-style timing test
   with 10^6 measurements; the other becomes the test oracle.
3. If machine noise makes the timing inconclusive, decide by audit or
   verification status, then maintenance, then `no_std`/WASM fitness, then
   code size, in that order.

## Results (summary)

| Criterion | `ml-kem` 0.3.7 | `libcrux-ml-kem` 0.0.13 |
|---|---|---|
| Builds native (aarch64) and wasm32 | yes | yes |
| ACVP + Wycheproof, 660 ML-KEM-1024 cases | 660/660 native, 660/660 wasm32 | 660/660 native (NEON and portable), 660/660 wasm32 |
| Cross-check against the other, 10 000 cases | 0 mismatches native (vs NEON and vs portable) and wasm32 | same |
| 64-byte seed `d ‖ z` | yes; key object keeps it (`to_seed`) | yes as keygen input; key object is the expanded key, the seed must be kept by the caller |
| Timing, secret-dependent tests (T1, T2z, T3), max\|t\| run 1 / run 2 | 1.74 / 2.51 | 1.57 / 2.20 |
| Timing, null control T0, max\|t\| run 1 / run 2 | 2.71 / 1.65 | 1.31 / 1.35 |
| Timing, T2 fixed vs random key (rho differs) | 2.59 / 3.05 | 1159.83 / 805.69 (public-matrix re-sampling, see below) |
| Speed native, keygen / encaps / decaps (µs, best of run 1) | 40.6 / 37.0 / 16.7 | 28.7 / 23.0 / 24.6 |
| Speed wasm32 Node 26, keygen / encaps / decaps (µs, run 1) | 87.5 / 99.7 / 63.0 | 65.0 / 70.3 / 82.8 |
| WASM contribution, opt-level z, raw / gzip | 60.5 KB / 21.8 KB | 124.8 KB / 32.6 KB |
| Audit / verification | none / none | none / formal verification of the source |

## Decision

**`libcrux-ml-kem` =0.0.13 becomes the primary ML-KEM-1024 implementation.
`ml-kem` =0.3.7 becomes the test oracle.**

How the rule gets there:

1. **Gate passed by both.** Both build for both targets and pass all 660
   vectors on both; 0 mismatches in 3 × 10 000 differential cases.
2. **Timing: inconclusive.** I say this plainly: the timing test does not
   tell the two crates apart. Neither shows evidence of a secret-dependent
   leak (all secret-dependent tests below |t| = 4.5 in both runs). libcrux's
   numbers are mostly lower, but the gap (at most 1.4 in any cell) is no larger than
   the gap in the null control (1.4, where there is nothing to find), and smaller than the run-to-run spread
   of single cells (up to 1.9). The machine was shared with compiling agents
   (load average 5–22). This is not a "better result" for either.
   The single result above the threshold, libcrux T2, is a dependence on the
   **public** matrix seed rho: the packed API re-samples A from rho in every
   decapsulation, and libcrux's unpacked API with the same portable code shows
   no difference (|t| 1.50 / 0.83). A timing difference that depends only on
   the public key is allowed by FIPS 203 and does not leak the secret key, so
   I do not count it against libcrux. A critic may weigh it differently;
   that is the main judgement call in this ADR.
3. **Tie-breakers, in order.**
   - *Audit or verification status* — decides. Neither crate has an
     independent audit. `libcrux-ml-kem` has a machine-checked proof of
     panic freedom, functional correctness and source-level secret
     independence; `ml-kem` has nothing comparable. The proof is evidence,
     not a guarantee (Kobeissi found bugs in the ML-KEM proof code; binaries
     are not covered), but it is more than `ml-kem` has.
   - The remaining criteria would favour `ml-kem` and are recorded for the
     critique, not used: *maintenance* — `ml-kem` has a stable 0.3 API and
     fast security releases, libcrux is pre-release with API churn and a moved
     repository; *`no_std`/WASM fitness* — both `no_std`, both pass in WASM,
     `ml-kem` has no `unsafe` at all, libcrux confines `unsafe` to SIMD
     dispatch; *code size* — `ml-kem` adds about half the WASM bytes.

## Consequences

### The `hpke` coupling (seal_to, F-03c / ADR 0303)

F-03c implements `seal_to` with `hpke` 0.15.2, KEM MLKEM1024-P384. That crate
is hard-wired to RustCrypto `ml-kem` 0.3 (`hpke/src/kem/mlkem_nistp.rs`
uses `ml_kem::MlKem1024` directly; there is no backend switch). With
`libcrux-ml-kem` as primary:

- The bare ML-KEM-1024 used in pairing (`08` §7.1 step 4, `kem_shared_secret`)
  would run on libcrux, while `seal_to` would run on `ml-kem` inside `hpke`.
- `ml-kem` would then be a production dependency, not only an oracle; both
  implementations ship in the WASM core (+42 KB raw / +13.5 KB gzip for
  `ml-kem` on top of libcrux at opt-level z), and a bug in either is a bug in
  PassReach.

Options:

- **A. Accept two implementations.** No new code. The two are byte-for-byte
  identical on all vectors and 30 000 differential cases, so behaviour does
  not diverge, but the trusted code base contains both, and the "primary"
  choice only applies to pairing.
- **B. Own `hpke::Kem` implementation of MLKEM1024-P384 backed by libcrux.**
  The trait `hpke::Kem` is public and not sealed, so `pr-crypto` can supply its
  own KEM type and use it with `hpke`'s key schedule and AEAD. Cost: the hybrid
  combiner (seed expansion with SHAKE256, P-384 leg, the combiner hash; the macro in `hpke` is about 570 lines
  for both curves) must be re-implemented, and the trait uses
  `#[doc(hidden)]` items (`decap`, `NSecret`, `SharedSecret`), so `hpke` must be
  pinned exactly and the glue re-checked on every update. In exchange there is
  one ML-KEM implementation in production, and `hpke`'s built-in
  `MlKem1024P384` becomes an exact oracle for the glue.
- **C. Use `ml-kem` for pairing too.** Contradicts the rule's outcome; would
  need its own deviation ADR.

**Recommendation: B, with A as a documented fallback.**
F-03c continues unchanged with `hpke`'s built-in KEM; nothing in the spike
depends on this. When `pr-crypto` is built, it supplies an
`MlKem1024P384` backed by `libcrux-ml-kem`, accepted only if:
(1) it passes the draft-ietf-hpke-pq test vectors for MLKEM1024-P384 (KEM ID
0x0051), (2) it produces byte-identical results to `hpke`'s built-in
`MlKem1024P384` on at least 10 000 differential cases (keys, `enc`, shared
secrets, implicit rejection), and (3) it passes the 🔐 critique. If any of these
fails, or `hpke` changes the hidden trait items, `pr-crypto` falls back to A,
and an ADR records that `seal_to` runs on `ml-kem`.
Reason for preferring B: `05` §2.4 ranks security before code simplicity, and one
ML-KEM implementation in production is a smaller attack surface than two. The
new glue is the weak point (most of the bugs in the Kobeissi paper were in
unverified wrapper code). This is why B is only accepted with an exact oracle.

Two questions for F-02 / F-03c, which this spike does not decide:

- `hpke`'s MLKEM1024-P384 private key is a **32-byte** seed, expanded with
  SHAKE256 into the ML-KEM `d ‖ z` and the P-384 scalar. `08` §2 says ML-KEM
  private keys are stored as 64-byte seeds. If one device key `DK_kem` serves
  both pairing and `seal_to`, `08` must say which form is stored.
- If pairing used the same hybrid KEM (MLKEM1024-P384) instead of bare
  ML-KEM-1024, then with option B every ML-KEM call would go through one code
  path. That would also add the P-384 leg to pairing.

### Other consequences for `pr-crypto`

- Pin exactly: `libcrux-ml-kem = "=0.0.13"` (`default-features = false`,
  `features = ["mlkem1024"]`, which also leaves out `rand`) and, as a
  dev-dependency, `ml-kem = "=0.3.7"` (oracle). Every bump of either reruns
  the vectors and the differential test on native and WASM.
- libcrux's `encapsulate` does **not** check the encapsulation key. The
  `pr-crypto` wrapper must always call `validate_public_key` first (the spike
  adapter does; Wycheproof's 269 encaps cases check it). On import of an
  expanded private key it must call `validate_private_key_only`.
- Store the 64-byte seed `d ‖ z` (`08` §2) and derive the key with
  `generate_key_pair(seed)` when it is needed (about 28 µs native and 62 µs in
  WASM). libcrux's key object cannot return the seed, so the seed is the
  stored form.
- The WASM core runs libcrux's portable code. Keep CI vectors on native
  **and** WASM, and the 10 000-case differential test against `ml-kem` on both.
- The core crates use `#![forbid(unsafe_code)]` (`05` §2.3). That covers our
  code, not dependencies; libcrux brings local `unsafe` (SIMD dispatch), which
  should be noted in `supply-chain/` (cargo-vet).
- Prefer the default (packed) API unless profiling shows a need. The unpacked
  API removes the public-data timing difference of T2 and speeds up repeated
  decapsulation, but it keeps more expanded secret state in memory.

## Caveats

- Timing was measured on one machine (Apple M5, aarch64) only, natively,
  with a `std::time::Instant` clock (~42 ns resolution on macOS), and while other
  agents were compiling. It was not measured on x86_64/AVX2 or in WASM, where
  JIT tiers give no constant-time guarantee (`research/05-pq.md`). "No evidence
  of a leak" here is not proof of constant time.
- Two timing runs, not more. The spread between them is reported in
  `RESULTS.md`; a quiet-machine rerun before G0 would make the "inconclusive"
  verdict firmer, but would not change the decision unless one crate then
  crossed |t| = 4.5.
- Speeds come from a loaded machine; at least one series in native run 2 was
  disturbed. They play no role in the decision.
- WASM sizes are without `wasm-opt` (binaryen not installed) and without
  libcrux's `simd128` feature.
- `no_std` was checked from the crate sources (`#![no_std]`); no build for a
  bare-metal target was attempted (no such target installed).
- "Formally verified" covers the libcrux source modules named in its
  verification status, not the binary and not our wrapper.
- The spike adapters are spike code, not `pr-crypto`; they use `unwrap` and
  `static mut` in the WASM shim.
