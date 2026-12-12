# 0304 — Argon2id parameters: m = 256 MiB, t = 3, p = 1

- Status: accepted
- Date: 2026-12-12
- Work package: F-03d (K-04)
- Evidence: `spikes/f03d/RESULTS.md`, raw data in `spikes/f03d/results/`

## Context
`08` §3.1 fixes one Argon2id parameter set for all accounts and devices,
p = 1 (extension workers have no threads), client floor m ≥ 64 MiB, t ≥ 3,
and leaves m to this spike (expectation: 128 MiB). The rule of `05` §4: the
default is the largest m that stays ≤ 1.5 s on the slowest target, the
extension worker on the reference laptop (Apple M5), never below 64 MiB.
Candidates: m = 64, 128, 256 MiB, t = 3, p = 1.

Measured on the reference laptop (median / p95 of 7 cold runs, fresh WASM
instance per run, rounds 2 and 3, load average 1.1–3.1 on 10 cores):

| m | Chromium MV3 service worker | Firefox MV3 event page (slowest) | native |
|---|---|---|---|
| 64 MiB | 84 / 89 ms | 101–114 / 109–121 ms | 59–64 ms |
| 128 MiB | 178 / 183 ms | 194–197 / 233–239 ms | 127–132 ms |
| 256 MiB | 370–373 / 375–382 ms | 404–405 / 477–478 ms | 262 ms |

With all 10 cores busy, 256 MiB on the Firefox event page took 762 ms
median, 890 ms p95. The 256 MiB allocation succeeded in every browser
context, including the real extension contexts. RFC 9106 vectors pass, and
native and WASM tags are byte-identical.

## Decision
- **Argon2id v1.3, m = 262 144 KiB (256 MiB), t = 3, p = 1**, 32-byte
  random salt, 32-byte output, as the single parameter set of `08` §3.1.
  On the slowest target it needs at most 0.48 s (p95), 1.02 s below the
  limit (factor 3.1); under full CPU load 0.89 s (factor 1.7).
- **PIN unlock** (`08` §10.1) stays at m = 64 MiB, t = 3, p = 1: at most
  0.12 s (p95) in the extension contexts, 0.28 s under full load.
- Client floor unchanged: m ≥ 64 MiB, t ≥ 3 (`08` §3.1).
- Implementation: `argon2` 0.6.0 (RustCrypto). `pr-crypto` allocates the
  block memory itself, calls `hash_password_into_with_memory` and zeroizes
  the blocks afterwards, because `argon2` 0.6 frees its own allocation
  without zeroizing it (cost +3 %). `rust-argon2` 3.0.0 is the test oracle.
- No `simd128` build: it changed times by −5 % to +5 % and made the slowest
  target slower.

## Consequences
- A 256 MiB unlock grows a WASM instance's memory to 257 MiB, and WASM
  memory never shrinks. The extension runs Argon2id in its own WASM
  instance that it drops after each derivation, not in the long-lived core
  instance. (Chromium service workers cannot start dedicated workers.)
  Whether the browser returns the memory to the OS promptly was not
  measured.
- Firefox ends an MV3 event page after about 30 s, even while it is
  computing (`spikes/f03d/results/firefox-event-page-30s.log`). A 0.5 s
  derivation is unaffected, but nothing long-running belongs there.
- The margin is measured on a fast, current machine. A device three times
  slower is estimated, not measured, at about 1.2–1.4 s. The Android client
  (wave B) must compute the same 256 MiB. It is unmeasured. If it does not
  fit, `08` §3.1 allows an unlocked device to lower the parameters through
  the account chain, never below the floor.
- Rejected: 128 MiB, the plan's expectation. It also passes, but the rule
  takes the largest m that passes, and security ranks first (`05` §2.4).
