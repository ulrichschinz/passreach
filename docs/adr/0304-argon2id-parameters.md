# 0304 — Argon2id parameters: m = 256 MiB, t = 3, p = 1

- Status: accepted
- Date: 2026-12-12
- Work package: F-03d (K-04)
- Evidence: `spikes/f03d/RESULTS.md`, raw data in `spikes/f03d/results/`

## Context
`08` §3.1 fixes one Argon2id parameter set for all accounts and devices,
with p = 1 because extension workers have no threads. The client floor is
m ≥ 64 MiB, t ≥ 3, and the value of m is left to this spike (expected:
128 MiB). The rule of `05` §4: the default is the largest m that stays
≤ 1.5 s on the slowest target, which is the extension worker on the
reference laptop (Apple M5), and never below 64 MiB. The candidates were
m = 64, 128 and 256 MiB with t = 3, p = 1.

Measured on the reference laptop. Values are median / p95 of 7 cold runs,
with a fresh WASM instance per run, from rounds 2 and 3, at a load average
of 1.1–3.1 on 10 cores. "Cold" excludes waking the worker and
fetching, compiling and instantiating the module.

| m | Chromium MV3 service worker | Firefox MV3 event page | native |
|---|---|---|---|
| 64 MiB | 84 / 89 ms | 101–114 / 109–121 ms | 59–64 ms |
| 128 MiB | 178 / 183 ms | 194–197 / 233–239 ms | 127–132 ms |
| 256 MiB | 370–373 / 375–382 ms | 404–405 / 477–478 ms | 262 ms |

Firefox is the slowest browser. Its event page and a worker started from
it are within noise of each other. With all 10 cores busy, 256 MiB took
762 ms median and 890 ms p95 on the event page. The 256 MiB allocation
succeeded in every browser context. RFC 9106 vectors pass, and native and
WASM tags are byte-identical.

## Decision
- **Argon2id v1.3, m = 262 144 KiB (256 MiB), t = 3, p = 1**, with a
  32-byte random salt and 32-byte output, is the parameter set of `08`
  §3.1. On the slowest target it needs at most 0.48 s (p95), 1.02 s under
  the limit. Under full CPU load it needs 0.89 s.
- **PIN unlock** (`08` §10.1) stays at m = 64 MiB, t = 3, p = 1. It takes
  at most 0.12 s (p95) in the extension contexts and 0.28 s under full
  load.
- The client floor is unchanged: m ≥ 64 MiB, t ≥ 3.
- Implementation: `argon2` 0.6.0 (RustCrypto), with `rust-argon2` 3.0.0
  as test oracle. There is no `simd128` build: it changed times by −5 % to
  +5 % and made Firefox slower.
- **Clearing memory (security requirement for `pr-crypto` / E-01):**
  1. `pr-crypto` allocates the Argon2 block memory itself, calls
     `hash_password_into_with_memory` and zeroizes every block afterwards.
     `argon2` 0.6 frees its own allocation without zeroizing it.
  2. This does **not** clear the shadow stack. About 2.4 KiB of
     password-dependent data stays there. From the crate source it likely
     includes the `fill_blocks` buffer G(H0‖…) and BLAKE2b state; the scan
     only shows that the bytes depend on the password. That material lets an attacker
     test guesses at BLAKE2b cost, without the memory hardness.
  3. So the KDF runs in a **separate WASM instance that is discarded after
     each derivation**. Before dropping it, the host overwrites the
     instance's whole shadow stack `[0, __stack_pointer)` and the
     password and output buffers with zeros. The module is linked
     stack-first and exports `__stack_pointer`. The host checks the
     layout when it creates the instance and refuses to run the KDF if it
     is not stack-first (the spike checks it only in `release()`;
     `pr-crypto`/E-01 must check it up front). The residue scan becomes an
     acceptance test for `pr-crypto`/E-01, run against the real
     wasm-bindgen module, because the spike shows it only for a raw cdylib.
  4. The spike's scan of the whole linear memory, after this clearing,
     found **0** bytes that differ between two passwords one character
     apart. Before the clearing it found 2 396.
  5. Still not cleared: copies of the password in JS, outside WASM
     memory, and allocator state that reveals the password length.
- **Placement:** in Firefox the KDF runs in a dedicated worker started by
  the event page, never on the event page itself. That would block it,
  and with it the popup's requests. In Chromium it runs in the service
  worker, which cannot start workers. In both, the KDF uses its own small
  module (or a second instance), never the long-lived core instance.
- **Android gate, before wave B starts:**
  1. On a reference mid-range Android device from 2023, measure the time
     and whether 256 MiB can be allocated, including in the autofill
     process.
  2. If 256 MiB takes more than 1.5 s there, or the allocation fails, the
     default for **new** accounts drops to 128 MiB. It never drops below
     the 64 MiB floor.
  3. Existing accounts are re-parameterised from a desktop device through
     the account chain (`08` §3.1). Trigger: once the gate has failed, the
     next unlock on any desktop device of an existing account offers the
     change and applies it after confirmation, before Wave B is released.
     Every Wave A account has a non-Android device, so this is reachable.
  4. A failed allocation is reported as "out of memory", never as "wrong
     password".

## Consequences
- **Unlock budget.** `07` §3 targets a master-password unlock under 2 s.
  The KDF takes up to 0.9 s at full load, which leaves about 1.1 s for
  waking the worker, loading the core, checking the chain, opening the
  envelope, decrypting the vault and showing the popup. These become
  acceptance items for C-07 and E-01. None was measured here.
- **Memory held.** A discarded instance keeps its 257 MiB until garbage
  collection or worker termination, because WASM memory never shrinks.
  How quickly browsers return the memory, and how devices with little RAM
  behave, was not tested.
- **Firefox event page lifetime.** Firefox ends an MV3 event page after
  about 30 s, even while it is computing.
- **Slower devices.** The margin is measured on a fast, current machine.
  Scaling, not measured: a device three times slower would take about
  1.4 s at the normal p95, close to the limit, and about 2.7 s at the
  full-load p95. The Android gate above covers the known weak target.
- **Rejected: 128 MiB as the default.** It also passes, but the rule takes
  the largest m that passes, and security ranks first (`05` §2.4). 128 MiB
  remains the fallback of the Android gate.
