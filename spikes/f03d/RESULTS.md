# F-03d (K-04) — Argon2id timings: results

Date: 2026-12-12 · Machine (the reference laptop): Apple M5, 10 cores, 24 GiB, macOS (Darwin 27.2), on AC power; other agents were working on the machine at the same time.
Toolchain: Rust 1.100.1 (`wasm32-unknown-unknown`), Node v26.12.1, Playwright 1.66.0 from `apps/extension`
(Chromium 160.0.8195.19, full browser in new headless mode; Playwright Firefox 162.0 through the ADR 0008 wrapper),
Mozilla Firefox 162.0 (`/Applications/Firefox.app`) with web-ext 10.10.0 from `tools/web-ext`.

## Verdict

**Default parameter set: Argon2id v1.3, m = 256 MiB (262 144 KiB), t = 3, p = 1**, 32-byte salt, 32-byte output.
Decision and consequences: `docs/adr/0304-argon2id-parameters.md`.

Under the rule of `05` §4 (largest m ≤ 1.5 s on the slowest target, never below 64 MiB), all three
candidates pass. The largest, 256 MiB, takes at most **0.48 s** (p95) on the slowest target measured,
the Firefox MV3 extension background (event page), with the machine otherwise normally loaded, and
**0.89 s** (p95) with every core busy. The plan expected 128 MiB; the measurements allow 256 MiB.

| Check | Result |
|---|---|
| RFC 9106 §5 vectors (Argon2d, Argon2i, Argon2id), native | pass, both implementations, `argon2` also with caller-owned memory (`cargo test`) |
| RFC 9106 §5 vectors in WASM | pass (all 9 checks, `rfc9106_selftest` = 511) in Node, Chromium worker, Chromium MV3 service worker, Firefox worker, Firefox event page, worker started by the Firefox event page; base and simd128 builds |
| Native and WASM output byte-identical | yes: the tag for m = 64/128/256 MiB matches `expected-tags.json` (written by the native benchmark, which asserts that all three native variants agree) in every run in every environment |
| 256 MiB allocation in browser workers | succeeds everywhere, 14 allocations in a row per environment and round (7 fresh instances × 2 hashes); the module's memory is then 269 680 640 bytes (257.2 MiB) |
| 256 MiB in the real extension contexts | succeeds in an unpacked MV3 extension's **service worker** in Chromium and in an MV3 extension's **event page** in Firefox |
| simd128 | no material gain (−5 % to +5 %), not worth a second build |
| Password-dependent residue in WASM memory | without host clearing: 2.4 KiB on the shadow stack even with wiped blocks; with the host's `release()` (stack cleared, buffers zeroed): **0 bytes** in the whole linear memory (see "Residue") |

## Implementations

| Crate | Version (exact pin) | Role | wasm32 |
|---|---|---|---|
| `argon2` (RustCrypto) | 0.6.0, `default-features = false`, features `alloc`, `zeroize` | primary, as in `03` §2 | builds, no SIMD backend for wasm (AVX2 only on x86) |
| `rust-argon2` (sru-systems) | 3.0.0, `default-features = false` (no thread pool) | alternative / test oracle | builds |

`argon2-rust` 1.1.0 was looked at and not taken: young, and its SIMD backends (AVX2/AVX-512/NEON) do not
cover wasm32 either. `argon2-kdf` wraps the C reference and needs a C toolchain for wasm.

The alternative is 6–30 % slower in WASM (cold median, base build) and about 20 % slower natively at 256 MiB; it gives the same
tags. Verdict: `argon2` 0.6 stays primary, `rust-argon2` serves as an independent cross-check in tests.

## Residue: what is and is not cleared

`argon2` 0.6's `hash_password_into` allocates its block memory internally and frees it **without
zeroizing**, even with the `zeroize` feature (only the initial hash H0 and the final block hash are wiped).
The variant `rustcrypto_wipe` ("production shape") allocates the blocks itself, calls
`hash_password_into_with_memory` and zeroizes all blocks afterwards. Cost natively at 256 MiB: 254 → 263 ms (+3 %).

That is **not enough**. The critique found, and `harness/residue-scan.mjs` confirms, about 2.4 KiB of
password-dependent bytes left on the WASM **shadow stack** (0xfe600–0xffa40) after `rustcrypto_wipe`:
the 1 KiB `hash` buffer of `fill_blocks` (G(H0‖…), the first blocks), address and input blocks, and BLAKE2b
state. Material derived from H0 lets an attacker test password guesses at BLAKE2b cost, without the memory
hardness. Rust cannot reliably wipe dead stack frames of library code.

Fix in the harness (`harness/bench-core.mjs`): after each derivation the host calls `release()`:
`clearStack(x)` overwrites the whole shadow stack `[0, __stack_pointer)` with zeros while no WASM frame
is active, and the password and output buffers are zeroed. `build.rs` exports `__stack_pointer`,
`__data_end` and `__heap_base`; `clearStack` refuses to run unless the module is linked stack-first
(`__data_end ≥ __stack_pointer`, true for Rust on `wasm32-unknown-unknown`: stack 0–1 MiB). The cost is one
1 MiB `fill`, not measurable next to the hash. Then the instance is dropped. `release()` was added after
rounds 2 and 3; it runs after the timer stops, so those timings stand. Re-run with it: `cargo test`, clippy,
the Node harness (vectors and tags pass) and one run each in the Chromium MV3 service worker and the
Firefox worker (vectors and tags pass).

Scan result (`results/residue-scan-base-64mib.json`; two fresh instances, passwords one character apart,
same length, m = 64 MiB; whole linear memory compared byte by byte):

| Variant | directly after `argon2_hash` | after `release()` |
|---|---|---|
| `rustcrypto_wipe` | 2 396 bytes differ (stack 0xfe600–0xffa40, longest run 693) | **0** |
| `rustcrypto` (library allocates, no wipe) | 66.8 MB differ | 66.8 MB differ (the freed block memory on the heap) |
| `rust-argon2` | 66.8 MB differ | 66.8 MB differ (same reason) |

The critique's own `scan3.mjs`, unchanged, reproduces 2 368 differing bytes in the 8 KiB stack window;
with one added line (`clearStack(x)` after `argon2_hash`) it reports 0 nonzero and 0 differing bytes,
for the base and the simd128 build.

What remains and is accepted or out of scope:
- The output tag lives in the output buffer until the host has copied and zeroed it (`release()` does).
- Passwords of different length leave a different allocator state (sizes of freed chunks), so the
  password length can still be inferred from memory; the scan uses equal lengths on purpose. Not addressed
  in the spike.
- JS-side copies of the password (strings, `TextEncoder` output) are outside WASM memory and not covered.
- Freed heap chunks of everything else the module allocates are zero only because the blocks were wiped;
  only `rustcrypto_wipe` + `release()` reaches 0.

Requirements that follow (ADR 0304): the KDF runs in a **separate WASM instance that is discarded after
each derivation**, as a security requirement, and the host clears its stack and buffers before dropping it.

## Method

- Inputs (every environment): password `correct horse battery staple`, salt `00 01 … 1f`, no secret, no
  associated data, 32-byte tag, Argon2id v1.3, t = 3, p = 1, m ∈ {64, 128, 256} MiB.
- WASM: one plain `cdylib` with raw `extern "C"` exports (`harness/bench-core.mjs` is the shared JS).
  For each m, 7 runs; each run creates a **fresh instance** of the compiled module (new linear memory, as
  in a freshly started extension worker) and times a first hash (**cold**, includes growing the memory by
  up to 257 MiB) and a second hash on the same instance (**warm**). The decision uses cold. "Cold" does
  **not** include waking the worker or event page, fetching, compiling or instantiating the module; those
  belong to the end-to-end unlock budget below.
- Native: 1 unmeasured warm-up, then 7 timed runs per cell.
- Statistics: median and p95 by nearest rank; with 7 runs p95 is the maximum.
- Firefox ends an extension event page after about 30 s, also while it computes
  (`results/firefox-event-page-30s.log`: progress stops at 29.4 s). The Firefox extension harness therefore
  starts one Firefox per (implementation, m).
- Round 1 (`results/discarded-round1-system-sleep/`) is **discarded**: the Mac went to sleep during it
  (`pmset -g log`), which produced runs of 300 s and two harness timeouts. Rounds 2 and 3 ran under
  `caffeinate -ims`. A separate stress run had 10 busy-loop processes on the 10 cores.

## Timings: production shape (`argon2` 0.6, caller-owned memory, wiped), base wasm build

Median / p95 in ms, rounds 2 and 3. Machine load (1-minute `uptime` load average, 10 cores) during
rounds 2 and 3: 1.1–3.1; per-run values in `results/round*/uptime.log`.

| Environment | m = 64 MiB | m = 128 MiB | m = 256 MiB |
|---|---|---|---|
| native release (warm) | 64 / 85 · 59 / 59 | 132 / 133 · 127 / 128 | 262 / 263 · 263 / 263 |
| Node 26, WASM (cold) | 88 / 92 · 88 / 92 | 187 / 207 · 192 / 196 | 420 / 430 · 398 / 410 |
| Chromium, dedicated worker (cold) | 84 / 90 · 83 / 91 | 178 / 182 · 177 / 178 | 375 / 377 · 370 / 375 |
| **Chromium, MV3 extension service worker** (cold) | 84 / 89 · 84 / 88 | 178 / 183 · 178 / 181 | 373 / 382 · 370 / 375 |
| Firefox (Playwright), dedicated worker (cold) | 90 / 109 · 90 / 107 | 192 / 194 · 192 / 196 | 398 / 421 · 402 / 412 |
| **Firefox, MV3 extension event page** (cold) | 101 / 109 · 114 / 121 | 197 / 233 · 194 / 239 | **404 / 478 · 405 / 477** |
| Firefox, worker started by the event page (cold) | 92 / 102 · 92 / 104 | 197 / 214 · 198 / 213 | 401 / 435 · 404 / 436 |

Warm runs are 3–15 % faster than cold (no memory growth). Stress run (all cores busy; load 10.7–13.7
during Chromium, 13.7–33.5 during Firefox), cold, median / p95:

| Environment | 64 MiB | 128 MiB | 256 MiB |
|---|---|---|---|
| Chromium MV3 service worker | 96 / 107 | 203 / 212 | 440 / 464 |
| Firefox MV3 event page | 188 / 282 | 363 / 423 | **762 / 890** |
| Firefox worker from the event page | 177 / 187 | 366 / 447 | 759 / 851 |

Every other cell (the `rustcrypto` variant without wipe in Node and native, `rust-argon2` everywhere,
simd128 builds, warm values) is in `results/tables.md`.

## simd128

`RUSTFLAGS="-C target-feature=+simd128"` gives a module with ~1 000 SIMD instructions (auto-vectorised;
neither crate has a wasm SIMD backend). Effect at 256 MiB, cold median, base → simd: `argon2` Chromium
worker 372 → 353 ms (−5 %), MV3 service worker 372 → 364 ms (−2 %), Firefox worker 400 → 416 ms (+4 %),
Firefox event page 405 → 419 ms (+3 %), Node 409 → 426 ms (+4 %); `rust-argon2` 3–6 % faster with simd.
It does not help the slowest target. Not used.

## Decision under the rule

- Slowest target: Firefox. The event page had the highest p95 here; the worker started by the event page
  and the Playwright Firefox worker are within noise of it (the critique measured the worker slower than the
  event page). Chromium's service worker is 8–35 % faster. The decision does not depend on which Firefox
  context is slowest.
- m = 256 MiB: p95 0.48 s normally loaded → **1.02 s below the 1.5 s limit (factor 3.1)**; with every
  core busy p95 0.89 s (factor 1.7). The next step, 512 MiB, is outside the candidates of `05` §4 and the
  range 64–256 MiB of `03` §2 / D-23, and was not measured.
- Safety margin: the reference laptop is a current, fast machine. Scaling the measured values (an
  assumption, not a measurement): a device three times slower would take about 1.2 s median and 1.4 s p95
  at 256 MiB on the slowest target when otherwise idle, close to the limit, and about 2.7 s at the
  full-load p95. Such devices are not covered by the rule, which names this laptop.
- PIN (`08` §10.1, fixed m = 64 MiB, t = 3, p = 1): 84–114 ms median, ≤ 121 ms p95 in the extension
  contexts, 282 ms p95 under full load.

## End-to-end unlock budget

`07` §3 targets master-password unlock < 2 s. At m = 256 MiB the KDF takes up to 0.9 s on the slowest
target at full load (0.48 s normally). That leaves about **1.1 s** for waking the worker or event page,
loading the core and the KDF module, checking the account chain, opening the envelope, decrypting the vault
and showing the popup. None of these were measured here; they become acceptance items for C-07 / E-01.

## Placement and memory residency (for E-01)

- Firefox: the KDF runs in a **dedicated worker started by the event page**, never on the event page
  itself. A 0.4–0.9 s synchronous WASM call there would block the event page (and with it the popup's
  messaging), and the event page ends after about 30 s.
- Chromium: service workers cannot start dedicated workers; the KDF runs in the service worker (or an
  offscreen document, not measured).
- A discarded instance still holds its 257 MiB until garbage collection or worker termination; WASM memory
  never shrinks. The KDF therefore gets its own small module (or a second instance of the core module),
  never the long-lived core instance. When the browser returns the memory, and how low-RAM devices behave,
  was not tested.

## What was not measured

- Any machine other than this M5; no Android, no iOS, no Safari. `08` §3.1 fixes one parameter set for
  all devices, so the Android client (wave B) runs 256 MiB too; its timing and memory headroom are open.
- Chromium's `chrome-headless-shell` and branded Google Chrome; the MV3 measurement used Playwright's
  Chromium build with the extension loaded unpacked (`--load-extension`). Firefox's extension background
  was measured in Mozilla's signed `Firefox.app` loaded by web-ext as a temporary add-on, not in Playwright
  Firefox (which cannot load extensions).
- Whether and when a browser returns the 257 MiB of a dropped WASM instance to the OS, process RSS, and
  behaviour on machines with little free RAM. The 14 allocations in a row per environment did not fail.
- A Chromium MV3 service worker without DevTools attached: Playwright attaches to it, which may keep it
  alive; irrelevant for a 0.4 s operation.
- Offscreen documents (Chromium) as an alternative place for the KDF.

## Reproduce

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cd spikes/f03d
cargo test --release                                     # RFC 9106 vectors + cross-implementation check
cargo run --release --example bench_native -- 7 expected-tags.json   # native timings, writes reference tags
sh harness/build-wasm.sh                                 # target/wasm/{base,simd}.wasm
node harness/node.mjs target/wasm/base.wasm expected-tags.json 7 rustcrypto_wipe,rustcrypto,rust_argon2
node harness/residue-scan.mjs target/wasm/base.wasm 64     # password-dependent residue, raw vs release()

# Browsers (from the repository root, once):
(cd apps/extension && npm ci --ignore-scripts && npx playwright install chromium firefox)
tools/playwright-firefox-macos/setup.sh apps/extension
(cd tools/web-ext && npm ci --ignore-scripts)
cd spikes/f03d
node harness/browser.mjs chromium base 7    # dedicated worker
node harness/browser.mjs mv3 base 7         # MV3 extension service worker
node harness/browser.mjs firefox base 7     # dedicated worker (ADR 0008 wrapper)
FIREFOX=/Applications/Firefox.app/Contents/MacOS/firefox node harness/firefox-ext.mjs base 7

# Everything, one round (writes results/<round>/ with uptime.log):
caffeinate -ims sh harness/run-all.sh round2 7
python3 -I harness/summarize.py results/round2 results/round3 results/stress
```

All harnesses stop the browsers and local servers they start.
