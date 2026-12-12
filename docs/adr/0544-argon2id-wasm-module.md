# 0544 — Argon2id in browsers: a separate module, one instance per derivation, whole memory wiped

- Status: accepted
- Date: 2026-12-12
- Work package: C-01 (host integration: E-01)

## Context
ADR 0304 requires the KDF to run in a separate WASM instance that is
discarded after each derivation, linked stack-first with the layout checked
**before** the KDF runs, the shadow stack and the password and output
buffers overwritten afterwards, and a residue scan against the real
wasm-bindgen module as acceptance test. wasm-bindgen's JS glue keeps one
instance per page, and `#![forbid(unsafe_code)]` rules out hand-written
`#[no_mangle]` exports.

## Decision
- Crate `crates/pr-crypto/kdf-wasm` (cdylib): exports only integer
  functions through `#[wasm_bindgen]` (password, salt and output buffer
  addresses, `kdf_derive(len, m_kib, t) -> status`). The buffers are a
  static, so the host needs no allocator calls; `kdf_derive` wipes the
  password buffer. `build.rs` links stack-first and exports
  `__stack_pointer`.
- Host `kdf-wasm/host/kdf-host.mjs`: compiles the module once, creates a
  new `WebAssembly.Instance` per derivation without the glue, checks that
  every buffer lies above the initial `__stack_pointer` (refusing with code
  `layout` before any password is written), runs the KDF, copies the 32
  output bytes, then overwrites the **whole** linear memory with zeros (a
  superset of `[0, __stack_pointer)` and the buffers; about 2 ms) and drops
  the instance. Status codes become typed errors; out of memory is never
  "wrong password".
- `just crypto-kdf-wasm` (part of `just vectors` and CI) runs
  `host/acceptance.mjs` against the real module: layout check and refusal,
  the six Argon2id KATs, the residue scan (two passwords one character
  apart: 2266 differing bytes before the wipe, 0 after, 0 non-zero bytes),
  and the error paths.

## Consequences
E-01 loads this module in the Chromium service worker and in a dedicated
worker started by the Firefox event page (ADR 0304 placement), never the
core instance; it still has to measure the unlock budget there. Not
covered: password copies in JS strings and the zeroed but not yet collected
257 MiB memory object (ADR 0304 item 5).

## Amendment 2026-12-12 (C-01 fix round 1)
- **Pre-grow before the password is written.** The module exports
  `kdf_prepare(m_kib, t)`: it checks the parameters and allocates and frees
  the block memory, so the linear memory has its final size before the
  host writes the password. The host refuses (`layout`) a derivation in
  which the memory grew after the password was written, because a
  `memory.grow` may move the buffer and the engine frees the old copy
  unwiped. Measured: 1.1 MiB → 68 MiB for the PIN set without the
  pre-grow (refused), no growth with it.
- **Host error paths.** Instantiation now happens inside the `try`, so the
  caller's password is wiped also when it fails; the wipe in `finally`
  runs only for an instance with an exported memory, so a module without
  memory reports its own `layout` error instead of a `TypeError`.
- **Acceptance test, no longer tautological.** Besides "0 bytes left after
  the wipe" it now checks that neither password occurs in the module's
  memory before the host's wipe (the module's own wipe), the growth check
  and its negative control, that the host keeps no reference to the
  instance memory (a `WeakRef` is cleared by `gc()`, `node --expose-gc`,
  with a control that a held memory survives), and the two error paths.
- **Only this module computes Argon2id in WASM.** On wasm32, `argon2id`,
  `argon2id_into` and `Kdf::password_kdf` exist only with pr-crypto's
  feature `wasm-kdf`, which only this crate (and the vector harness)
  enables; `just crypto-feature-gate` checks it, also that `pr-wasm` does
  not. E-01 and C-07 carry the placement, residue-scan-in-browser and
  unlock-budget items in their plan cards.
