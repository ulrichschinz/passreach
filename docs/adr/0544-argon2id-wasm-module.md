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
