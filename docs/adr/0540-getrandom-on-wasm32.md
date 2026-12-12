# 0540 — Randomness of pr-crypto on wasm32: `getrandom` with the `wasm_js` backend

- Status: accepted
- Date: 2026-12-12
- Work package: C-01

## Context
`pr-crypto` draws every nonce, seed and signing/encapsulation randomness
itself (`08` §2, ADR 0305 item 3: no caller-chosen nonces). It uses
`getrandom` 0.4, which has no backend on `wasm32-unknown-unknown` unless
one is selected; the choice must hold for every wasm32 consumer.

## Decision
- On `cfg(all(target_arch = "wasm32", target_os = "unknown"))`,
  `pr-crypto` enables `getrandom`'s `wasm_js` feature
  (`crypto.getRandomValues`). PassReach's only wasm32 consumer is the
  browser (extension service worker, event page, workers), where that API
  exists. Node 26 provides it as well, which the vector harness uses.
- A failing generator is `Error::Rng`; nothing is produced and there is no
  fallback (`src/rng.rs`).
- No custom backend and no RNG parameter in the public API: a caller cannot
  substitute weak randomness. Deterministic entry points exist only behind
  the test-only feature of ADR 0541.

## Consequences
A future non-browser wasm32 host (WASI, embedded) needs its own backend
decision. The KDF module (ADR 0544) draws no randomness at all.
