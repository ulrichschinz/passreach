# 0575 — The WASM boundary: serde + tsify behind a `wasm` feature

- Status: accepted
- Date: 2026-12-12
- Work package: F-04

## Context
The F-04 card asks for wasm-bindgen bindings with generated TypeScript
types. The API has about 100 types; writing the TypeScript by hand would
drift.

## Decision
- `pr-client` has a feature `wasm`. With it, every API type derives
  `serde::Serialize`/`Deserialize` and `tsify::Tsify`; fields and variants
  are camelCase, enums with data are tagged with `kind`. Identifiers and
  secrets are plain strings, `FieldKind` is its protocol name.
- `pr-wasm` exposes a `WasmClient` class whose methods mirror the namespaces
  (`vaultList`, `autofillCandidates`, …) and return Promises of these plain
  objects. Errors reject with a `PassReachError`, a subclass of `Error`:
  `errorCode` (stable code), `error` (the serialized `ClientError` with its
  data, whose own `code` field is never overwritten), `userMessage` (the
  I-01 message) and a developer `message`; `isPassReachError` tests for it.
  wasm-bindgen generates the `.d.ts` file, including the error interface.
- Bytes (`SecretBytes`, passkey data) cross as `Uint8Array`
  (`serialize_bytes`), never as `number[]`; a 64 MiB attachment takes well
  under a second each way (smoke test).
- Values from JavaScript are checked when deserialized: an `Origin` with
  another scheme than `http`/`https`, an empty or malformed host, or port 0
  is refused with `InvalidInput`.
- The `fake` feature of `pr-wasm` is not a default. `just wasm` builds the
  release bindings without it and `tools/ci/check-no-fake.sh` fails if fake
  markers (sample credentials, the `fake` constructor) are in the artifact;
  `just wasm-fake` runs the same script with `--expect-fake`, which passes
  only if all three files exist and every marker is found, so a stale
  marker list cannot make the release check pass by accident;
  `just wasm-fake` builds the fake bindings for the smoke test
  (`just wasm-smoke`, Node) and the example page (`just wasm-example`,
  Chromium).
- Native builds do not enable the feature and do not compile serde, tsify or
  wasm-bindgen.


- Amendment 2026-12-14 (F-04 follow-up to SCR-08): `setPin` rejects with
  `Unsupported` (`feature` `pin-unlock`) while the constant
  `PIN_UNLOCK_OFFERED` is `false`, the owner default of SCR-08 (pending
  decision 2: no extension PIN, deviation from Z8). The bindings are the
  extension's only door to the core, so the refusal holds whatever the UI
  shows; `pr-client` keeps `set_pin` for clients that may offer it under
  the same rule. Reverting the default is flipping the constant.
  `unlockWithPin` and `removePin` stay: without a PIN they only report
  that none is set up. The smoke test checks the refusal.

## Consequences
- tsify brings serde-wasm-bindgen, js-sys and a few futures crates, and a
  second `syn` major version at build time; all are recorded in
  `supply-chain/config.toml` as exemptions with notes.
  The build-time-only crates (syn 2, bumpalo, rustversion, the
  wasm-bindgen and tsify macros, serde_derive_internals) stay
  `safe-to-deploy` exemptions: cargo-vet applies the deploy criteria to
  proc-macro and build dependencies of deployed crates, and lowering them
  to `safe-to-run` fails `cargo vet` under the current policy (tried in
  the F-04 fix round).
- Every crossing serializes; fine for UI-sized data (the 200-item list is a
  few hundred kilobytes at most). Large byte values are copied once.
- Until C-07 adds the real constructor, release bindings cannot create a
  client at all; that is intended.
