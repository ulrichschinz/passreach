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
  objects; errors reject with the serialized `ClientError` (with `code` and
  the I-01 `message`). wasm-bindgen generates the `.d.ts` file.
- Native builds do not enable the feature and do not compile serde, tsify or
  wasm-bindgen.

## Consequences
- tsify brings serde-wasm-bindgen, js-sys and a few futures crates, and a
  second `syn` major version at build time; all are recorded in
  `supply-chain/config.toml` as exemptions with notes.
- Every crossing serializes; fine for UI-sized data (the 200-item list is a
  few hundred kilobytes at most).
