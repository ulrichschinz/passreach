# 0507 — Dependencies of the mock and the contract tests

- Status: accepted
- Date: 2026-12-12
- Work package: F-05

## Context
The card asks for axum and tokio, exact-pinned in the workspace table, with
cargo-deny passing and cargo-vet records.

## Decision
- Workspace table (exact pins): `axum =0.8.9` (default features off: no JSON,
  forms, query, tracing glue), `tokio =1.54.2` (features per crate), `hyper
  =1.13.1`, `hyper-util =0.1.22`, `http =1.6.0`, `http-body =1.1.0`,
  `http-body-util =0.1.5`, `bytes =1.12.2`; `sha2` was already there.
- The mock uses hyper and hyper-util directly for its own accept loop
  (ADR 0500); the contract tests use hyper-util's client instead of `reqwest`,
  which keeps TLS stacks and a second HTTP client out of the tree. The tests
  read the JSON vectors with a 200-line reader instead of `serde_json`.
- No CBOR crate (ADR 0501), no `rand`/`getrandom` (ADR 0500), no `hmac`
  (HMAC-SHA-512 is ten lines over `sha2`).
- cargo-vet: `policy.pr-mock-server` and `policy.pr-api-contract` require only
  `safe-to-run`, because neither ships. F-05 adds 38 third-party crates to
  `Cargo.lock` (counted as the package names in the lockfile that `main` does
  not have, without the workspace member `pr-api-contract`), and
  `supply-chain/config.toml` has exactly 38 exemptions at `safe-to-run` for
  them, each with a note naming what pulls it in. The HTTP stack also uses
  crates that were already in the tree: `memchr`, `proc-macro2`, `serde_core`,
  `serde_derive`, `smallvec`, `syn` and `unicode-ident` keep their existing
  `safe-to-deploy` exemptions, and `quote` is covered by an imported Google
  audit. The figure `cargo vet` prints ("N exempted") counts every exempted
  package of the whole workspace, not the F-05 additions, which is why it is
  larger. `passreachd` will need `safe-to-deploy` audits or imports for the same
  crates (axum, tokio, hyper, …) when S-01 adds them.
- cargo-deny passes unchanged (all licences on the allow list; duplicate
  versions only warn).

## Consequences
The workspace lockfile now contains the HTTP stack; S-01 will reuse the same
pins. The exemptions are debt for S-01: import audits (e.g. from Mozilla,
Google, Bytecode Alliance) or audit before deploying.
