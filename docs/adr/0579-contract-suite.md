# 0579 — One contract suite for fake and real client

- Status: accepted
- Date: 2026-12-12
- Work package: F-04

## Context
F-04 acceptance: "an API test suite (`pr-client/tests/contract/`) runs
against the fake; the same suite must later pass the real implementation".

## Decision
- The suite is the integration test `contract` of `pr-client` (feature
  `fake`). Every test gets its client from a `Fixture` (`fresh`, `sample`,
  plus the sample account's password, invitation links, pairing code and
  kit) and talks only to `&dyn Client`.
- Futures are driven by a small `block_on` with a real thread-parking
  waker, so clients whose futures are not ready at once also pass.
- The sample-vault names the suite relies on (`Mail`, `Shop`, `Bank`,
  `Versand`, `Router`, …) are part of the fixture contract: C-07's fixture
  must provide the same sample vault, e.g. by importing it into a test
  account against the mock server (F-05).
- Error texts are checked against the I-01 Fluent files in both languages
  (ids exist, all variables supplied).
- Tests of the fake's own switches live in `tests/contract/fake.rs` and are
  not part of the contract.
- The suite runs natively. The WASM build of the same types is checked by
  the `pr-wasm` smoke test (Node), not by running the suite in WASM.

## Consequences
- C-07 adds a second fixture and runs every module except `fake.rs`.
