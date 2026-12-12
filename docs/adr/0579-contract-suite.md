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
  `seeded(Scenario)`, plus the sample account's password, invitation
  links, kit and recovery code) and talks only to `&dyn Client`. Clients
  of one fixture share a server, so pairing is tested with two clients.
- `seeded` prepares what sample data cannot express: a conflict, a pending
  write, a damaged item, weak and reused passwords, an item 29 days and 23
  hours in the trash, each on a named sample item.
- Futures are driven by a small `block_on` with a real thread-parking
  waker, so clients whose futures are not ready at once also pass.
- The sample vault is published as neutral data,
  `tests/contract/sample-vault.json` (items with fields, addresses, tags,
  flags, app links, attachments; equivalent domains). The contract test
  `sample_data` checks that the fixture's sample account holds exactly
  that; C-07's fixture imports the file into a test account on the mock
  server (F-05). A fake-only test checks that the file is the fake's
  sample (`PASSREACH_UPDATE_SAMPLE=1` regenerates it).
- Error texts are checked against the I-01 Fluent files in both languages
  (ids exist, all variables supplied).
- Tests of the fake's own switches and of numbers only the fake fixes
  (four counted wrong passwords, 30-second pause, 12-character minimum, PIN
  words, 120-second tokens, clock-driven expiry) live in
  `tests/contract/fake.rs` and are not part of the contract.
- The suite kills the critic's behaviour mutants (round 1) and mutants of
  the round-1 fixes; the ones only the clock can reveal (capture and token
  lifetimes) are killed by `fake.rs`.
- The suite runs natively. The WASM build of the same types is checked by
  the `pr-wasm` smoke test (Node), not by running the suite in WASM.

## Consequences
- C-07 adds a second fixture and runs every module except `fake.rs`.
