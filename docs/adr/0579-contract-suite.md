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
- `Fixture::advance(secs)` moves the clock of every client the fixture
  made (C-07 backs it with an injected `Platform::now` and the mock
  server's clock). `fixture()` returns a new fixture per call, so a test
  that moves time makes all its clients from one fixture and other tests
  are not affected. The clock-driven rules are contract tests
  (`time.rs`, pairing expiry in `onboarding.rs`): token expiry, idle lock
  dropping tokens, plans and captures, capture expiry, the timeout
  action.
- Tests of the fake's own switches and of numbers only the fake fixes
  (four counted wrong passwords, 30-second pause, 12-character minimum, PIN
  words, 120-second tokens, the 64-token store) live in
  `tests/contract/fake.rs` and are not part of the contract.
- The published sample vault includes the passkeys (relying party and
  user name), so the passkey view and passkey tests are not vacuous for a
  client that imports it.
- The suite kills the critic's behaviour mutants of rounds 1 and 2 and
  the fixer's mutants of the fixes of both rounds, none of them only in
  `fake.rs` unless the rule is fake-only (token and plan caps). Two are
  equivalent and documented: R34 (without the `@` check a user-info
  authority still fails, because `@` is no host character) and N20
  (without the check line, a wrong password still turns the stand-in
  export into bytes that are not UTF-8 or not its line format, ADR 0577).
- `just coverage` gates pr-client at 90 % twice: as a whole and without
  `src/fake`, so the fake cannot carry the real code's coverage.
- The suite runs natively. The WASM build of the same types is checked by
  the `pr-wasm` smoke test (Node), not by running the suite in WASM.

## Consequences
- C-07 adds a second fixture and runs every module except `fake.rs`.
