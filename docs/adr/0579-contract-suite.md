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
  (four counted wrong passwords, 30-second pause, 12-character minimum,
  120-second tokens, the 64-token store) live in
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

- Amendment 2026-12-13 (SCR-03 alignment): `Fixture::server(condition)`
  switches what the shared server does (`ServerCondition`, documented
  in `tests/contract/main.rs`; C-07 backs it with the mock server's
  switches and T-01 cases). `server.rs` holds the tests of SCR-03's F-04
  list: `SnapshotUnexpected` within 89 days and for an equal snapshot head,
  re-checked at every sync and cleared from 89 days on; Restoring for a
  head in a snapshot gap (local changes wait), ServerBehind reported
  otherwise; `CommitGap`/`ChainGap` for an empty page below its head, and
  `GenesisMismatch`/`ChainGap` for a bootstrap that withholds the chain;
  dropped session tokens with and without a busy source; lost and racing
  responses to an Enroll append (one device) and to `POST /v1/accounts`
  (same account, the invitation consumed). `onboarding.rs` checks that a
  recovery code stays valid after use and that a rotation invalidates it
  (`spec/protocol.md` §4.4). Not covered, because no API call can show
  it: a repeat of `POST /v1/accounts` after the invitation expired (the
  repeat happens inside one call), at most one re-authentication per
  `429` episode (needs a per-device limit the fixture cannot reach), the
  snapshot restart bound (5) and a missing last-pull time (the sample
  account always has one).

- Amendment 2026-12-13 (critique round 3): new contract tests
  `a_key_rotation_replaces_the_emergency_kit` (the old kit no longer
  logs in, the new kit and its link do; the rotation stays open until the
  shown kit is confirmed; another device sees it),
  `a_late_no_on_the_new_device_leaves_a_device_to_revoke_with_rotation`,
  `a_short_new_password_is_refused_before_the_code_is_tried`,
  `a_recovery_login_ends_the_suspension_of_quick_unlock`,
  `recovery_code_attempts_are_rate_limited` (onboarding.rs) and
  `a_recovery_login_is_refused_while_the_server_is_untrusted`
  (server.rs). The "rotated out" case of
  `an_old_recovery_code_does_not_open_the_account_on_a_new_device` uses
  the new kit, so it does not depend on what an old kit does. Offline
  cases, which the fixture cannot switch, are fake-only tests: a recovery
  login offline fails with `Offline`, and an offline sync keeps a
  `SnapshotUnexpected` warning.
- SCR-03's F-04 list, items not shown by a test: item 2's logout clause
  is ruled out of the contract (no logout; `Client::lock` documents the
  rule for C-07), item 3 does not apply (the contract names no snapshot
  cursor), and item 6 is C-07's transport work except what a caller sees:
  `events()` delivers only `ClientEvent`s, and the errors of
  `Vault::attachment` (`NotFound`, `AttachmentDamaged`,
  `Server { code: "Forbidden" }`) are documented. No fixture switch makes
  a blob incomplete, short or forbidden, so they are not tested.
- Amendment 2026-12-13 (critique round 4): new contract tests
  `a_pin_or_passkey_proof_reaches_no_account_secret` (the kit, a new or
  removed recovery code, a rotation and a revocation refuse both
  quick-unlock proofs with `InvalidInput` and use up no PIN attempt;
  ADR 0572), `revoke_only_offers_a_new_recovery_code_while_one_is_set_up`
  (misc.rs), `a_kit_login_needs_the_password_set_last_on_any_device` and
  `a_device_enrolled_elsewhere_is_in_every_device_list` (onboarding.rs).
- Amendment 2026-12-13 (pre-merge check): new contract test
  `only_the_master_password_approves_a_pairing` (onboarding.rs: in a PIN
  session, PIN, passkey and a wrong password do not approve the
  hand-over, nothing is handed over, the pairing stays open, no PIN
  attempt is used; the master password then approves it; an abort needs
  no proof). `a_pin_or_passkey_proof_reaches_no_account_secret` also
  covers `set_pin` and `register_platform_key` (ADR 0572).


- Amendment 2026-12-14 (F-04 follow-up to SCR-08): `Fixture` gains
  `foreign_pairing_decision(link, accept)` (C-07: a raw
  `PUT /v1/pairing/{id}/confirm` with a valid MAC against the mock), and
  the suite gains `join` (two futures driven together, the two halves of
  a pairing) and `still_waiting`. Replaced:
  `a_late_no_on_the_new_device_leaves_a_device_to_revoke_with_rotation` by
  `a_no_on_the_new_device_after_the_approval_hands_nothing_over`;
  `recovery_code_attempts_are_rate_limited` by
  `recovery_logins_on_new_devices_are_rate_limited`. New:
  `a_decision_someone_else_stored_first_aborts_the_new_device`,
  `every_showing_of_the_emergency_kit_is_logged`,
  `a_recovery_login_on_an_enrolled_device_keeps_its_device_id`; the PIN rule
  table moved from `fake.rs` into `quick_unlock_methods`. Seven planted
  faults in the fake (hand-over without or against the decision,
  `AlreadySet` ignored, kept id always or counted, no kit log, old PIN
  rule) each fail at least one of these tests.

## Consequences
- C-07 adds a second fixture and runs every module except `fake.rs`.
