# 0727 — A stored device is never replaced

- Status: accepted
- Date: 2026-12-23
- Work package: C-05, C-07 (open point of the vault review)

## Context
Unsent changes are sealed under the device keys (ADR 0720). Creating an
account, a kit login, a recovery login and a pairing wrote new device keys
over whatever the store held. The client only checked whether it had an
account in memory. If the stored one had not been loaded, or could not be
(for example because the Account Secret Key was missing from the secure
slot), a kit login on the same store made every unsent change unreadable
and reported success.

## Decision
1. The four ways to set a device up refuse with `AccountExists` if the store
   holds a device or an outbox row, readable or not. They check before they
   ask the server for anything, so no second device appears in the account.
2. The write itself is guarded (ADR 0721): two processes cannot both set a
   device up in one store.
3. The error is the one the interfaces explain already: use another data
   directory. The old one stays as it is and can be repaired or read later.

## Consequences
- A device whose store cannot be loaded signs in again with a new data
  directory; in the browser, with a new profile or after removing the
  extension, which deletes the old data knowingly.
- Rejected: allowing it if the outbox is empty. The store may still hold the
  only copy of commits a restored server lacks (ADR 0725) or of the keys of
  a cut-off rotation (ADR 0722).
- Tests: `a_new_login_never_replaces_a_stored_device` in
  `crates/pr-client/tests/real_offline.rs`.
