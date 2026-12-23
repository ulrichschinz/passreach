# 0765 — After a restore, an account waits for its devices

- Status: accepted
- Date: 2026-12-23
- Work package: server, `spec/protocol.md` §6.9 (SCR-18)

## Context
After a restore from a backup the server is behind the devices. A device that
never saw the lost commits could write first; the devices that hold them then
find a fork and refuse the server. The spec recommended to keep restored
accounts read-only "until a client of the account has reconciled", but did not
say how the server learns that. One client is not enough: the first one to
report may be exactly the one that lacks the lost commits.

## Decision
1. `passreachd restore` marks the restored database. The next opening (server or
   `passreach-admin`) puts every account into the restore phase, in one
   transaction with the removal of the mark. The mark is not acted on at the
   restore itself, because the database may be of an older release.
2. In the phase a device states the heads it has verified itself with
   `POST /v1/account/reconcile`. The server keeps this per device. A head it has
   with another hash is refused (`ChainConflict`, `HeadMoved`).
3. The server takes restore uploads of chain entries, and of each device commits
   and vaults up to the heads that device has stated, with exactly the stated
   hash at the end. Everything else that writes to the chain or a vault, and a
   new pairing, is `503 Restoring`. That is a 5xx because old clients keep their
   outbox and try again; a 409 would make them merge and push in a loop.
4. The phase ends when **every active device** of the server's chain has stated
   its heads and the server holds all of them. Devices that a restore upload
   brings back count, removed ones do not.
5. `passreach-admin accounts reopen ID|all --yes` ends it by hand, for lost
   devices and for a head nobody can bring back.
6. The phase and the statements are part of the state snapshot (version 2,
   ADR 0737, which no release has written yet) and survive a restart.

## What the client has to do
Not part of this change; without it a restored account stays read-only until
the administrator reopens it.
- After every device login and before it writes: send the verified chain head and
  vault heads. `false`, or `NotFound` from an older server: go on as always.
- `true`: pull, upload the missing entries (`POST /v1/account/restore`) and
  commits, send the heads again.
- `503 Restoring` on any change: keep it in the outbox, show the state, try again
  later or after an `event: chain`. Never `ServerUntrusted`.

## Consequences
- A forgotten device blocks the account until the administrator acts. The
  alternative, a time limit, would cause the fork this phase prevents.
- With the emergency kit alone (no device left) the administrator has to reopen
  the account first, because the new device needs a chain entry.
- A copied data directory or a machine snapshot carries no mark and starts no
  phase. The handbook says so.
- A device can keep its own account in the phase by stating a head nobody has.
  It holds the account's keys anyway.
- Tests: `tests/api-contract` (`restoring`), `crates/pr-server/tests/hardening.rs`
  (`a_restored_account_waits_for_its_devices`), `crates/pr-admin`.
