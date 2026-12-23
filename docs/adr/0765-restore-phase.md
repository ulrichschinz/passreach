# 0765 — After a restore, an account waits for its devices

- Status: accepted; decision 4 changed by [ADR 0775](0775-a-person-ends-the-restore-phase.md)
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

## What the client does
- After every device login, before it writes: it sends the verified chain head and
  vault heads (`RealClient::state_heads`). `false`, or `NotFound` from an older
  server: it goes on as always. If the disk could not be read it states nothing;
  a head stated too low could end the phase too early.
- `true`: it pulls, which uploads the missing commits, and sends the heads again.
  While the answer stays `true` it sends nothing new: the changes wait in the
  outbox, an explicit sync ends with `Restoring`, the trust state is `Restoring`,
  and the user is told to unlock the other devices. Never `ServerUntrusted`.
- An unlock during the phase succeeds and shows the same state.
- `ChainConflict` or `HeadMoved` as the answer is not judged on its own: the
  verified pull proves a fork or not.

A client states its heads after a **login**. Sessions are part of the snapshot, so
a device with a token from before the backup would have no reason to log in. The
restored server therefore ends every session and enrolment token when it begins
the phase; the client then logs in by itself.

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
  (`a_restored_account_waits_for_its_devices`), `crates/pr-admin`, and client and
  server together in `crates/pr-server/tests/restored_server.rs`
  (`a_device_that_missed_the_lost_changes_waits_for_the_others`,
  `passreachds_own_restore_after_a_key_rotation`).
