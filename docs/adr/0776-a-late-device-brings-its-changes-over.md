# 0776 — A device that comes too late brings its changes over

- Status: accepted
- Date: 2026-12-23
- Work package: client, `spec/protocol.md` §6.9 (SCR-20)
- Extended by: ADR 0777 (removed devices, lost removals, second process), ADR 0795
  (keys and contents only this device can read)

## Context
A device the others went on without holds commits that contradict the server's.
It refuses the server for good. The way out was: export, sign in as a new device,
import, compare, remove the old device. The spec's re-anchoring would have saved
the local changes as an export and dropped them; it was not implemented.

## Decision
1. Re-anchoring is one step with the master password: "bring changes over".
2. The client verifies the server's branch from genesis as a new device would,
   against the pinned `server_id`, and checks that it carries the same account
   keys. Then it merges its own state onto that branch with the normal three-way
   merge. What both sides changed becomes a conflict; nothing is dropped.
3. If the server lost the device's own `device_add`, the device joins again with
   the kit login, under the same id and the same device keys.
4. The old chain, vault state and outbox are replaced in **one** storage
   transaction, after everything was verified. A crash leaves either the old or
   the new state.
5. The password is the one the other devices use. If the device had changed its
   password on the lost branch, the older one is valid again afterwards.
6. It refuses, and says what to do instead, if the account keys differ (a key
   rotation on one side), if the local chain has removed this device, or if a
   device that the local chain has removed is active or has written on the server's
   branch. Re-anchoring must never let a removed device back in (ADR 0122).

## Consequences
- The user does not need export and import, except when the keys differ.
- A malicious server can offer an older branch and hope for the confirmation. It
  gains no secrets by that and loses the user no change, but it can undo a password
  change. Therefore never automatic, always with the password.
- Without durable storage the step is refused.
