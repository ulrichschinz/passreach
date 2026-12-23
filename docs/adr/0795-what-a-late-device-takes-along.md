# 0795 — What a late device takes along to the other branch

- Status: 3 and 5 accepted; 1, 2 and 4 superseded by 0800 (no vault key lies in a record any more, SCR-22)
- Date: 2026-12-23
- Work package: client, `spec/protocol.md` §6.9 (SCR-20, SCR-21)
- Extends ADR 0776, 0777 and 0790

## Context
ADR 0776 replaces the branch of a late device by the server's. ADR 0790 keeps every
personal vault key a device has read, and the last readable revision of every item.
Each was right alone. Together they had gaps:

- The keys and older revisions a device has read live in its stored commits. Joining
  replaces those. If the `vault-keys` item on the server's branch was damaged, exchanged
  or gone, the late device lost with the old branch what could have repaired it.
- In the restore phase the server is incomplete. What looks damaged or missing may only
  not be back yet, and nobody can write a repair.

## Decision
1. **The keys come along.** In the transaction that replaces the branch, the device
   stores every personal vault key it has read on the old one, sealed under its device
   keys (row `kept-keys`). They count as seen on the new branch, over a restart and for
   a second process as well.
2. **With them comes their first use**, if it lies before the fork: the lowest counter
   of a commit both branches have with a record the key has opened. So the rule of
   ADR 0790 for the right key gives the same answer as on the other devices. A use after
   the fork proves nothing there and is dropped.
3. **Readable content comes along.** An item that nobody can read on the server's branch,
   but this device can, is written again with its last readable content. It counts as an
   unchanged item: whoever has changed or repaired it there wins.
4. **The device that took the keys away is named** in the security log when joining,
   since the new branch alone does not show that they were ever there.
5. **Nothing is judged in the restore phase.** The account vault is not repaired and no
   record is called damaged. Everything read before stays readable. Both follow with the
   first sync after the phase.

## Consequences
- Tests: `tools/evil-server/tests/attacks/restored.rs` (against passreachd's own
  restore) and `crates/pr-server/tests/restored_server.rs`.
- Joining is still refused if the account keys differ (ADR 0776).
- A backup from before a rotation has lost the grants for devices that had not followed
  yet. If the rotation comes back, such a device stays readable and names the way out:
  export, sign in with the new kit, import (ADR 0771).
- Rejected: carrying the keys only as an unsent change. A client does not trust its own
  unsent `vault-keys` item as a source of keys, and a stop before the upload would have
  lost them.
