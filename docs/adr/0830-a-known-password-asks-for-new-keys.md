# 0830 — A password change asks whether somebody else may know the old one

- Status: accepted by the owner 2026-12-28; the known limit on copies of a browser profile is accepted for now, disks are to be encrypted
- Date: 2026-12-24
- Work package: extension, CLI, client; `spec/threat-model.md` §7 no. 20 (SCR-22)
- Corrects ADR 0808 on copies of a browser profile

## Context
ADR 0808, the threat model and the handbook said that the old master password opens a device,
or a copy of its disk, only until the new one was typed there. In a browser that is wrong.
PassReach replaces the rows of its store, but the browser does not clear the replaced ones
from its files. Measured after a password change, new keys, a lock, a restart and a sync:

| Replaced value | Chromium | Firefox | CLI (SQLite, `secure_delete`) |
|---|---|---|---|
| password envelope | whole | nearly whole | gone |
| device keys, sealed under the old URK | whole | whole | gone |
| old Account Secret Key | whole | gone (the old kit has it) | not looked for |

New keys do not change this for the profile itself. The old envelope opens the old URK, that
opens the old copy of the device keys, and these are still the keys of the device. Under them
lie the vault roots of all epochs. So **the old password and a later copy of the profile open
everything on the device, also after a password change with new keys.**

What new keys do achieve: a copy of the device made *before* gets nothing that is written
later, not from the server either, if this device renewed the keys itself. A copy of another
device that stays gets the new keys with that device's grant.

## Decision
1. The texts say so: threat model, handbook, settings and the note at the question.
2. Changing the master password asks whether somebody else may know the old one. "No" is the
   default, also at the end of a script's input, and changes nothing. With "yes" the existing
   renewal of the keys follows at once: its list of devices, the new kit, its confirmation.
3. `RealClient::change_known_password` writes the row `new-keys-due` with the epoch **before**
   the change, after a sync: if another device has renewed them meanwhile, the row must name
   those. `new_keys_due` is true until the chain has a newer epoch, whichever device made
   it. So every interruption leaves a password that opens and a reminder; from the renewal on
   the reminder of its kit takes over (ADR 0817). The row goes only if the client knows that
   nothing was changed (wrong password, password too short).
4. For a browser profile in other hands the handbook gives the way that does help: remove that
   browser from another device with new keys, and set it up again in a new browser profile.

## Consequences
- The extension asks for the new password once more, in the dialog with the devices that stay.
- If an older rotation still waits for its kit, that one is finished first and the reminder
  stays until the keys are renewed after the change.
- Rejected: clearing the files from the extension. Writing the object stores anew in one
  transaction left everything in Chromium's log; deleting the whole database left it in a
  table file. In Firefox both worked. Something that works in one browser is no promise.
- Open: sealing the vault roots under the URK instead of the device keys whenever this device
  made the envelope itself, or new device keys with each renewal. Either would make leftovers
  worthless after new keys, and is a change of the store or of the protocol.
- Tests: `crates/pr-client/tests/real_old_password.rs` (what leftovers and copies open),
  `apps/extension/tests/ext/real-old-password.spec.ts` (the profile files of both browsers),
  `real-known-password.spec.ts` and `crates/pr-cli/tests/known_password.rs` (the question).
