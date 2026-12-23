# 0805 — A password envelope from another device counts once it was opened here

- Status: accepted
- Date: 2026-12-23
- Work package: client
- Extends ADR 0726 and 0728

## Context
Every active device may put a new password envelope into the account chain (`pw_changed`).
The other devices cannot check it: only the password opens it. A device in wrong hands
could anchor an envelope that the user's password does not open. All devices took it over.
Revoking, rotating and the next unlock then failed with "wrong password" everywhere, so
nobody could remove the device that had done it.

## Decision
1. **A device remembers the last envelope that counts here** (store row
   `known-pw-envelope`): the one it was set up with, made itself, took over with new keys,
   or saw opened by a typed password. An envelope another device puts in its place for the
   same keys does not replace it until somebody has opened the new one here.
2. **Until then the known password still works for three things**: unlocking this device,
   setting the master password again, and removing the device that made the change
   (revocation, or a rotation without it). Every other proof (export, kit, a rotation that
   keeps that device) needs the password of the current envelope.
3. **The user is told.** `RealClient::password_changed_by` gives the signed entry. The
   extension and the CLI name the device and the date, and say what to do in both cases.
   The function is not part of the frozen API, like `items_with_password` (ADR 0719).

## Consequences
- After an honest change the old password still opens a device that knew it, until the new
  one was entered there once. Before, it stopped with the next sync. Whoever changes the
  password because somebody else knows it should enter the new one on every device.
- A device that joins after the change knows only the new envelope and cannot help.
- Not covered: a device that starts a *rotation* with another password. It decides which
  devices stay and has every key; the remaining devices take its envelope over with the
  new keys.
- Rejected: refusing `pw_changed` from other devices. The change would then have to be made
  on each device, and the server's copy could never be the current one.
- Tests: `tools/evil-server/tests/attacks/password.rs`, and
  `apps/extension/tests/ext/real-restored.spec.ts` on both browsers.
