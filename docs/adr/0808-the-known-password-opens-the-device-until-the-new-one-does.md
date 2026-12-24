# 0808 — The known password opens the device until the new one was typed there

- Status: accepted; what counts as opening an envelope is in ADR 0816; what a browser keeps in its files is in ADR 0830 (proposed)
- Date: 2026-12-23
- Work package: `spec/protocol.md` §4.2, §5.6, §8.2; client (SCR-22)
- Extends ADR 0722, 0726 and 0771, replaces decisions 1 and 2 of ADR 0805

## Context
A device of the account can put a password envelope in place whose password only it knows,
alone (`pw_envelope_hash`) or with new keys (a rotation). The others see that the envelope is
the one the chain names. Nobody but the user can tell whose password it takes. ADR 0805
solved the first case for the account, and left out the second: with new keys the devices
sealed their own keys under the new URK and deleted the old set. After the next lock the
user's password opened nothing, and everything on the device, unsent changes included, was
out of reach.

## Decision
1. **A device keeps the key set that counts there** (store row `known-keys`): the password
   envelope and the device keys sealed under its URK, and in a secure slot of its own the
   Account Secret Key that belongs to it. It is the set the device was set up with, made
   itself, or saw opened by a password typed there. Nothing another device does changes it.
2. **New keys are taken over as before** (ADR 0722), so that the device goes on syncing. If
   the envelope that came with them was not made here, the new URK is also stored under the
   device keys (row `held-urk`), in the same transaction. The known password opens the kept
   set, with it the device keys, and with them the newest URK. This needs no server.
3. **Typing the password of the anchored envelope once** makes that envelope the one that
   counts: at an unlock or for any proof. The old set, the old Account Secret Key and
   `held-urk` go. An unlock with the known password that meets new keys tries it on the new
   envelope too. After a rotation under the same password, the usual case, nothing is left
   to do or to show.
4. **What the known password can do until then:** unlock, read, change items, confirm access
   and export, set the master password again, and remove the device that put the new envelope
   in place (alone or with new keys). **What it cannot do:** show the emergency kit, make or
   remove a recovery code, remove another device, or renew the keys and keep that device.
   It cannot add a device by pairing either: the new device opens only with the anchored
   envelope. The answer then says that the newer master password is needed.
5. **The user is told** by `RealClient::password_changed_by`, now also for a rotation
   (`KeysRotated`), which device it was and when, and what to do in both cases.
6. The order on the disk is: secure slot of the kept set, then its row. Whoever writes them
   has just opened or made the new envelope, so a cut between the two leaves a set that the
   new password opens. A store without the row takes its present keys as the set that counts,
   before it takes others over.

## Consequences
- **After an honest change the old password still opens each device that knew it**, with all
  current data, until the new one was entered there once. This holds for the copy of a disk
  too. (Corrected by ADR 0830: in a browser the old password goes on opening the files of the
  profile, and copies of them, also after the new one was entered there.) Whoever changes the password because somebody else knows it enters the new one on every
  device, or removes the device. The settings and the handbook say so.
- The old password opens nothing at the server and on no device that joins later: for those
  only the anchored envelope counts.
- **What remains:**
  - A device that joins after the change, and the emergency kit, need the password of the
    anchored envelope. The user gets that back by setting it again on a device that knows the
    old one.
  - A device whose grant or key envelope was made useless as well (`spec/protocol.md` §5.6)
    keeps, reads and exports, but can neither set the password again nor remove anybody.
  - A client without a store knows only what it has in memory: after its lock the anchored
    envelope counts.
  - Between "revoke only" and new keys the removed device still knows the URK, as after every
    such revocation. The notice therefore advises new keys.
- Rejected: not taking the new keys over until the password was typed. The device would stop
  syncing after every honest rotation, and could not remove the device that did it, because
  that needs the newest keys.
- Rejected: a proof of the old password in the envelope. A hostile device that knows the
  URK and the envelopes can make any proof that does not need the user.
- Tests: `tools/evil-server/tests/attacks/password.rs`,
  `the_old_password_exports_nothing_once_the_new_one_was_typed` in
  `crates/pr-client/tests/real_rotation_order.rs`.
