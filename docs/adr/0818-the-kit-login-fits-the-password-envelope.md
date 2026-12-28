# 0818 — The kit login fits the password envelope, and a kit is shown only then

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-24
- Work package: C-07, S-01 (SCR-23)
- Extends ADR 0122 and ADR 0725 (item 7)
- Corrected by ADR 0836: the server cannot check the value, and the mark is not enough

## Context
The server lets a new device in with the kit if `k_auth` fits a verifier. A device noted "to be
set again" after its restore upload and did so at its next unlock, if the envelope was its own
newest one, not the server's. After a second restore a late device thus closed the kit login of
an account that went on without it (SCR-23). And "show emergency kit" asked for the password
that could have set a missing value, did not set it, and handed out a kit that did not work.

## Decision
1. A client sets the value only for the password envelope the server has now, which it looks up
   in the server's verified chain. The request names the envelope; the server decides, and
   compares and sets in one step. The value comes only from opening that very envelope: the key
   that opens it and `k_auth` follow from the same root (password, salt, Account Secret Key), so
   there is one right value, and every honest device sends it. A device that has forked or is
   blocked may therefore set it. It may even have to: see below. The server cannot tell the
   right value from another one, so a hostile device of the account can set any (ADR 0836).
2. The mark is turned round: `meta/k-auth-set` holds the hash of the envelope for which this
   device has set the value (since ADR 0836 also the last removal of a device). It goes when a restore upload drops the value, when the server
   says that it has none, during a restore phase, and when the server refuses the value.
   Without a mark for the present envelope the value is set whenever the master password is
   proven, whatever it is asked for. So every device sets it once after this update, which
   repairs accounts that were hit; one request more per envelope and device.
3. "Show emergency kit" syncs first. If the value cannot be set, no kit is handed out, and the
   message `kit-not-yet` says why. The mark does not count here (ADR 0836). A device that does not fit the server still shows it: it may
   be the only one left, its kit is needed to sign in again, and its status names the problem.

## Consequences
- Without a connection the kit is shown only if this device has set the value before, and then
  with the note that the server has not confirmed it (ADR 0836).
- `meta/k-auth-due` of older versions is no longer read.
- A first version of item 1 forbade this to a device that has forked. That closed a way out:
  if a device was removed, the server is restored to a state from before, and the restore phase
  is ended there, every device in use can be forked and blocked because the removed one is back
  (`RemovedDevices`). The upload before that may have dropped the value, and nobody would set it
  again. Now the kit signs a new device in, which removes the old one, and the others can join.
- A device that does not fit the server may not hear that the value is gone. It ignores its own
  mark and sets the value each time the master password is proven.
- Checked for the same pattern: every other write is tied to the chain head or the vault head
  (`chain`, `envelope`, `recovery`, `rekey`, `restore`, `commits`), names a new random id
  (`blobs`, `vaults`, `pairing`) or concerns only the caller (`logout`, its heads in
  `reconcile`; ending the phase requires the server's head).
- Tests: `crates/pr-server/tests/final_loss.rs`, `a_blocked_device_shows_a_kit_that_works` in
  `crates/pr-server/tests/restored_server.rs`, `the_kit_login_is_repaired_and_never_broken`
  in `crates/pr-client/src/real/recovery.rs`, the contract tests, the plant
  `late-device-verifier`.
