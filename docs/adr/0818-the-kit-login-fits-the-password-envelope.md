# 0818 — The kit login fits the password envelope, and a kit is shown only then

- Status: proposed
- Date: 2026-12-24
- Work package: C-07, S-01 (SCR-23)
- Extends ADR 0122 and ADR 0725 (item 7)

## Context
The server lets a new device in with the kit if `k_auth` fits a verifier. A device noted "to be
set again" after its restore upload and did so at its next unlock, if the envelope was its own
newest one, not the server's. After a second restore a late device thus closed the kit login of
an account that went on without it (SCR-23). And "show emergency kit" asked for the password
that could have set a missing value, did not set it, and handed out a kit that did not work.

## Decision
1. A client sets the value only for the password envelope the server has now, and never while
   it does not trust the server, has forked or lacks the account's keys. The request names the
   envelope; the server decides.
2. The mark is turned round: `meta/k-auth-set` holds the hash of the envelope for which this
   device has set the value. It goes when a restore upload drops the value, when the server
   says that it has none, during a restore phase, and when the server refuses the value.
   Without a mark for the present envelope the value is set whenever the master password is
   proven, whatever it is asked for. So every device sets it once after this update, which
   repairs accounts that were hit; one request more per envelope and device.
3. "Show emergency kit" syncs first. If the value cannot be set, no kit is handed out, and the
   message `kit-not-yet` says why. A device that does not fit the server still shows it: it may
   be the only one left, its kit is needed to sign in again, and its status names the problem.

## Consequences
- Without a connection the kit is shown only if this device has set the value before.
- `meta/k-auth-due` of older versions is no longer read.
- **Open, for the owner:** "never while forked" in item 1 closes a way out. If a device was
  removed, the server is restored to a state from before, and the restore phase is ended there,
  every device in use can be forked and blocked because the removed one is back
  (`RemovedDevices`). If the check value is missing then, none of them sets it, and the kit
  signs nobody in; what is left is the export and a new account. Without that half of the rule
  the kit works there, and a device signed in with it can remove the old one again. The hash
  in the request alone already keeps a wrong value out. Seed 40055 of `final_loss.rs`
  (`PR_STEPS=100 PR_RESTORES=1`) shows it.
- Checked for the same pattern: every other write is tied to the chain head or the vault head
  (`chain`, `envelope`, `recovery`, `rekey`, `restore`, `commits`), names a new random id
  (`blobs`, `vaults`, `pairing`) or concerns only the caller (`logout`, its heads in
  `reconcile`; ending the phase requires the server's head).
- Tests: `crates/pr-server/tests/final_loss.rs`, `the_kit_login_is_repaired_and_never_broken`
  in `crates/pr-client/src/real/recovery.rs`, the contract tests, the plant
  `late-device-verifier`.
