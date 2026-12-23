# 0570 — Shape of the client API: object-safe traits with namespaces

- Status: accepted
- Date: 2026-12-12
- Work package: F-04

## Context
`04` §3.1 sketches the client API as `client.vault.list(…)`, `client.autofill.…`
and so on, "for UniFFI and WASM alike". F-04 must freeze it at G0 so that the
UI packages (E-00 and later) build against a fake while C-07 builds the real
client, and one contract suite (`pr-client/tests/contract/`) must run against
both. `05` §6 adds that every phase-2A core extension owns exactly one file
`crates/pr-client/src/features/<name>.rs`.

## Decision
- `pr_client::Client` is a trait; its namespaces are traits too
  (`Onboarding`, `Account`, `Vault`, `Autofill`, `PendingSaves`, `Passkeys`,
  `Totp`, `SyncApi`, `Devices`, `Sharing`, `Transfer`, `Generator`,
  `Diagnostics`, `Health`, `Conflicts`, `Templates`, `SettingsApi`), reached
  through `client.vault()` etc. Every trait is object safe: apps and the
  contract suite use `&dyn Client`.
- Additions over `04` §3.1 required by the F-04 card: `sigil`, `home_seal`,
  `autofill().classify`, `pending_save()`, `health().report`,
  `vault().history`, `conflicts()`, `templates().list`, `events()`.
- Additions from the F-04 critique, round 1: `Site` (web origin with an
  optional page address, or a verified `AppIdentity`) for `classify`,
  `candidates` and `remember_site` (`04` §3.1 `candidates(origin |
  app_identity)`); the existing device's half of pairing
  (`devices().pairing_status`, `devices().confirm_pairing`,
  `PairingReady`/`PairingCompleted` events, `08` §7.1 steps 3–5);
  recovery-code login, removal and status (`spec/protocol.md` §4.4); an
  ordered endpoint list (`AccountInfo.server_urls`, `Settings.server_urls`,
  `04` §3.2); `sigil_override` on items (`spec/protocol.md` §7.1 key 16);
  import as plan, apply, discard (C-09); `reanchor` returns its safety
  export; settings for the timeout action and the default match mode.
- Additions from the F-04 critique, round 2: `FillRequest.mode`
  (`FillMode`, chosen in trusted UI, ADR 0572); `DeviceInfo` (name and
  platform of this device, which the pairing hello authenticates and
  `device_add` records) for `create_account`, `pair_as_new_device`,
  `login_with_emergency_kit`, and as part of `NewDevice` for
  `login_with_recovery_code` on a device without account;
  `Passkeys::list(rp_id, origin)`; `ClientError::PairingAlreadyAnswered`
  (`AlreadySet`) and `ClientEvent::PairingRejected`. `inspect_invite` only
  parses the spec's link (`passreach:invite?u=&f=&t=`); the server alone
  knows whether an invitation is expired or used, so those come from
  `create_account` (`InviteInvalid`, `InviteUsed`) and `InviteExpired` is
  gone.
- `Origin` is valid by construction: only `http`/`https`, a checked host,
  normalised default port, also when it arrives from JavaScript. A host
  whose last label is numeric must be a canonical dotted-quad IPv4 address
  (as browsers deliver it); `127.1`, `0x7f.1` or `2130706433` are refused,
  so they cannot pass as names and bypass "IP addresses only `exact`"
  (`08` §6). Bracketed hosts must be IPv6 addresses and are written in
  canonical form. `AppIdentity::check` (package name, 64 hex digits) is
  applied by every function that takes a `Site` or `FillTarget`.
- `TimeoutAction::LockRequirePassword` locks and switches PIN and passkey
  (PRF) unlock off until the next unlock with the master password; then
  both work again. A lock by the user keeps them. There is deliberately no
  "log out" action that deletes local data: the vault on the device is the
  user's offline copy, and deleting it on a timer conflicts with data
  preservation (`04` §3.2). How C-07 suspends the PIN slot (`08` §10.1),
  for example by dropping the session wrap and restoring it at the next
  password unlock, is its choice.
- Recovery login stays allowed on a locked device with an account (the
  main case: password forgotten on one's own device). A kit given there
  must be this account's kit (`InvalidInput` otherwise, never silently
  ignored). Spec question: does such a device keep its `device_id` or get
  a new one through `device_add_recovery` (`spec/protocol.md` §4.4)?
  **Answered by SCR-08, ADR 0125:** it keeps its `device_id` if it is still
  active and its device keys open; otherwise it enrols anew.
- Pairing: an open pairing does not survive the lock of the existing
  device. If the existing device confirmed first and the new device then
  rejects the safety number, the hand-over is already done: under
  `spec/protocol.md` §9.1 step 4 the existing device uploads URK and ASK,
  sealed to the hello it confirmed, right after its own confirmation. A
  "no" from the honest new device then means the existing device
  confirmed someone else's hello, from someone who knows the pairing
  secret and now may hold the keys. Removing that device does not stop it
  (`docs/02` residual risk 9; "revoke only" is for devices that were
  surely locked), so the existing device gets `PairingRejected`, keeps the
  device in its list, and the UI leads to `Devices::revoke` with
  `WasUnlocked::Yes`, which rotates the keys (amendment 2026-12-13,
  critique round 3; before, the contract called the device "removed
  again"). Spec question for the spec job: the protocol has no message
  for that rejection (the mailbox carries only hello and hand-over, and
  "deleted after fetch" looks like "expired"); C-07 needs a `reject` call
  on the mailbox to deliver the event. If the spec job instead defers the
  hand-over until the new device confirmed, a late "no" cannot happen,
  `confirm_pairing` on the existing device simply waits or fails with
  `PairingMismatch`, and `PairingRejected` is never sent; the contract
  needs no change for that. **Answered by SCR-08, ADR 0124:** the
  hand-over waits for the new device's `PairingConfirm`; `PairingRejected`
  and the late-rejection path go (F-04 work item in SCR-08).
- Key rotation and the emergency kit (amendment 2026-12-13, critique
  round 3): every rotation makes a new Account Secret Key, so the old kit
  stops opening the account (`spec/protocol.md` §8.1, §9.2), and the old
  ASK may be deleted only after the user confirmed the new kit. The
  `Account` namespace therefore has `emergency_kit(proof)` (the current
  kit; also what the CLI's `emergency-kit` command shows, `04` §7),
  `rotation_state()` (the open rotation, for the reminder at every
  unlock) and `confirm_rotation_kit()` (which needs the new kit shown on
  this device first). `rotate_keys` resumes an open rotation instead of
  starting another (since SCR-15 only if it keeps the confirmed devices). `Onboarding::confirm_kit_stored` stays the setup step.
- "Revoke only" and the recovery code (amendment 2026-12-13, critique
  round 4): a revoked device that knows `recovery_auth` can enrol a
  helper through the identity login even with an honest server, so
  "revoke only" offers `recovery_revoke` and a new code (`docs/02`
  residual risk 9). `RevokeOutcome::offer_new_recovery_code` is `true`
  after `WasUnlocked::No` while a recovery code is set up; the UI then
  offers `create_recovery_code` (which revokes the old code) or
  `remove_recovery_code`. The client does not do this on its own: the new
  code must be shown to the user, and both need the master password
  (ADR 0572). The second half of residual risk 9 (the next rotation
  leaves out devices added after a "revoke only" without confirmation)
  is C-07's rotation logic and not visible in this contract.
- The contract has no logout. `lock()` keeps the device in the account
  and never fails because of the server; if a client ends its session,
  a repeated `POST /v1/auth/logout` that gets `401` counts as success
  (SCR-03 F-04 item 2, `spec/api.md` §1.9).
- The state machine has two independent axes: `LockState` (`NoAccount`,
  `Locked`, `Unlocked`) and `TrustState` (`Ok`, `ServerBehind`, `Restoring`,
  `ServerUntrusted{reason}`, `ServerIdentityMismatch`, `spec/errors.md` §2).
  "Server not trusted" is therefore not a lock state: local data stays usable
  in it, as the spec demands. `Status` bundles both with the connection and
  the pending-write and conflict counts that the status line needs.
- Identifiers are newtypes over lower-case hex strings, so they cross every
  binding as plain strings.
- A namespace trait is the seam for the phase-2A extensions: C-07's real
  client implements, say, `Generator` in `src/features/gen.rs` by delegating
  to `pr-gen`. Adding a function to a namespace is an API change (SCR).
  This reading of the `features/<name>.rs` seam of `05` §6 (one file per
  namespace implementation, not a separate plug-in interface) was accepted
  by the coordinator in the F-04 critique, round 1.
- Item types are templates over `fields[]` (`spec/protocol.md` §7.1); the API
  has no per-type structs.


## Amendment 2026-12-14: F-04 follow-up to SCR-08 (contract freeze for G0)
The F-04 and I-01 rows of `docs/scr/SCR-08-spec-job-2.md` ("Work for the
owning packages"), applied with as few API changes as possible, because the
public API freezes at G0. Each open point was decided by security > data
preservation > simple use > simple code > features.
1. **Pairing waits for the new device (ADR 0124).** `Devices::confirm_pairing`
   keeps its signature; after the proof it waits for the new device's
   `PairingConfirm` and hands over only on `accept = true` with a valid
   MAC. A "no", a bad MAC give `PairingMismatch`, the expiry or a lock of
   this device `PairingExpired`; nothing is handed over and no device is
   added. `Onboarding::confirm_pairing` stores the decision first, then
   waits (on `true`) or ends with `PairingMismatch` (on `false`).
   `ClientEvent::PairingRejected` and the late-rejection path are removed,
   and so is the contract test that asserted them; its replacement asserts
   that a "no" after the approval leaves no hand-over, no device entry, no
   log entry and no `PairingCompleted`. Removing a variant is the only
   incompatible change here; nothing outside the fake ever sent it.
2. **A rejection on the existing device reaches the new device as
   `PairingExpired`**, not `PairingMismatch` as the contract said before.
   The protocol has no message from the existing device to the new one
   besides the hand-over (`spec/api.md` §2.3 has no delete or reject), so
   a real client can only see the mailbox end. Security is unchanged (the
   keys never leave); simple use loses little (the user rejected on the
   other device and knows it). The fake ends the wait at once (ADR 0577).
3. **`AlreadySet` on the new device's own decision** is reported as the
   existing `PairingAlreadyAnswered` (no new variant): the new device
   aborts, waits for no hand-over and never takes the stored decision for
   its own; an identical decision is a repeat. The variant's text now says
   to cancel on the other device (`pair-taken`), which also fits a refused
   hello (`spec/protocol.md` §9.1 says the same for both).
4. **"The other device rejected" without a new variant.** `PairingMismatch`
   after this device's own `true` can only mean the other device said no,
   and after its own `false` the UI knows the cause; so its message is
   `pair-rejected` and the UI shows its own help after its own "no".
   A new variant would have changed the frozen error set for a case the
   caller can already tell apart.
5. **`SecurityEventKind::EmergencyKitShown`** (additive, ADR 0126): written by
   every call that hands out the kit, `Account::emergency_kit` and also
   `Onboarding::create_account` (the setup shows that kit, and §9.4 says
   "every time"); a refused proof writes nothing. The client cannot tell
   showing, printing and export apart, so the contract says the UI fetches
   the kit again for each and keeps no copy.
6. **`set_pin`:** at least 8 digits or a passphrase of at least 4 words
   (letters, separated by single spaces or hyphens; `spec/protocol.md`
   §11.2). The word separators are this contract's reading of "4 words";
   the spec fixes none. The rule moves from the fake-only rules into the
   contract (ADR 0576). "Not offered in the extension" is enforced in the
   extension's bindings, not in `pr-client`, which does not know which
   client it runs in (ADR 0575 amendment); the doc says so.
7. **Recovery login on an enrolled device (ADR 0125).** It keeps its
   `device_id` when active and its keys open under the recovered URK, else
   it enrols anew and revokes its old id only if still active. The
   `login_with_recovery_code` doc no longer says that every attempt
   counts: the code is opened against the bootstrap envelope first
   (`spec/protocol.md` §4.4), so **a wrong code reaches the server on
   neither path**; only an enrolment's identity login counts toward the
   limit, and a device that keeps its id never meets it. This is narrower
   than SCR-08's wording ("holds only on the enrolment path"): on that
   path, too, only right codes reach the identity login. No security loss
   (32 random bytes; the envelope is public through bootstrap). The
   contract test that counted wrong codes on a locked device now counts
   identity logins of new devices, and a new test covers the three
   branches.

## Consequences
- One trait object per namespace costs a vtable call; irrelevant next to
  crypto and I/O.
- The surface is large (17 namespaces) but each is small and mirrors a UI
  area, which keeps UI packages independent.
- Passkeys and sharing are provisional until C-11 and phase 4; their types
  carry that note.
