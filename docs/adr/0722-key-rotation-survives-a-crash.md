# 0722 — A key rotation can be cut off anywhere

- Status: accepted
- Date: 2026-12-22
- Work package: C-07, R-02 (finding B1 of the vault review)

## Context
After the server accepted a rotation, the device replaced its keys and only
then re-encrypted the vaults. Cut off in between, it no longer had the old
account vault key and could not read the item with the personal vault keys.
Resuming the rotation then wrote that item anew without the old key: the
personal vault was lost. The switch itself was not safe either: the Account
Secret Key lives in the platform's secure slot, the device keys in the
store, and no transaction covers both.

## Decision
1. **Old keys stay until the end.** Before a device replaces its keys, it
   stores the account vault keys of all epochs it holds in `meta/epoch-keys`,
   sealed like outbox rows (ADR 0720). They are loaded at unlock and deleted
   by the first sync after `rotation_end` when no record of the account
   vault is below the epoch. This also covers a device that takes a rotation
   over that is not complete.
2. **Order of the switch.** (a) the new key set (epoch, password envelope,
   sealed device keys) as `meta/key-set/‖epoch`; (b) the new ASK into the
   secure slot; (c) in one transaction the new device keys, account metadata
   and local password envelope, and all key sets deleted. Until (b) the old
   set opens, from then on the new one. An unlock tries the envelopes on the
   disk with the ASK in the slot, so it always finds the set that fits; it
   then finishes the switch, or takes a later rotation over right away. Sets
   are only deleted in (c): any number of cut-off switches in a row leaves
   the set of every ASK the slot may hold. (c) is guarded (ADR 0721) by the
   device keys read before (a); if another process has switched meanwhile,
   the switch starts over.
3. **The new personal vault key** is made only by the device that signed the
   rotation, only if the account vault does not have one yet, and only if
   the item with the old keys is readable. Otherwise the rotation stops with
   an error instead of replacing the item.
4. Nothing is sealed under a personal vault key before the account vault as
   the server has it contains that key.
5. Records this device cannot open count as not re-encrypted, so the
   rotation cannot be ended over them.
6. The password envelope a device needs to open its keys after a rotation
   elsewhere is stored whenever the vaults open and when the password is
   changed here, not only at an unlock with the password. A process that is
   unlocked with the keys of a chain it loaded earlier takes a later rotation
   over before it pulls.
7. A change of a record that cannot be read is sent if it was made on
   exactly the current revision.

## Consequences
- During a rotation the old account vault key is on the disk, sealed under
  the device keys. Whoever can open these can read the vault anyway.
- After a cut between (b) and (c) an unlock needs the server once, because
  the stored account chain does not know the new epoch yet. Without it the
  unlock says that the server cannot be reached, not that the password is
  wrong.
- If the password was changed on another device and the keys were rotated
  after that, a device that was locked all the time cannot open its keys: it
  needs the old password for its own envelope and the new one for the new
  envelope, and the unlock takes only one.
- A rotation whose device is lost before it uploaded the new personal vault
  key cannot be finished by another device; a new rotation is needed.
- Two processes that resume the same rotation at the same moment may both
  make a personal vault key. The guarded write (ADR 0721) lets one change of
  the item win before either is sent.
- Tests: `a_rotation_killed_*`, `rotation_cut_off_*`,
  `resuming_a_cut_off_rotation_keeps_the_vault`,
  `a_take_over_cut_off_*`, `a_device_opens_after_a_rotation_elsewhere` in
  `crates/pr-client/tests/real_outbox.rs`; `key_order_tests` in
  `crates/pr-client/src/real/mod.rs`.
