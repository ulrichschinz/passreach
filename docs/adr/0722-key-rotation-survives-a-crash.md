# 0722 — A key rotation can be cut off anywhere

- Status: accepted; decision 3 and the end of a rotation whose device is lost are superseded by ADR 0803, `epoch-keys` by the row `vault-roots` (ADR 0800)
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
   vault is below the epoch, together with the write-ahead record of ADR
   0121 if a cut confirmation of the kit left it. This also covers a device
   that takes a rotation over that is not complete.
2. **Order of the switch.** (a) in one transaction the new key set (epoch,
   password envelope, sealed device keys) as `meta/key-set/‖epoch` and the
   account chain that names the new epoch, with its pinned head (ADR 0725);
   the local password envelope of the old epoch stays; (b) the new ASK into
   the secure slot; (c) in one transaction the new device keys and local
   password envelope, and all key sets deleted. Until (b) the old
   set opens, from then on the new one. An unlock tries the envelopes on the
   disk with the ASK in the slot, so it always finds the set that fits; it
   then finishes the switch, also without the server, opens the vaults with
   it and takes a later rotation over like an unlocked device. (a) to (c)
   come before the keys change in memory, so a lock (ADR 0710) cuts none of
   them, and a disk that fails leaves the process with the keys it had. Sets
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
   elsewhere is on disk whenever the device keys are, and moves on with the
   stored chain (ADR 0726); that of a cut-off key set moves on the same way.
   A process that is unlocked with the keys of a chain it loaded earlier
   takes a later rotation over before it pulls. A locked process whose keys
   another process has replaced reads the secure slot again at the unlock.
7. A change of a record that cannot be read is sent if it was made on
   exactly the current revision.

## Consequences
- During a rotation the old account vault key is on the disk, sealed under
  the device keys. Whoever can open these can read the vault anyway.
- After any cut the device also opens without the server. If the server is
  restored to a time before the rotation right then, the device brings the
  rotation back, because the chain is on its disk since (a).
- If the password was changed on another device and the keys were rotated
  after that, a device that was locked all the time opens with the last
  password it knew; the next sync takes the new keys over (ADR 0726).
- A rotation whose device is lost before it uploaded the new personal vault
  key cannot be finished by another device; a new rotation is needed.
- Two processes that resume the same rotation at the same moment may both
  make a personal vault key. The guarded write (ADR 0721) lets one change of
  the item win before either is sent.
- Tests: `tests/real_lock_steps.rs` (a lock at every step); `a_rotation_killed_*`, `rotation_cut_off_*`,
  `resuming_a_cut_off_rotation_keeps_the_vault`,
  `a_take_over_cut_off_*`, `a_device_opens_after_a_rotation_elsewhere`,
  `a_locked_process_finds_the_keys_the_other_one_switched_to` in
  `crates/pr-client/tests/real_outbox.rs`;
  `a_rotation_cut_off_and_lost_by_the_server_comes_back` in
  `crates/pr-server/tests/restored_server.rs`; `key_order_tests` in
  `crates/pr-client/src/real/mod.rs`.
