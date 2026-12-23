# 0790 — What a member device can write into the account vault

- Status: superseded by 0800 to 0802 (SCR-22), except 3 (what the last readable revision of an item is)
- Date: 2026-12-23
- Work package: C-07, R-02 (third review of the same subject); SCR-21
- Extends ADR 0770, 0785, 0786 and 0788
- Extended by: ADR 0795 (after a restore of the server)

## Context
Every active device can write any record into the account vault, also a device
that is about to be thrown out. The item that matters most there is
`vault-keys`. Three reviews found three ways to break the account with it, and
each fix handled one more status of a record. So here are the rules that hold for
**any** content, and one place that applies them.

## Rules
1. **Known keys stay.** A personal vault key this device has read from a revision
   the server had is never dropped or replaced, whatever comes later: a revision
   that does not open, one with another key, without the key, a deletion, a
   purge, an item of another type, a second item.
2. **Known keys go back.** If what the server has differs from what the device
   knows, it writes the item again, complete, in the same sync.
3. **The device is named.** Each such repair, and each unreadable record that
   cannot be repaired, is one entry in the security log with the device that
   wrote it.
4. **Removing a device with new keys works** after the sync that is part of it.
5. **No record keeps a rotation open for ever.**
6. **What can still become readable is left alone.** A record is *waiting* only
   if another active device can have its key. Then no repair, edit or deletion
   touches it.

## Waiting or damaged
A record without a key here is judged after each pull to the server's head, in
one place (`account_waits` and `personal_waits` in `real/mend.rs`). It waits if its epoch is in this range, else it
is damaged. `C` is the chain's epoch.

| Vault | Epochs that wait | Why |
|---|---|---|
| account | `C`; also `C-1` while a rotation is open and another active device joined before it | `C-2` and older are gone with the end of their rotation, `C-1` with this one; whoever joined later never had it |
| personal | `0..=C` while another device is active or the `vault-keys` item itself waits | keys are never dropped (0770), so a device that has read one brings it back |
| personal, only this device left | `C` while its key is not made yet | nobody else can bring one |

A damaged record is repaired from its last readable revision if there is one.
Without one it is ignored: it counts for nothing, neither for the end of a
rotation nor for keeping an old key. The judgement is made again each time, so a
key that does arrive opens the record all the same.

## Which key is right
Two devices can know different keys for one epoch: one joined after a hostile
device had exchanged the key. So every key ever seen for an epoch stays a
*candidate*, and a record is tried with all of them. One is the key of the epoch,
written into the item and used for sealing:

1. the candidate that opened the record with the lowest commit counter. The right
   key was in use first, and all devices see the same counters;
2. if none has opened anything: the one this device saw appear, that is with the
   item's first revision or in a revision after one without it;
3. else the one the server's item has now. A key without any use is not worth a
   dispute between two devices.

Records of the current epoch that opened with another candidate are sealed again.
As long as no key of an epoch has opened anything here, a personal record of that
epoch counts as waiting: the key may be the wrong one, not the record.

A key for an epoch above that of the record holding it is ignored and taken out.
Otherwise a device could plant the key of the *next* epoch, be thrown out, and
read everything written afterwards.

## Consequences
- Tests: `tools/evil-server/tests/attacks/vault_keys.rs` runs every kind of
  content before, during and after a rotation, up to a new device with the new
  kit. The tests of the single checks are in `real/mend.rs`.
- Limit: only the current revision of a record is delivered. If another honest
  device has edited an exchanged item before this one syncs, the log names that
  device.
- Limit: if a hostile device exchanges the key, writes all items anew under it,
  and a device joins before any other one syncs, that device may defend the wrong
  key. Both keep all candidates, so nothing is lost, but they write the item in
  turns until the next rotation has re-encrypted everything.
- A lost device that is still active keeps an unreadable item of the personal
  vault undeletable. Removing that device is the way out.
- Rejected: taking the newest key (gives the hostile device the choice), and
  deleting unreadable records of the account vault (after a server restore they
  can be the only copy of something).
