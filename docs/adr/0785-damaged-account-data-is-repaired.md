# 0785 — Damaged account data is repaired at once, and checked before a rotation

- Status: accepted for settings and contacts (1, 2, 4, 6); 3 and all about vault keys superseded by 0800, 5 by 0802 (SCR-22)
- Date: 2026-12-23
- Work package: C-07, R-02 (review of the client fixes, finding 1); SCR-21

## Context
An unreadable record marks its item as damaged and the previous revision stays
usable (`spec/protocol.md` §6.4). The user repairs an item by writing it again.
Nobody sees the items of the account vault, so nobody repaired those. The worst
case is the `vault-keys` item: any device can overwrite it, also one that is
about to be thrown out. New devices could still read the older revision, but a
rotation found no item to put the new personal key into, *after* the server had
switched to the new epoch. No device could write any more, and the new kit
opened nothing.

## Decision
1. **Repair on sight.** After every pull of the account vault the client writes
   the last readable revision of each damaged item back, and the same sync sends
   it. If the `vault-keys` item was deleted, it is created again from its last
   content. `real/mend.rs` holds all of this.
2. **A repair never wins over content.** Its merge base is the revision it
   writes, so whatever another device wrote there first replaces it without a
   conflict. Two devices that repair at once end with the same content.
3. **Check before the request.** Right before the rekey request is built, the
   client tries on a copy of the account vault that the new personal key can be
   written and sent, and that the server has the current one. If not, the
   rotation is refused and nothing has changed anywhere.
4. **A rotation repairs too.** Re-encryption takes the last readable revision of
   a damaged item, in both vaults. A damaged record without one keeps no
   rotation open: no key opens it, and only the user can delete it. A record
   whose key is missing still does. If the rotation cannot end, the error names
   the items and the devices that wrote them.
5. **An epoch the account does not have is damage.** A record under an epoch
   above the chain's waits for a key that cannot exist, so it is treated as
   damaged, not as locked.
6. **The user is told.** Each repair is an entry `AccountDataRepaired` in the
   security log of the device that repaired it. It names the device that wrote
   the unreadable record.

## Consequences
- A device that keeps writing unreadable records causes one entry per record and
  a commit in answer. The way out is to revoke it, which now works.
- An account that an earlier version left without a personal key for its epoch is
  repaired when the rotation is continued on the device that started it.
- Tests: `tools/evil-server/tests/attacks/damaged.rs`, the tests in
  `real/mend.rs`, `crates/pr-vault/tests/replica.rs`.
