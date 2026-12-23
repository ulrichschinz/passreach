# 0806 — An item at the last revision is skipped and named

- Status: accepted
- Date: 2026-12-23
- Work package: vault, client
- Extends ADR 0803 no. 2 (the same rule for a rotation)

## Context
A member device may write any revision above the last one, so also 2^64-1. After that no
revision is left for the item. `prepare_commit` failed on it, and with it the whole outbox:
one queued change of this item stopped every other change of the device. A rotation queues
all items again and could not finish.

## Decision
1. **Such an item takes no further change.** `set_change` refuses it; resealing,
   merging duplicates and the repair of damaged items leave it out.
2. **A change that is already queued becomes an item of its own** with the next sync, like
   an edit of an item that was deleted elsewhere, so nothing typed is lost.
   `prepare_commit` passes over what still names the old item instead of failing.
3. **It does not hold up a rotation.** The re-encryption leaves it out. Every device goes on
   reading it, because the key envelope hands the old vault roots on (ADR 0800).
4. **The security log names the item's writer**, once, in the sync that brings it.
5. The same holds for the items of the account vault, which the user never sees.

## Consequences
- The item can still be read and exported, but not changed. Without a queued change the
  client makes no copy by itself, because two devices would make two.
- Rejected: a limit for the jump between revisions. It would change the format, and a
  device after a long absence may jump far for good reasons.
