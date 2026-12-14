# 0627 — C-04 fix round 1: exact page records, cut-offs ahead, early purges, singletons, defaults

- Status: accepted
- Date: 2026-12-14
- Work package: C-04
- Amends: ADR 0621 (snapshot cut-off above the head), ADR 0624 (early purge,
  singleton rule), ADR 0622 (merge compares values)

## Context
The first critique of C-04 found that a server could roll an item back by
adding a superseded record to a commits page (B1), that an early purge
dropped the item's content (M1), that a cut-off head above the server head
went unnoticed and the device's own commit dropped the pin (M2), and that
the replica broke the account-vault singleton rule of `spec/protocol.md`
§6.1 (M3). The rebase onto main also brought SCR-08's rule "Defaults:
writers omit them" (`spec/protocol.md` §7, ADR 0528 item 6). Decided by the
ranking security > data preservation > simple use > simple code > features;
spec/ is unchanged.

## Decision
1. **A commits page carries exactly one record per item whose latest op in
   the page no later commit of the page purges, and nothing else**
   (`spec/api.md` GET commits). A record of an earlier op, of a purged item,
   or a second copy is `RecordHashMismatch`; a missing one stays
   `RecordMissing`. Reading of `spec/protocol.md` §6.4 step 4 ("records of
   earlier ops in the page are checked only by the `state_root`"): those
   records are not delivered, so they are covered only through the
   `state_root`; it does not allow delivering them. `pr-format`'s
   `commits-records-match` is looser (any op's `(item, revision)`); the
   stricter part is pr-vault's.
2. **Defence in depth in the replica.** `Replica::apply_page` takes over a
   `PageOutcome` only if its records are exactly the state's (same revision
   and hash, one per item touched and not purged in the page), else
   `ReplicaError::Unverified` and nothing changes; `load_snapshot` checks the
   same. A record without a writer in the page is `Unverified` (no fallback
   to this device). `prepare_commit` refuses (`BuildError::StateMismatch`)
   to build on an item whose local record is not the state's, so a change is
   never based on content the state does not hold.
3. **Cut-off ahead.** A page that ends at the server head, an empty page at
   the local head, or a snapshot, while a pin lies above that head, is
   `VerifyError::CutoffAhead(head)`: the account chain recorded the vault at
   a higher head (the server checked `vault_heads` currency when it accepted
   the revocation, §5.3), so the server is behind or rolled back. It is not
   an `Untrusted` sub-code (a restore from backup, §6.9, produces it too);
   the caller shows `Restoring` and pulls again later. Nothing is taken over.
   A page that ends below the server head may leave a pin (more pages
   follow). This replaces ADR 0621's "a cut-off above the snapshot head is
   pinned".
4. **No commit at or below a pin.** `build_commit` refuses
   (`BuildError::PinAhead`) when the state holds a pin at or above the next
   counter: the commit there is fixed by the chain, so any new commit would
   fork it. Builders no longer drop pins.
5. **Early purge keeps a restorable copy.** A purge of a live item or of a
   tombstone younger than 180 days is still applied (validly signed; refusing
   it would stop the chain for an author fault) and reported in
   `early_purges`, and the item's last opened revisions are kept as a
   `RescuedItem` (`Replica::rescued`). The user restores it
   (`restore_rescued`: a new item, §6.1 re-creation, or a merge into the
   remaining singleton) or discards it (`discard_rescued`). Not automatic:
   every device that sees the purge would re-create its own copy. pr-store
   (C-05) persists the rescued items with the replica.
6. **Account-vault singletons** (`spec/protocol.md` §6.1) are handled in
   the replica, but only in a replica made with `Replica::account_vault`
   (pr-account/C-07 knows the account vault's id): in other vaults an item
   whose type happens to be `vault-keys`, `contact` or `account-settings`
   stays an ordinary item, so no user item is ever merged away. Kind and key:
   `vault-keys` by key 20, `contact` by key 40, `account-settings` alone. A
   local change to a purged singleton is merged (three-way if the base is
   kept, else without base) into the item of the same kind and key in the
   state (`PullReport::singleton_merged`); only if there is none is it
   re-created. After every pull, two copies are merged into the one with
   the smaller `item_id` and the other is deleted
   (`singleton_deduplicated`); all devices do the same, so their commits
   converge.
7. **Defaults are values.** The merge omits every documented default from
   B, L and R before comparing and from its result (`ItemBody` keys 4–7, 8,
   9, 12, 13, 14–18, 99; `Field` key 6 `null`; `Uri` key 2 `"host"`).
   Writing or dropping an explicit default is never a change and never a
   conflict; the rebase drops a merged change that differs from the remote
   revision only in spelling.
8. **Hygiene.** Identity copies the merge builds (URIs, tags, ids,
   `H(password)` pairs) are wiped on drop. `AuthorTable::add_device` refuses
   (returns `false`) a device already in the table, so a revocation is never
   cleared. `SnapshotPages::add` requires `next` to be the id of the page's
   last record (an empty page with a cursor is refused), as `spec/api.md`
   §1.8 says. The fuzz script checks with `cargo metadata --locked` that
   the committed `fuzz/Cargo.lock` is current before it builds.

## Consequences
- New typed outcomes: `VerifyError::CutoffAhead`, `BuildError::PinAhead`,
  `BuildError::StateMismatch`, `ReplicaError::Unverified`; new report
  fields `singleton_merged`, `singleton_deduplicated`; new `RescuedItem`.
- The vector file `tests/vectors/commits.json` gains cases for each new
  rule; T-01 should gain the matching attacks (listed for the coordinator).
- C-06/C-07 must construct the account vault's replica with
  `Replica::account_vault` and show `CutoffAhead` as `Restoring`.
