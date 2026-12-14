# 0624 — The local replica: outbox, merge on pull, purge, damaged and locked items

- Status: accepted
- Date: 2026-12-14
- Work package: C-04

## Context
The card asks for tombstones and purging, damaged items (author errors)
separate from server errors, and mixed epochs. Convergence has to be shown
on devices, not only on item merges. Persistence is C-05's, transport and
retries C-06's.

## Decision
- `Replica` (in memory) holds the verified `VaultState`, the current record
  and its status per item (`Open(content)`, `Damaged { by_device, damage }`,
  `Locked { epoch }`), the last 10 opened revisions per item, the outbox
  (base revision, base content if readable, new content) and the verified
  commit hashes (for `check_ancestor`). It only takes over what
  verification produced.
- **Merge on pull:** an outbox entry whose item changed remotely is merged
  three-way against its base (no base: without base) and rebased onto the
  remote revision; if the result equals the remote content it is dropped.
  A locked remote revision keeps the change waiting (no commit for that
  item until the key arrives); a damaged one is replaced by the local
  change.
- **Purge:** `prepare_commit` purges tombstones whose creating commit is at
  least 180 days older than the new commit's time. A purge seen in a pull
  that removes a live item or a younger tombstone is reported
  (`early_purges`, an author error) and applied: the commit is validly
  signed, and refusing it would stop the chain for a fault the server did
  not make. An outbox change to an item purged meanwhile is re-created under
  a fresh `item_id` (§6.1); an outbox tombstone of it is dropped.
- **Re-encryption** (rotation step 2) is an explicit `queue_reseal(epoch)`;
  such entries are kept although unchanged and dropped once the item's
  record reaches the epoch.
- A commit holds at most 500 records and about 7 MiB of record bytes; the
  rest goes into following commits.
- **Not in pr-vault:** the account-vault singleton rule of §6.1 (merge a
  change to a purged `VaultKeysBody`/`ContactBody`/`AccountSettingsBody`
  into the item of the same kind, deduplicate two copies). Which vault is
  the account vault and its kinds are C-07's knowledge; pr-vault offers
  `merge_content` for it. Recorded as open for C-06/C-07.

## Consequences
- The convergence property test runs three replicas against an honest
  in-memory server with random offline work.
- pr-store persists `VaultState` (with pins), records, outbox and history;
  the in-memory type is the reference behaviour.
