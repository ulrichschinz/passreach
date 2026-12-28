# 0835 — Healing by itself needs both vaults, and unsent work keeps its base

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-26
- Work package: client, C-07 (checks of the release candidate, local store and security)
- Extends ADR 0720, 0725, 0777 and 0832

## Context
The checks of ADR 0832 found four faults and several rules without a test.

1. **A way around the fork check.** Healing takes over both vaults, but looked for the stored
   head only in the damaged one. With one page missing in one vault, a sync that met a fork in the
   *other* vault took the forked history over without asking, and the status stayed `Ok`.
2. **Unsent work lost against what the user had seen.** Healing compared every unsent change from
   the point where the damaged pages leave the server's history. A deletion or a password set
   back, made after a newer change, had an older base there and lost against that change without
   a conflict entry.
3. **A dead end.** The server took an entry of the account chain (a new password, a removal), the
   disk refused it, and the server was restored to a time before. The entry was only in memory,
   and its original form nowhere: every sync said `Restoring`, and joining was refused, until the
   program was ended. The same happened to a chain read at the start with a full disk.
4. **The wrong base after a reload.** If a process loads the disk anew because its memory is on
   the lost line (ADR 0832), its unsaved changes were merged against a revision only that line
   had. A deletion lost against the older content of the disk, and a new password became the
   conflict entry of the old one.

## Decision
1. **Healing by itself requires for both vaults that everything this device has seen is part of
   the server's verified history**: what the replica holds, or the stored head it does not reach.
   It is checked in the write gate, after the last look at the disk. Else the first error stays
   and nothing changes. "Bring changes over" is as before: the password is the consent.
2. While a vault owes its stored head, a join first lays on what the commits beside the server's
   history changed, compared from the fork on, and then the rows of the outbox with the base they
   were stored with.
3. If the disk refuses the bootstrap pages of a newer chain, they stay in memory until the disk
   has the chain. A server that lost the entries gets them from there. No new state is written.
4. The base of a change laid on another branch is the newest revision both branches share, if the
   branch has not gone beyond it; else, as before, the content the change was made on.

## Consequences
- If one vault is damaged and the server lacks something of the other one (a copy put back
  without a restore phase), healing does not start by itself. The owner uses "Bring changes over".
- After the dead end of point 3 the device sends the entry and then syncs, or offers to join. The
  new password counts, as it would have without the restore.
- If the program ends while the disk is still full, the entry is gone, as before: the client had
  reported the change as failed.
- While a key rotation is open, a damaged disk does not heal; it does after the rotation.
- An unsent change that was not saved on the disk either keeps the old comparison from the fork.
- The known limit of an undone change whose author returns is described in ADR 0832.

## Rules that are only a second barrier
Removing them one at a time changes no result, for these reasons:
- *The marker of a commit in flight is kept while the memory is beside the disk* (ADR 0832,
  decision 1). The marker matters only while nobody knows a commit with its counter. A process
  sends only from the server's head and only if it owes no stored head, and it writes the marker
  in one transaction with all pages before it. So a stored head that is not in its history has
  the counter of the marker or a higher one: the disk itself says what became of that commit,
  and whoever reads it judges the marker anew. The row of the change is what protects the
  change; it is kept as well, and that has a test.
- *Healing only with the keys of the chain's epoch.* `blocked` opens the key envelope of the chain
  with the held key and refuses if that fails.
- *Healing only if a page is owed.* Without one, decision 1 lets healing take over only a history
  that holds all this device has seen, under the same account chain.

## Tests
- `tools/evil-server/tests/attacks/healing.rs`: forks of either vault, with and without damage in
  the other; `a_damaged_vault_and_one_ahead_leave_a_way_out`.
- `crates/pr-server/tests/restored_server.rs`: `healing_*`, `a_process_with_a_newer_chain_spares_the_disk`
  and `..._forked_chain_...` (the pages, the rows and the pages in memory of ADR 0832),
  `an_entry_the_disk_refused_is_no_dead_end`, `a_chain_read_at_the_start_with_a_full_disk_is_no_dead_end`,
  `*_on_the_lost_line_counts`, `a_longer_line_in_memory_gives_way_to_the_disk`,
  `commits_of_a_removed_device_do_not_hinder_healing`, `commits_the_disk_refused_are_sent_again`,
  `a_removal_never_hides_commits_only_the_memory_holds`. `healing_keeps_what_is_saved_meanwhile`:
  a change made during healing is not replaced by an older one from the disk.
- `a_late_page_does_not_move_the_stored_head_back` in `crates/pr-client/src/real/outbox.rs`.
- Every fix and every rule above that is not a second barrier was removed once; at least one of
  these tests or of ADR 0832 failed each time.
