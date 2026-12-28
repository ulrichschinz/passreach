# 0832 — A page goes to the disk only on the line of the stored head

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-24
- Work package: client, C-07 (final review, alarm of seed 51061)
- Extends ADR 0720, 0721 and 0777; decisions 3 and 4 narrowed by ADR 0835

## Context
Each process keeps the verified pages its disk refused and writes them later (ADR 0720).
A page may then lie below the stored head, because it may fill a gap. After a restore that
was wrong:

1. A process pulls commit 16 while the disk is full. Only its memory has the page.
2. The server is restored to a time before it. The others go on and make another commit 16.
3. A second process on the same disk stores the new 16 to 25. Its stored head is 25.
4. The first process saves anything. Its old page 16 takes the place of the new one.

No single write was torn; each was one transaction with the right generation. But the disk
now had a head whose history it did not have. An unlock showed only what came up to the old
commit 16; everything after it was missing from the list until the device was joined again.
The app offered that ("Bring changes over") and then refused it with `Rollback`, because the
device could not tell what it had seen.

If the process had sent its own change in step 1, its row in the outbox was deleted as well,
although the commit was lost on the server and never reached the disk.

## Decision
1. A process writes pages, and deletes the rows of changes that are done, **only if its own
   history contains the stored head**. Until then they stay in memory. A gap is therefore
   closed in one write, once the pull has reached the stored head.
2. If the memory is on another line than the disk, **the disk counts**. The process loads both
   vaults anew and lays its unsaved changes on them, as after another process has joined
   another branch (ADR 0777).
3. **A disk that already contradicts itself heals at the next sync.** If the server's history,
   verified from its first commit, contains the stored head, then nothing this device has seen
   of that vault is missing there. The other vault has to pass the same test (ADR 0835). The device takes that history and lays on it what the wrong page holds,
   with the same steps as "Bring changes over", but without asking: that question is for a
   server that lacks something the device has seen, and here the stored head proves it does
   not. The button works in this case as well.
4. If the server does not contain the stored head, nothing changes: `Rollback`, and the export.
   If it lacks something of the other vault, the first error stays, and "Bring changes over" with
   the password is the way out.

## Consequences
- A device whose pages are damaged and whose connection breaks before it reaches its stored head
  starts that pull again the next time.
- Decision 2 drops commits of other devices that only the memory of this process had. Their
  authors have them on their disks and bring them back (ADR 0776).
- Healing can bring back an older value as a conflict entry. No value is dropped without asking.
  What the wrong page changed counts as a change of this device, though: where it meets a
  deletion, the change wins as in every merge (`spec/protocol.md` §6.1), so an item that was
  deleted can be back, without a conflict entry.
- Known limit of decision 2: on a process whose memory is on the lost line, the user undoes a
  change of another device there (sets the password back to the one before, or deletes the item).
  On the line of the disk that change never happened. If its author joins later and brings it
  back, it counts as new: the item is there again, or the password is the changed one, without a
  conflict entry. The deletion or the old value would have to remember what it was made against,
  which the vault format has no place for. Until the author comes back, what the user did counts
  (ADR 0835); the password that was set back stays in the history.
- Joining writes both vaults under the guard of one (ADR 0777); this stays as it is.
- Tests: `a_page_of_before_a_restore_replaces_none_of_after` and
  `a_disk_that_contradicts_itself_heals` in `crates/pr-server/tests/restored_server.rs`. The
  harness `final_loss.rs` checks every disk after every step.
