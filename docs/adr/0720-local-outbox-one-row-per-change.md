# 0720 — Local outbox: one sealed row per change, the commit in flight

- Status: accepted; supersedes step 3 (outbox) of ADR 0680. The section
  "Migration" is superseded by ADR 0804 (a store of version 1 is refused)
- Date: 2026-12-22
- Work package: C-05, C-07 (findings B1, B2, B5 to B7, M5 to M7 of the vault review)

## Context
ADR 0680 stored the outbox as prepared commits: signed, sealed under the
vault key, chained on the stored head. An independent review showed that
this loses acknowledged changes:
- a prepared commit does not hold the content the change was based on, so
  after a restart a merge had to guess: edits became copies, deletions were
  dropped, an older value beat a newer one after a lost answer;
- it is sealed under a key that a key rotation replaces: afterwards the
  outbox could not be read, and the unlock failed;
- it was rewritten as a whole from memory, so a slow write erased a change
  acknowledged meanwhile, and one item that could not be encoded blocked
  every later save;
- when the stored pages did not verify, everything local was cleared.

## Decision

### What is stored
Table `outbox`, keys start with the vault id:

| Key | Value |
|---|---|
| `vault ‖ order (u64) ‖ random (16)` | one change of one item (`pr_vault::OutboxEntry`) |
| `vault ‖ ff×8 ‖ 00×16` | the commit in flight (`pr_vault::InFlight`) |

An entry holds the item id, the revision and the content the change is based
on, the new content, the vault head that base was read at (`seen`), and
hashes of up to 32 earlier contents of the same change (`lineage`). A row is
never altered: a newer version of a change is a new row, and the old row
goes in the same transaction.

The marker for the commit in flight holds the upload exactly as sent and the
content of each record in it.

Table `meta`: `vault-head/‖vault` is the newest verified head whose page was
stored (it never moves back, also when an older page is written late);
`outbox-generation/‖vault` see ADR 0721.

### Sealing
Rows are sealed under
`HKDF(device KEM seed, "passreach/v1/device-keys", "/local-outbox")`. The
device keys stay the same through every rotation and are open exactly while
the client is unlocked. The associated data names the account, the purpose,
the format version and the row's key, so a row opens only in its place. The
plaintext is padded to 1 KiB. The label register is frozen with `spec/`; a
label and a `LocalPurpose` of its own are proposed there.

### Sending
A commit is on disk as "in flight" before it leaves. Until a commit with its
counter is known, exactly these bytes are sent again and nothing else.
When a pull (or the answer) shows a commit with that counter:
- the same hash: what it holds becomes the *base* of later changes, it is
  never merged as a rival;
- another hash: it can never be accepted, the changes go into a new commit.

If this device's own upload turns up without the marker (another process
sent it), the lineage tells the same. For this the upload must be seen by
itself: a pulled page holds only the newest record of an item, so if another
device has written on top, the own commit is hidden. Therefore a pulled page
that begins with the commit in flight is taken over and stored in two parts:
that commit with the records it was sent with, then the rest. Before a pulled
page is taken over, the client looks for what other processes wrote.

### Merging
A change waits, visible but neither merged nor sent, while the replica is
behind the head it was made at. If a merge is impossible (above 256 KiB),
the item keeps the remote content and the local content becomes an item of
its own, counted as a conflict. An item that does not fit is refused before
anything changes (`TooLarge`).

If a row is read that the replica does not know, it is later than what the
replica holds of the item, with one exception: a change the user has made in
this process and that is not on disk yet is later than any row. That is also
so when the disk could not be read at the unlock and is read after a save.

### Reading
Stored pages are a cache. A page that does not verify is skipped, nothing is
deleted, the server fills the gap. A stored page is never taken as proof of
the server's newest head, so a revocation made elsewhere does not invalidate
it; if the stored pages end before the stored head, the next complete pull
has to contain that head, else the server is reported as rolled back: the
vault is open with what is there, the status says so, and nothing is sent.

An outbox row that does not open stays on disk and is reported by the
connection check. Neither it nor a failing disk keeps the user locked out:
online, the vault opens without it and the disk is read again at the next
save or sync.

## Invariants
1. A save is acknowledged only when its row is on disk. A later write never
   takes an acknowledged change back.
2. A row leaves the disk only in the transaction that stores what replaces
   it: a newer row of the same item, or the verified page that contains the
   change (or shows that it is void: a deletion of an item no commit holds).
3. At most one commit of a vault is in flight, and it is on disk before it
   is sent (if the disk takes it; else invariant 4 still holds).
4. An own commit that comes back never counts as someone else's change: an
   older value of a change does not beat a newer one.
5. A key rotation or a revocation, here or elsewhere, does not affect
   whether a row can be read.
6. Nothing local prevents the unlock while the server can be reached.

## Migration
The store schema is version 2. No table changed, but a version 1 client
would delete rows it does not know, so it must refuse the store. Rows with a
24-byte key are version 1 outbox pages. At the first unlock their records
are taken back with the head they were built on; they are deleted in the
transaction that writes them in the new format. Fixture:
`crates/pr-client/tests/fixtures/client-v1.sqlite3`, written by the last
version 1 client.

## Consequences
- The base content is stored a second time while a change is unsent.
- A disk with a damaged row keeps it for good; there is no function yet to
  list or discard such rows.
- A server that first refuses a commit and later applies it after all is
  handled by an ordinary merge: a conflict entry, no loss.
- Rejected: patching the prepared commits (a base and a second key would
  have been needed anyway); a key from the URK (changes in a rotation); a
  random key in `meta` (one more thing to seal and to lose).
- Tests: `crates/pr-client/tests/real_outbox.rs` (one test per finding, the
  migration, a kill between any two writes, random faults with two processes,
  a disk that fails now and then, a rotation and a revocation), `crates/pr-vault/tests/replica.rs`.
