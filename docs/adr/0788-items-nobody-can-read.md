# 0788 — Items nobody can read can go, and deleted ones do not come back

- Status: accepted; which records can still become readable: 0790
- Date: 2026-12-23
- Work package: C-07, CLI, extension (review of the client fixes, findings 3, 5)

## Context
An item without any readable revision could be deleted by a direct call of the
client API only. The CLI and the extension go through the trash, and the trash
is a field of the content nobody can read. Second, an unreadable record written
over a deletion brought the deleted content back into the list.

## Decision
1. Such an item has no name and names the device that wrote it. The CLI deletes
   it with `rm --forever` directly; plain `rm` points there. The extension offers
   "Delete for good" with its question, and nothing else.
2. The replica remembers that the last readable revision of an item was its
   deletion. An unreadable record over it is listed as unreadable. The old
   content is not usable, not repaired and not re-encrypted.

It stays listed because someone wrote something there after the deletion: the
user should see that, and who it was.

## Consequences
The memory follows from the order of the records, so it is the same after a
restart. A device that joined after the server dropped the deletion's commit
cannot know it; it has no old content to show either.
