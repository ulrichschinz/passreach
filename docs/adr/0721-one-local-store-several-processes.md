# 0721 — One local store, several processes: guarded commits

- Status: accepted
- Date: 2026-12-22
- Work package: C-05, C-07 (finding B8 of the vault review)

## Context
A session agent and a second CLI process, or two contexts of a browser
extension, open the same store. Each kept the outbox in memory and wrote all
of it, so the last writer erased what the other had acknowledged.

## Decision
1. `pr_store::Store::commit_if(guard, ops)` applies `ops` only if one row
   still has the value the caller read, atomically with the check (SQLite:
   in the same immediate transaction; IndexedDB: in the same read-write
   transaction). It returns whether it did.
2. Each vault has a counter in `meta` (`outbox-generation/‖vault`). Every
   write to the vault's outbox or pages is computed from one generation, is
   guarded by it and raises it.
3. A refused write means that another process wrote. The client then reads
   the rows and newer pages, all of one generation, brings its replica up to
   them and computes the write again:
   - rows it does not know are merged in as if made here; of two changes of
     one item the later one wins (ADR 0720, Merging), the other becomes a
     conflict entry;
   - a change whose row is gone, and that the user has not touched here
     since, was dealt with by the other process: it is forgotten here.
     If this replica cannot reach the stored head yet (the other process knows
     a newer account chain, so the pages do not verify here), the change
     stays visible, without a row, until it can; an edit continues it, a
     deletion gets a row and waits for that head;
   - an item deleted here before any commit held it, which the other process
     has kept, is sending or has sent, is deleted again if its content is
     the deleted one or an earlier one of the same change. If the other
     process has changed it, the change wins over the deletion, as in any
     merge. The replica remembers hashes of what was deleted until the disk
     no longer holds the item.
4. Within a process writes go one after the other (`write_gate`), each with
   the state of that moment. A save does not wait for a sync, only for a
   write under way.
5. A sync starts by reading what others wrote.
6. The stored account chain only grows: a process that knows a shorter one
   does not write it over the longer one of another process.

## Consequences
- Any number of processes may share a store; none has to be exclusive. An
  exclusive lock was rejected: the CLI would fail while an agent runs, and a
  browser context that dies may keep a lock.
- Two processes may send the same commit in flight. The server takes one,
  the other finds it in its pull.
- Two processes that take a version 1 outbox over at the same moment may
  both turn one unmergeable old entry into a new item: a copy, no loss.
- Implementers of `Store` must provide `commit_if`; `pr_store::suite` tests
  it for every backend.
