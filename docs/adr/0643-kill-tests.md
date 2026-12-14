# 0643 — Kill tests: abort after every write step, natively and in browsers

- Status: accepted
- Date: 2026-12-14
- Work package: C-05

## Context
The card asks for kill tests ("abort after every write step, afterwards
consistent", `05` §2.5) natively and a best-effort equivalent for
IndexedDB (transaction abort). A write step must be reachable from a
test without code paths that production could trigger.

## Decision
- Feature `fault-injection` (not default, test-only):
  `SqliteStore::abort_after_write_step(s)` makes the next commit call
  `std::process::abort()` after step `s` (0 = transaction begun, `i` = op
  `i` written, `n + 1` = committed, not yet returned);
  `SqliteStore::limit_page_cache(pages)` shrinks the page cache;
  `IdbStore::commit_aborting_after(ops, s)` aborts the IndexedDB
  transaction once write `s` has succeeded (0 = right after it began);
  `IdbStore::commit_failing_lookup_at(ops, i)` makes the object store
  lookup of write `i` fail (the error path that must abort).
  `just store-feature-gate` (`crates/pr-store/tools/check-features.sh`)
  fails if a workspace crate other than the browser harness enables this
  or the `suite` feature in its normal or build graph, on the host and on
  wasm32, with the harness as positive control.
- Shared scenarios (`pr_store::suite::kill`): an old state in all tables
  with a 200 kB value, and a commit of 11 writes (new keys, replaced
  values incl. a 300 kB one spanning many pages, deletes).
- Native (`tests/kill.rs`), the test binary re-runs itself as child:
  1. for every step `0 ..= n + 1` the child aborts there, with a page
     cache of 16 pages (64 KiB): the 300 kB value no longer fits, so
     SQLite spills uncommitted pages into the WAL before the commit, and
     the parent asserts more than 200 000 bytes in the WAL for the steps
     after that write (with the default cache of about 2 MB nothing
     reaches the WAL before COMMIT, and the steps would only test an
     untouched file); the parent asserts the child died by signal,
     `PRAGMA integrity_check` is `ok`,
     the state is exactly the old one (steps `0 ..= n`) or the new one
     (step `n + 1`, durability), and the store takes a further write; a
     control child without abort point must commit;
  2. 30 rounds (every second one with the small page cache): a child
     commits generation after generation (73 keys, one 512 kB), prints
     each generation once its commit returned, and is SIGKILLed 0–40 ms
     after it reported that it is writing; afterwards every key must hold
     one and the same generation `g`, and `g` must be the last
     acknowledged generation or the one after it (committed, killed
     before it was printed): no acknowledged commit is lost.
- Browser (`just store-browser`, Chromium and Firefox): the abort test for
  every step, a failing object store lookup at every write, plus control,
  each also after reopening; and a real kill: in a persistent profile the
  page commits generations, the harness reads the generation the page has
  seen acknowledged, kills the browser's whole process tree with SIGKILL,
  restarts the browser on the profile and checks a single generation that
  is not below the acknowledged one (8 rounds per browser).

## Consequences
- SIGKILL kills the process, not the machine: the operating system still
  writes out what it has buffered. Power loss is covered by SQLite's WAL
  design with `synchronous = FULL`/`fullfsync` (ADR 0641) and by the
  browsers' `strict` durability, not by a test.
- The browser kill test depends on finding the browser processes by their
  profile path (`ps`); on a platform where that fails, the test fails
  visibly ("no browser process names …") instead of passing.
