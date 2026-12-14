# 0645 — What "loading 50 000 records < 1 s" measures

- Status: accepted
- Date: 2026-12-14
- Work package: C-05

## Context
The card requires that loading 50 000 records natively takes under a
second, without defining "loading" or the record size.

## Decision
- Loading = opening the store file and reading every record of one vault
  with one prefix `scan` (what the client does on unlock), measured five
  times; the worst run counts.
- Records (`pr_store::suite::load`): key = vault id ‖ record id (32
  bytes), value 600 … 2047 bytes (a sealed body is at least 528 bytes,
  `SealedBody` in pr-format); 63.1 MiB of values, written in one commit.
- `tests/load.rs` asserts < 1 s in every build; `just store-load` runs it
  optimised and prints the numbers; CI runs it. The page cache is warm (the
  file was just written), as for a client that ran before; a cold start
  after a reboot adds reading the file (86 MiB here) from disk.
- The browser harness measures the same for IndexedDB, for 50 000 and
  for 2 000 records (the vault size of the popup budget in `07` §3), and
  for comparison the same read in plain JavaScript with `getAll` and with
  a cursor; it reports the numbers. The 1 s limit is not asserted there
  (the card limits it to native; browser timings vary with machine load).

## Consequences
Measured on the reference Mac (Apple silicon, 2026-12-14, other jobs
running): native release build 53–63 ms open + scan over two runs (write
447–488 ms), debug build 96–108 ms.

IndexedDB (headless, open + scan, five runs each; ranges over the
`just store-browser` runs of the C-05 fix round, the mutation runs of
unrelated lines included):

| | Chromium 160 | Firefox 162 |
|---|---|---|
| 50 000 records, `IdbStore` | 776–1212 ms | 184–511 ms |
| 50 000 records, plain JS `getAll` | 728–1485 ms | 145–546 ms |
| 50 000 records, plain JS cursor | 822–1440 ms | 204–1097 ms |
| 50 000 records, write (one commit) | 0.5–1.1 s | 1.6–6.3 s |
| 2 000 records, `IdbStore` | 30–36 ms | 12–18 ms |

- The adapter adds little: `IdbStore` is within the spread of the same
  read in plain JavaScript; Chromium's own read of 63 MiB is the cost. A
  cursor does not help (measured, not assumed).
- 50 000 records in Chromium come close to or above the 1 s of `07` §3
  ("Entsperren mit PIN/Passkey < 1 s"). That budget is set for 2 000
  entries on the reference machine (`07` §3, popup row), where the read
  takes 30–36 ms. For very large vaults in Chromium the client may later
  read records lazily (by prefix, page by page); the trait already
  allows it, nothing in pr-store has to change.
- Firefox's single 50 000-record write takes seconds. Writing is not
  part of the card's measure; it matters for a first full sync, which is
  a one-time cost.
