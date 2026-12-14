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
- The browser harness measures the same for IndexedDB and reports it; the
  1 s limit is not asserted there (the card limits it to native).

## Consequences
Measured on the reference Mac (Apple silicon, 2026-12-14): native release
build 53–63 ms open + scan over two runs (write 447–488 ms), debug build
96–108 ms; IndexedDB in headless Chromium 160 about 0.8 s, Firefox 162 about 0.2 s
(write 0.5 s and 1.6 s). The numbers are in the C-05 report.
