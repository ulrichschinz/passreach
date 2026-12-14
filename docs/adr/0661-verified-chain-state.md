# 0661 — The verified chain state, incremental checks and fork detection

- Status: accepted
- Date: 2026-12-14
- Work package: C-03

## Context
`protocol.md` §5.5: verify the whole chain from genesis on first use, later
only new entries, remember `(seq, hash)` of the head; a head older than the
remembered one that is not its ancestor means `ServerUntrusted`, while an
ancestor is a server that is behind (§6.9).

## Decision
- `ChainState` is only built by verification (`verify_full`,
  `verify_full_page`, `verify_bootstrap`) from a **pinned** genesis hash
  (kit, pairing link, own creation; there is no unpinned entry point) and
  only grown by verification (`extend`, `verify_page`). Both return a new
  state; on any error the old one is untouched (security, data
  preservation).
- The state keeps the hash of every entry (at most 10 000 × 32 bytes), so
  forks are detected at any known `seq`, not only at the head.
- Entries the state already holds may only **lead** a batch (a page that
  overlaps the remembered head) and must have the same hash (`Fork`);
  after the first new entry and in a full verification `seq` must be
  consecutive (`PageLinked`). A first new entry that does not link to the
  head is a `Fork`; a `seq` jump is a `Gap`; an empty page while the head
  lies beyond is a `Gap` (withheld entries).
- Head check: `Current`, `More` (fetch the next page) or `Behind` (the
  server's head is an ancestor); a head at a known `seq` with another hash
  is a `Fork`; the head never is an unpaired `rotation_begin`.
  `require_at_least` refuses a chain below a remembered or paired head
  (`Rollback`).
- Every entry must carry exactly the signatures its type requires, also
  when built in memory.
- Each device keeps its status and, when revoked or excluded, the `seq`
  and the recorded vault heads, for `pr-vault`'s author checks.

## Consequences
C-06/C-07 store the head, call `verify_page` per page and handle `Behind`
(§6.9 re-upload) and `More`. The 320 KB hash list per account is the price
of fork detection everywhere.
