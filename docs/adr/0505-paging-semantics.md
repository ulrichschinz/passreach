# 0505 — Paging and cursor semantics where api.md is open

- Status: accepted
- Date: 2026-12-12
- Work package: F-05

## Context
`api.md` defines pages of at most 500 entries for chain, commits, snapshot,
audit and bootstrap, but leaves edge cases open, and the snapshot cursor is
ambiguous: "records … starting at `page`" while the vector
`SnapshotResponse/first-page` sets `next` to the item id of the **last record
delivered**.

## Decision
- **Snapshot:** `page` is an **exclusive** cursor: a page holds the records with
  `item_id > page`, ascending; `next` is the last delivered item id if more
  records follow, else `null`. This matches the vector; an inclusive reading
  would repeat one record per page.
- **Commits:** without `after`, from counter 0 (like the chain without `after`);
  `limit` is capped at the page size; `limit=0` is `BadRequest`; `after` at or
  beyond the head gives an empty page with the server head (the client sees a
  lower head: ServerBehind); a page ends early before 500 records or 8 MiB, but
  holds at least one commit; `SnapshotRequired` if `after + 1` is below the
  first retained counter.
- **Chain:** `after` beyond the head gives an empty page.
- **Bootstrap:** `after` at or beyond `head_seq` is `BadRequest`, because the
  response must hold 1–500 entries.
- **Audit:** `after` is an event id, exclusive; without it, from the first.
- The page size is `ServerLimits` key 8; the mock can lower it
  (`--page-size`, `Config.limits.page`) so that boundaries are cheap to test.
  A configured value is clamped to 1–500 once, so the advertised page size is
  the one every endpoint enforces; the contract tests check pages of exactly
  500 with 501 entries for snapshot and audit.

## Consequences
The contract tests page through chain, bootstrap, commits, snapshot and audit
relying on these rules. Each rule is a spec question in ADR 0503 (numbers
27–33), with the alternative reading next to the chosen one.

## Amendment 2026-12-13 — SCR-03

SCR-03 decisions 3–7 settled these rules in api.md §1.8; differences from the
text above:
- The snapshot cursor is named `after` (was `page`), semantics unchanged.
- Bootstrap with `after` at or beyond `head_seq` answers an empty page with
  the current envelopes and `head_seq` (was `BadRequest`).
- Commits: `SnapshotRequired` also when a record the page must carry is no
  longer held.
- Audit: every page but the last is full (key 8), so a shorter page ends the
  listing; ids of one account may have gaps.
- Every page and the head it carries come from one consistent read (the
  mock serves each request under one lock; a contract test pins it).
