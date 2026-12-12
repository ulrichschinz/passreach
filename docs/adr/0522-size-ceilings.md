# 0522 — Size ceilings for every structure

- Status: accepted
- Date: 2026-12-12
- Work package: C-02

## Context
`Wire::MAX_BYTES` is checked before any parsing, so a decoder never walks
an input larger than its structure can be. `spec/protocol.md` §2.4 gives
limits for item bodies (256 KiB), records (279 KiB), commits (8 MiB) and
request bodies (9 MiB), but none for responses, for the local sealed
index container or for `RekeyPending`.

## Decision
- Item bodies and their elements: 256 KiB; `Record`: 279 KiB; commits:
  8 MiB; request bodies: 9 MiB (all from §2.4).
- `LocalSealed`: 64 MiB (the §2.4 local index) + 1 KiB for tag and fixed
  fields. `RekeyPending`: 9 MiB + 4 KiB (one request plus its keys).
- Every other structure (responses, signed inputs): 160 MiB, which holds
  500 records of 279 KiB plus 500 signed commits.
- Inside a structure the count limits of §2.4 (500 ops, 500 page entries,
  20 history entries, 1024 id-map entries, seq ≤ 9999) are checked when
  the count is read, before allocation; preallocation is capped at 16.

## Consequences
- The response ceiling is a decoder guard, not a protocol promise; the
  server's own page limits (`ServerLimits`) stay authoritative. Proposed
  for the spec at G0: a byte limit for `CommitsResponse` and
  `SnapshotResponse` pages.
