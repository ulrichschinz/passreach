# 0522 — Size bounds for every structure

- Status: accepted (revised after security critique round 1)
- Date: 2026-12-12
- Work package: C-02

## Context
A decoder must not walk an input larger than its structure can be.
`spec/protocol.md` §2.4 gives limits for item bodies (256 KiB), records
(279 KiB), commits (8 MiB) and request bodies (9 MiB), but none for
responses, for the local sealed index container or for `RekeyPending`.
The first version gave every other structure a 160 MiB ceiling: a 160 MiB
array of zeros cost 1.2 s in `validate` and 1.4 s more in
`SealInfo::decode`, although a `SealInfo` is at most 97 bytes.

## Decision
- **Derived bound.** Every schema type carries `MAX`, the largest
  encoding its CDDL allows, computed at compile time from its parts
  (heads, `.size` and `.le` bounds, `[MIN*MAX]` counts, fixed arrays,
  tag 24, signatures, the 1024-entry id maps); a plain `tstr`/`bstr`,
  `any`, an unbounded array or an open map is unbounded.
  `Wire::MAX_BYTES = min(MAX, cap)`, where the cap is the §2.4 limit
  (item bodies and their elements 256 KiB, `Record` 279 KiB, commits
  8 MiB, request bodies 9 MiB) or the 160 MiB response ceiling. Examples:
  `SealInfo` 97 B, `Commit` 39 160 B, `Record` 278 788 B, `RekeyRequest`
  4.2 MB, `ChainListResponse` 38.9 MB; `pr_format::max_bytes(name)` lists
  them all.
- **Order of checks.** Before the profile pass, input longer than
  `min(2 × MAX_BYTES + 64, cap)` is refused (`TooLarge`): the walk is
  bounded by the structure's own size. The factor leaves room for a
  non-canonical encoding of a valid value (a few bytes longer), which must
  still fail at the encoding stage as `spec/tools/validate.py` orders the
  stages (26 spec encoding vectors are longer than their structure's
  bound). After the schema, input longer than `MAX_BYTES` is refused, which
  enforces the caps of structures the CDDL does not bound.
- Inside a structure the count limits of §2.4 are checked when the count
  is read, before allocation; preallocation is capped at 16.

## Consequences
- Structures still at the cap because the spec gives no byte limit
  (spec questions for G0, with proposals):
  - `CommitsResponse` (derived 161 MB: 500 commits and 500 records of
    279 KiB) and `SnapshotResponse` (derived 139 MB): proposal 16 MiB per
    page; the server ends a page early before it would exceed it (one
    record of 279 KiB and one signed commit of 43 899 B always fit).
  - `LocalSealed`: derived 67 108 992 B (64 MiB index + 128 B); proposal:
    state "≤ 64 MiB + 128 bytes" in §2.4.
  - `RekeyPending`: derived 9 437 420 B (a 9 MiB request + 236 B);
    proposal: state it in §2.4.
  - `StateList` is unbounded in the CDDL (no item limit per vault) and
    stays at the 160 MiB ceiling; it is computed by the client, not
    received. Proposal: a limit of items per vault.
- `tests/size_bounds.rs` checks that maximal values encode to exactly
  `MAX_BYTES` and that oversize input is refused before the profile.
