# 0640 — The `Store` trait lives in pr-store, in the shape of ADR 0578

- Status: accepted
- Date: 2026-12-14
- Work package: C-05

## Context
The C-05 card asks for "trait `Store` and two implementations".
F-04 already defined a provisional `pr_client::platform::Store` (ADR 0578:
`get`, `scan` by prefix, atomic `commit` of `StoreOp`s over the six
tables, boxed futures as in ADR 0571), marked "provisional until C-07
uses it". pr-store must not depend on pr-client: the real client (C-07)
and the sync engine (C-06, which needs the outbox and the commit table)
sit above the store, and pr-client will depend on pr-sync, so a store
trait inside pr-client would force pr-sync to depend on pr-client (cycle).

## Decision
- pr-store defines `Store`, `Table`, `StoreOp`, `StoreError`, `Entries`,
  `BoxFuture`, `MaybeSend`/`MaybeSync` with exactly the names, variants
  and method signatures of `pr_client::platform` (ADR 0578). It depends on
  no other PassReach crate.
- Semantics made explicit (all three implementations and the shared
  suite follow them): keys compare as unsigned bytes; `scan(prefix)` is
  the half-open range `prefix .. prefix_end(prefix)`; the writes of one
  `commit` apply in order (a later write to the same key wins); empty keys
  and empty values are allowed; a `commit` is all or nothing, also across
  a crash.
- `MemoryStore` is part of pr-store as the reference model of the suite.
- C-07 replaces the definitions in `pr_client::platform` by re-exports
  from pr-store (`pub use pr_store::{Store, Table, …}`); the public API of
  pr-client does not change, and `impl From<StoreError> for ClientError`
  stays in pr-client. pr-store cannot make that change (outside its
  ownership); it is listed as an open point of the C-05 report.

## Consequences
- Until C-07, two identical trait definitions exist; a type implementing
  one does not implement the other. Nothing uses either outside tests yet.
- Rejected: pr-store depending on pr-client and implementing its trait
  (dependency cycle with pr-sync later); a third crate only for the trait
  (one more crate for six items).
