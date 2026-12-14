# 0642 — The browser store: IndexedDB, one database per account

- Status: accepted
- Date: 2026-12-14
- Work package: C-05

## Context
`08` §10 fixes IndexedDB through a wasm-bindgen adapter for the extension
(`03` §11 still says `storage.local` for the replica; `08` is the binding
refinement, and `storage.local` has neither transactions over several
keys nor prefix scans). Open were naming, key encoding, durability, and
what happens with newer or foreign databases and with several tabs.

## Decision
- `IdbStore::open(name)`, `IdbStore::database_name(account_id)` =
  `passreach-store-<32 hex digits>`, `IdbStore::delete(name)`. The
  factory is `globalThis.indexedDB`, so pages, workers and the extension
  service worker / event page all work.
- Database version 1 with six object stores named like the tables,
  out-of-line keys. Keys are `Uint8Array`s (binary keys compare byte by
  byte, as the trait requires); values are `Uint8Array`s.
- `scan` issues `getAllKeys` and `getAll` over one key range in one
  read-only transaction (a consistent snapshot, two round trips instead
  of one per entry).
- `commit` issues all writes synchronously in one `readwrite` transaction
  over all six stores with `durability: "strict"` (passed through
  `Reflect`, because web-sys has the option only behind its unstable
  flag; browsers that do not know it ignore it) and resolves on
  `complete`, rejects on `abort`. A write that throws, its object store
  lookup included, aborts the transaction before the error is returned
  (one error path; tested by failing the lookup at every write). Like
  the other stores, nothing happens before the future is polled.
  Both browsers report the transaction's `durability` as `"strict"`
  (tested; a browser without the attribute would be accepted as
  "unsupported"). `QuotaExceededError` maps to
  `Full`; other errors carry only the DOM exception name.
- A database at a higher version fails to open (`VersionError`, "newer
  than this version"); one without the six object stores is refused as
  "not a PassReach store". Neither is changed, and the refused open
  leaves no connection behind (tested in both browsers, ADR 0644).
- On `versionchange` the connection closes itself, so an updated
  extension can upgrade the schema and an account removal can delete the
  database while an old page is still open; the old store's next call
  fails with `transaction: InvalidStateError` (tested). Dropping the
  store closes the connection.

## Consequences
- What the browser writes to disk (LevelDB in Chromium, SQLite in Firefox)
  is out of our control; the values are ciphertext.
- The adapter uses no `unsafe` and no wasm-bindgen exports, so pr-store
  keeps `forbid(unsafe_code)`.
- Rejected: `storage.local` (no transactions, no ranges); a cursor walk
  for `scan` (one event per entry; measured in plain JavaScript, without
  any Rust crossing, it is not faster than `getAll` in Chromium and up to
  twice as slow in Firefox, ADR 0645); the `idb`/`rexie` crates (more
  dependencies for what is about 400 lines).
