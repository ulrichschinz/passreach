# 0644 — One test suite for every store; Playwright harness for IndexedDB

- Status: accepted
- Date: 2026-12-14
- Work package: C-05

## Context
The card asks for one shared test suite for the SQLite and the IndexedDB
store, and for the IndexedDB store to be tested in Chromium and Firefox
(wasm-bindgen-test or a Playwright harness).

## Decision
- `pr_store::suite` (feature `suite`, test-only) holds the cases as
  `async fn(&dyn Harness) -> Result<(), Failure>`; a `Harness` opens fresh
  stores and reopens them. Cases return errors instead of panicking, so a
  browser run reports every case. 15 cases: empty store, every table,
  table separation, replace, delete (also of absent keys), unsigned
  byte-wise prefix ranges at the 0x00/0x7F/0x80/0xFF edges, op order in
  one commit, empty commit, a commit future dropped unpolled changes
  nothing (also `MemoryStore` works only when polled, like the persistent
  stores), empty key and value, all byte values, an 8 MiB
  value, 3000 entries in order, persistence across reopen, and 300 random
  commits against `MemoryStore` as model (also after reopen).
- Natively `tests/suite.rs` runs it on `SqliteStore` and `MemoryStore`, and
  a negative control: a harness that forgets on reopen must fail exactly
  the two persistence cases.
- In browsers: the crate `pr-store-browser` (`crates/pr-store/browser`,
  cdylib, cargo-vet policy `safe-to-run`) exports the suite, the abort and
  kill tests and the load measurement; `run/browser.mjs` serves it and
  drives headless Chromium and Firefox through the extension's pinned
  Playwright, as `pr-crypto-kat` does (ADR 0010). The harness adds the
  cases only IndexedDB has, written in the page's JavaScript because they
  need databases made by someone else: a version-2 database and version-1
  databases with foreign or missing object stores are refused with the
  exact message and are unchanged afterwards (version, stores, entries),
  and an open `IdbStore` yields to another connection's
  `deleteDatabase` and upgrade (no `blocked`, done within 5 s), after
  which the old store fails with an error instead of hanging. Reports go to
  `target/pr-store-browser/<browser>.json`. `PR_STORE_PORT` chooses the
  port (default: any free port).
- Rejected: `wasm-bindgen-test` (needs chromedriver and geckodriver, which
  the project does not pin; cannot kill and restart the browser).

## Consequences
- The suite is library code behind a feature, so it is linted like
  production code (no `unwrap`) and counts towards pr-store's coverage.
- The coverage gate (`just coverage`, llvm-cov) is native: `idb.rs` is
  compiled for wasm32 only and is not in its figure. Instrumented coverage
  of wasm in browsers needs a nightly toolchain, which the project does
  not use. The IndexedDB adapter is checked instead by the browser run
  and by mutation runs of `idb.rs` (each mutation must fail
  `just store-browser`; results in the C-05 report).
- New implementations (e.g. Android, later) get the suite for free.
