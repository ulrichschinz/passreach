# 0646 — Dependencies of pr-store

- Status: accepted
- Date: 2026-12-14
- Work package: C-05

## Context
`05` §2.3: no new dependency without a cargo-vet entry and a reason.

## Decision
- `rusqlite =0.44.0`, no default features, feature `bundled`: the SQLite
  amalgamation is compiled into the binary, so Linux, macOS, Windows and
  later Android run the same SQLite version, independent of the system
  library. Default features would add a statement cache crate (hashlink)
  and a wasm VFS we do not use; pr-store keeps its prepared statements per
  commit itself. New transitive crates: `libsqlite3-sys 0.41.0`,
  `fallible-iterator`, `fallible-streaming-iterator`, and `vcpkg` as
  Windows-only build dependency. Also a dev-dependency of pr-store's
  tests (writing foreign and newer-version files).
- `web-sys =0.3.107` (same release as the pinned js-sys), wasm32 only,
  with the IndexedDB, `DomException` and `DomStringList` features; plus
  js-sys, wasm-bindgen and wasm-bindgen-futures, already in the workspace.
- All new crates are cargo-vet exemptions with notes (no imported audit
  covers these versions), to be reviewed with the supply-chain pass
  before G3, like the other exemptions. cargo-deny: licences MIT/Apache,
  SQLite public domain; no advisories.

## Consequences
SQLite is C code in the native client. It is the most widely deployed
and tested database engine; the alternative, a pure-Rust store (redb,
sled), gives up that track record for the property this package is about
(crash consistency).
