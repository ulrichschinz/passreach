# 0641 — The native store: SQLite through rusqlite, one file per account

- Status: accepted
- Date: 2026-12-14
- Work package: C-05

## Context
`08` §10 fixes SQLite (`rusqlite`) and the file
`~/.local/share/passreach/<account>/store.db` for native clients;
`protocol.md` §11.1 keys local stores by `account_id`. Open were the
schema, durability settings, behaviour on foreign or newer files, what the
store itself does for confidentiality (values are already ciphertext),
and how an async trait maps onto a blocking library.

## Decision
- `SqliteStore::open(path)`; `SqliteStore::account_path(data_dir, id)` =
  `<data_dir>/<32 hex digits>/store.db`. Choosing `data_dir` per platform
  is the CLI's job (L-01).
- Schema 1: one table per `Table` (`meta`, `records`, …), each
  `(k BLOB PRIMARY KEY NOT NULL, v BLOB NOT NULL) STRICT`;
  `PRAGMA application_id = 0x50527374` ("PRst"), `user_version = 1`.
- Durability and atomicity: WAL, `synchronous = FULL`, `fullfsync` and
  `checkpoint_fullfsync` on (Apple's fsync does not reach the medium);
  every `commit` is one `BEGIN IMMEDIATE` transaction; an error rolls it
  back. `busy_timeout` 5 s for a second process (CLI agent and command).
- Refusal without writing (data preservation): a file with another
  `application_id`, or with id 0 that already has tables or a
  `user_version`, is "not a PassReach store"; a `user_version` above 1 is
  "newer than this version"; a file that is no database is `Corrupt`.
  The header is checked before WAL mode is switched on.
- Confidentiality (`02` Z8 against A7, defence in depth; the client
  encrypts every secret value): directories are created `0700`, the file
  `0600` (SQLite gives `-wal`/`-shm` the same mode; wider modes of an
  existing file are narrowed); `secure_delete` overwrites deleted content;
  `trusted_schema` off, `cell_size_check` on; the file is opened without
  URI interpretation. Errors carry only the operation and SQLite's result
  code, never a key, value or message (`SQLITE_FULL` → `Full`,
  `CORRUPT`/`NOTADB` → `Corrupt`).
- The futures do the SQLite work when polled, on the polling thread. The
  connection sits behind a `Mutex`, so the store is `Send + Sync` and the
  futures are `Send` (ADR 0571).

## Consequences
- With WAL, deleted content can sit in the `-wal` file until the next
  checkpoint; it is gone from both after a clean close (tested). Freed
  disk blocks of a deleted WAL are the file system's business.
- A multi-threaded async runtime should call the store from a blocking
  thread; the CLI does not need to.
- Rejected: sqlx (async but pulls a runtime; the server uses it, the core
  must stay runtime-free); SQLCipher (values are already encrypted, keys
  are identifiers; a second key hierarchy adds nothing against A7);
  `WITHOUT ROWID` tables (inefficient for the large values of `blobs`).
