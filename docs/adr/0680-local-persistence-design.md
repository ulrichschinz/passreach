# 0680 — Local persistence of replicas, outbox and cursors (H-1 design)

- Status: accepted (step 1 implemented in the H1 round; step 3, the outbox,
  and step 4, offline load and unlock, in the F round on branch
  `f-offline`: bootstrap pages as received in `meta` under `boot/‖u32`,
  verified again from the pinned Genesis hash; step 2 open); step 3 is
  superseded by ADR 0720
- Date: 2026-12-14
- Work package: H-1 (`docs/05-implementierungsplan.md` §0)

## Context
H-1 asks that vault replicas, the outbox of unsynced changes and the sync
cursors live in `pr-store` (SQLite natively, IndexedDB in the extension),
encrypted at rest per `docs/08` §10, so that unlock works offline and
nothing is lost on a restart.

State of `main` (1ec85c57), from reading the code:
- `pr-store` already offers the six tables of `docs/08` §10 (`meta`,
  `records`, `commits`, `outbox`, `bases`, `blobs`) with atomic `commit`,
  for SQLite (`SqliteStore`) and IndexedDB (`IdbStore`).
- `pr-client::real::persist` stores only account metadata (`meta/account`),
  the `LocalSealed` device keys (`meta/device-keys`) and the ASK in the
  secure slot. Replicas are rebuilt from the server on every unlock
  (`RealClient::open_vaults`), local changes exist only in the in-memory
  `Replica` until `push_vault` succeeds.
- `RealClient::load` needs the server (`check_server`, `bootstrap_chain`),
  so the CLI cannot even reach the locked state offline.
- `pr-vault::Replica` has no serialisation of its state.
- `LocalPurpose` (pr-format, wire format from `spec/`) knows only
  `device-keys`, `local-index`, `rekey-pending`.

The H1 round was about 25 minutes long. It implements step 1 below
(verified pages kept and replayed, test
`stored_pages_replay_and_fail_closed` in `pr-client/tests/real_smoke.rs`)
and fixes the design and order of the rest, rather than a hurried outbox
that could lose or expose data.

## Decision
1. **Persist ciphertext as received, not a serialised replica.** Every
   commit page the client applies (`pr_sync::apply_commits`) is already
   signed by its author and sealed under the vault key. The client writes
   each applied commit with its records into `commits` / `records`, keyed
   `vault_id ‖ seq (big-endian u64)`, in the same `Store::commit` as the
   cursor update. This is encrypted at rest without a new `LocalPurpose`
   and without touching `spec/`; what leaks locally (ids, sizes, sequence
   numbers) is what the server already sees.
2. **Outbox = prepared commits.** A local change is turned into a prepared
   commit (`Replica::prepare_commit`, signed and sealed) and written to
   `outbox` (key `vault_id ‖ local counter`) **before** the call returns
   success to the user. `push_vault` sends the outbox in order and deletes
   an entry in the same store transaction that records the accepted
   commit. On 409/412 it pulls, rebases (re-prepares from the replica) and
   rewrites the outbox entry atomically. Nothing is acknowledged that is
   not on disk.
3. **Cursors** (`pull_after` per vault, last chain head, `last_sync`) go to
   `meta` in the same transaction as the commits they describe, so a crash
   never leaves a cursor ahead of its data.
4. **Offline unlock.** `load` reads `meta/account` and the last verified
   chain (stored as received chain pages in `bases`, verified again on
   load) and reaches *locked* without the server; the server check runs
   at the first sync. `unlock` derives the URK from the stored envelopes,
   opens the device keys, then replays `commits` + `outbox` into fresh
   replicas through the same verification path as a server pull
   (signatures, chain authority, rollback rules of `pr-vault::verify`).
   A record that fails verification fails closed: the vault reports
   damaged, it is never shown unverified.
5. **Extension.** Same code through `IdbStore`; the account metadata is in
   `meta`, so a browser restart shows the account *locked* (not gone).
   Key holding stays as in `docs/08` §10/§10.1.
6. **CLI workaround.** The "sync after change, warn that it is lost when
   the process ends" behaviour (`docs/handbook/en/05-cli.md`,
   troubleshooting table) is removed only together with step 2; until
   then it stays, because it is the only thing that tells the user a
   change is not durable.
7. **Tests to write with the implementation:** CLI kill test (add an item
   with the server stopped, `kill -9`, restart, unlock offline, item
   present, start server, sync, item on the server); store crash-atomicity
   test in `pr-store::suite` (commit + cursor in one transaction);
   Playwright: create account, add item offline, restart the browser
   context with the same profile, account shown locked, unlock, item
   present.

## Consequences
- No new wire format, no `spec/` change: the stored bytes are the wire
  bytes of commits and records.
- The local database grows with the commit history; compaction (snapshot
  per `pr-vault::verify::snapshot_allowed`) is a later step and would need
  a sealed snapshot purpose (`spec/` change, separate ADR).
- Order of work: (1) `commits`/`records`/cursor persistence in
  `pull_vault` and replay on unlock, (2) offline `load`, (3) outbox, then
  remove the CLI warning, (4) extension wiring and Playwright test.
- ADRs 0681–0683 stay free for the implementation steps.

## Implementation note: step 3, outbox (F round)
- `Replica::prepare_all` builds every commit the outbox needs, chained on
  the current head (on a clone; the replica is unchanged).
  `RealClient::persist_outbox` writes them, each as a one-commit page, to
  `outbox` (key `vault_id ‖ index`), replacing the vault's previous entries
  in one transaction. Every local change of the personal vault awaits this
  write before it returns success.
- A pull that applies a page and an accepted push both store the page and
  rewrite the outbox in **one** `Store::commit`: the stored outbox always
  builds on the stored pages; the accepted commit leaves the outbox in the
  transaction that records it. Account creation stores the two genesis
  commits as the first pages, so the first replay continues from them.
- On unlock: replay pages, then `Replica::restore_pending` takes the stored
  records back as local changes (before the pull, which merges them
  three-way). A record whose base is no longer the state's revision is kept
  as a new item, never written over the newer revision. A record that does
  not open under the vault key fails the unlock (fail closed), the entry
  stays on disk.
- The CLI no longer fails a change whose immediate sync failed: it prints
  a note and exits 0. Deviation from item 6: done before step 2 (offline
  load), as the outbox makes the warning wrong.
- Tests: `outbox_survives_a_kill_and_the_next_sync_pushes_it`
  (`pr-client/tests/real_smoke.rs`: the client is dropped without lock or
  sync, as on `kill -9`); `prepare_all_*` and `restore*` in
  `pr-vault/tests/replica.rs`. Open: the separate-process CLI kill test and
  the Playwright test (need steps 2 and 4).
