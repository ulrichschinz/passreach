# 0699 — Format versions, ordered migrations and the G0 guard

- Status: accepted
- Date: 2026-12-14
- Work package: H6 (plan `05` §0, H-6)

## Context
PassReach is to become the owner's primary password manager. A vault
created today must stay readable by every later version. Before this
package the local SQLite store had a `user_version` but no way to move
from one version to the next; the server database (`passreachd.sqlite3`)
had no version at all. The contracts frozen at G0 were named in plan §2.1
and CONTRIBUTING, but nothing checked them.

## Decision
1. **Versions.** Every persisted structure carries a format version: the
   local store `PRAGMA user_version` + `application_id` "PRst" (as before),
   the server database now `PRAGMA user_version` + `application_id` "PRsv",
   the server state snapshot its existing `SNAPSHOT_VERSION`, the
   IndexedDB store its database version.
2. **Migrations.** `pr-store` (SQLite) and `pr-server` keep an ordered
   list `MIGRATIONS`; entry `i` lifts version `i` to `i + 1`, and a
   compile-time assertion ties its length to `SCHEMA_VERSION`. At open,
   all pending steps and the new `user_version` run in ONE immediate
   transaction; a failure leaves the file at its old version (fail closed).
   Released steps are never edited, only appended.
3. **Refusal before change.** A newer or foreign file is refused without a
   single byte changing. `passreachd` therefore checks and migrates before
   it switches the journal to WAL (that switch rewrites the header).
4. **Alpha databases.** Version 0 of the server database is either a new
   file or an alpha database (tables `meta` and `state` only); migration
   0→1 creates the tables `IF NOT EXISTS` and sets the application id, so
   alpha data survives. A version-0 file with other objects is refused.
5. **Fixtures.** Each crate commits a fixture written by the current
   version (`store-v1.sqlite3`, `passreachd-v1.sqlite3`, plus
   `passreachd-v0-alpha.sqlite3` with the alpha schema); tests open copies
   and check the content. Fixtures of a version are never regenerated once
   a newer version exists.
6. **G0 guard.** `tools/ci/g0-frozen.txt` lists the frozen paths;
   `just g0-freeze` fails if a commit in `base..HEAD` touches one without
   naming an existing `docs/scr/SCR-nn-*.md`, or if frozen files have
   uncommitted changes. It runs in `just ci` and as its own CI job with
   full history. `docs/G0-freeze.md` records the git object ids.

## Consequences
- Rule in CONTRIBUTING ("Persisted formats") and plan §2.1: any change to
  a persisted format ships with a tested migration.
- Not done here: the snapshot blob (`tools/mock-server/src/persist.rs`)
  and the IndexedDB store have a version but no migration list yet (both
  are at version 1); the first change to either adds one, with a test.
- The v0 alpha fixture was written with the `sqlite3` shell using the
  exact SQL of the alpha `Store::open`, not by the alpha binary.
- The guard checks commit messages, not content: an SCR reference that
  names the wrong SCR is caught only by review.
