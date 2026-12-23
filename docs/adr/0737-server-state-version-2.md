# 0737 — Server state version 2: hashes, times, retention

- Status: accepted
- Date: 2026-12-22
- Work package: S-02, S-03 (server review S-4, S-5, S-14, S-15)

## Context
The stored state held secrets the server does not need: the whole last rekey
request, with `k_auth` in it, and invitation tokens. Nothing was ever deleted
(protocol.md §6.7), and the times needed to do so were not stored. Fields had
been added without a new version.

## Decision
1. `SNAPSHOT_VERSION` is 2. It holds `H(request)` of the last rekey,
   `H(token)` of an invitation, the time each commit was accepted, and the
   time each record was superseded or purged.
2. An unknown version, or an array with more or fewer elements than its
   version has, is refused. A new field therefore needs a new version.
3. Schema step 3 converts a stored version 1 in the migration. Version 1 has
   no times, so its retention starts at the conversion.
4. Before any migration the server copies the database to
   `passreachd-before-v<n>.sqlite3` in the data directory; without the copy
   it does not migrate. After the migration the database is rewritten
   (`VACUUM`), so no free page keeps an old secret.
5. The copy is deleted after 14 days. Until then it still holds the old
   secrets, with the same protection as the database.
6. Once a day the server deletes audit events after 400 days and uploads
   nobody continued for 7 days. The retention of protocol.md §6.7 for records
   (90 days after they were superseded or purged) and commits (400 days, never
   the head) is implemented but **off** in `passreachd`
   (`Config::retain_history`): no released client loads a snapshot (§6.5,
   §6.7), so a new or reset device pages the commits from the first one and
   would be locked out with `SnapshotRequired`. It is switched on, by a new
   decision, once the client loads snapshots for a new device and after
   `SnapshotRequired`. A current record stays in any case.
7. Invitations expire after 7 days unless `--expires-days` says otherwise.
   Existing ones without an end keep none.
8. Freed pages are overwritten (`secure_delete`), and `accounts delete`
   rewrites the database file.

## Consequences
- A release before this one cannot open the database; going back means
  restoring a backup.
- Backups made before the change still hold the old secrets until they are
  deleted (30 days with the installed jobs).
- Retention trusts the system clock. A clock far in the future deletes
  audit events early.
- Until the history is deleted it counts against the quota, and the state
  grows with every change. The times are stored, so nothing is lost by
  switching the deletion on later.
- Tests: `a_version_1_backup_restores_and_its_database_migrates`,
  `retention_keeps_what_the_protocol_promises`,
  `retention_deletes_exactly_the_superseded_records` (API),
  `the_daemon_deletes_old_audit_events_but_no_history`,
  `a_new_device_signs_in_after_the_retention` (real client),
  `unknown_versions_and_lengths_are_refused`.
