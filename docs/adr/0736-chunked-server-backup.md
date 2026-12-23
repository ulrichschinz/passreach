# 0736 — Server backups in chunks (`PRDBAK2`)

- Status: accepted; supersedes the file format and the restore target rule of ADR 0688
- Date: 2026-12-22
- Work package: H-3 (server review S-2, S-12, S-13)

## Context
A backup was one AEAD message, which holds at most 64 MiB. A few attachments
were enough to make every nightly backup fail. A restore accepted directories
with other files in them and changed their mode even when it refused. A killed
backup left a readable copy of the database behind.

## Decision
1. File: `"PRDBAK2\0" || server_id (32) || backup_id (16)`, then chunks
   `commit (32) || nonce (24) || ct` of 4 MiB of the database each; the last
   may be shorter. The AAD of a chunk is `ServerBackupChunkHeader` (SCR-13):
   server id, random backup id, index and a flag that only the last chunk
   has. Chunks cannot be moved, left out, repeated, mixed between backups or
   cut off at the end.
2. `PRDBAK1` files can still be restored, not written.
3. Backup and restore work chunk by chunk; memory does not grow with the
   database. The backup still needs room for one copy in the data directory.
4. `restore` takes a directory that is missing or holds nothing but lock
   files. It creates nothing before the first chunk has opened, holds the
   data lock while it writes, and removes what it created if it fails. The
   mode of an existing directory changes only on success.
5. Scratch files (`.backup-*`, `.export-*`) belong to whoever holds
   `passreachd-backup.lock`. The next backup or export, and the server at its
   start and once a day, delete them under that lock. `doctor` reports old
   ones. A lock file made by root is given to the owner of the directory, or
   the backup job of the service could never take it. An unfinished backup
   (`<name>.tmp-<pid>`) never counts as one for `doctor`; the next backup of
   the same server into that directory deletes it.
6. The rename of a backup or a restored database is followed by an `fsync` of
   its directory.
7. In the Docker deployment only the `backup` service gets the backup key. It
   has no network and runs only for backups and admin commands.

## Consequences
- An older `passreachd` cannot read new backups.
- Damage behind the first chunk is found only while restoring; then the target
  stays as it was.
- Tests: `backup.rs` (unit and integration) and `hardening.rs` of `pr-server`,
  with the fixture `backup-v1.prdbak`, written by 0.2.0-alpha.1.
