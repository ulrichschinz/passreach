# 0688 — Encrypted server backup and restore (passreachd)

- Status: accepted (AAD registered as `ServerSealHeader`, SCR-12); file format and restore target superseded by 0736
- Date: 2026-12-14
- Work package: H-3

## Context
A single home server without backups risks data loss (plan §0, H-3). The
database holds the server's signing seed in clear (0600), so a backup copy
must not.

## Decision
- `passreachd backup-key --out KEYFILE`: 32 random bytes (OS CSPRNG via
  pr-crypto), hex, mode 0600, created exclusively (never overwritten).
  A key file, not a passphrase: the timer runs unattended; a passphrase
  would need a stored copy anyway.
- `passreachd backup --data DIR --key KEYFILE --out FILE`: a separate
  read-only SQLite connection runs `VACUUM INTO` a 0600 file inside the data
  directory (consistent snapshot while the server runs, WAL included); the
  copy is integrity-checked and its server key loaded, then sealed with
  `pr_crypto::aead_seal` and written atomically (temp file, fsync, rename,
  no overwrite). The plaintext copy is removed in every path.
- File: `"PRDBAK1\0" || server_id || commit || nonce || ct`.
  AAD = CBOR `[0, "local-sealed", server_id, "server-backup"]`. The AEAD
  only seals AADs with a registered struct type (ADR 0305/0543); the backup
  is a server-local file, never on the wire, sealed under its own key that
  is used for nothing else. `"server-backup"` is not (yet) a
  `local-purpose` in `spec/cddl/50-local.cddl`; registering it (or a
  dedicated struct type) is a spec change left to the spec owner. The file
  format is versioned by its magic; a change brings a new magic and a
  tested reader for the old one (H-6).
- `passreachd restore --from FILE --key KEYFILE --data DIR`: fails closed
  on wrong key, damaged file, failed integrity check, or a database whose
  server key does not match the header's `server_id`; refuses a data
  directory that already holds `passreachd.sqlite3`, `-wal` or `-shm`.
  Writes a temp file, checks it, then renames.
- `deploy/systemd/`: hardened `passreachd.service` (docs/04 §9.5 minus the
  Unix-socket parts: the alpha listens on TCP loopback) and a daily
  `passreachd-backup.timer`; the key reaches the backup job via
  `LoadCredential`.

## Consequences
- Backups are safe to copy off the machine; the key file must be kept
  separately (lose it and no backup opens).
- Tests: `crates/pr-server/tests/backup.rs` (backup while running, wrong
  key, damaged file, identical server_id/seed/state rows, no overwrite,
  restored server starts with the same identity) and
  `crates/pr-server/tests/backup_sync.sh` (the CLI unlocks, reads, adds and
  syncs against the restored server). The systemd units passed
  `systemd-analyze verify` (systemd 262) but were not run on a host.
