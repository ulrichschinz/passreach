# SCR-13 — Server files, trusted proxy, refused changes

- Status: **accepted** by the owner 2026-12-28; proposed and implemented 2026-12-22.
- Origin: server review of 2026-12-22 (S-1, S-2, S-8 and the unregistered AAD
  purposes); open points of ADR 0688 and ADR 0694.
- Affected: `spec/cddl/50-local.cddl`, `spec/protocol.md` §3.2 and §10.3,
  `spec/api.md` §1.6 and §2.9, `spec/errors.md`,
  `spec/vectors/local/Server{SeedHeader,BackupChunkHeader}.json`,
  `spec/tools/gen_vectors.py`, `crates/pr-crypto` (`AAD_STRUCT_TYPES`),
  `crates/pr-format` (two structures), `tools/vectors` (pinned counts).

## Change
1. New AAD struct type **`server-backup`** and the structure
   `ServerBackupChunkHeader = [suite, "server-backup", server_id, backup_id,
   index, final]` for one chunk of a server backup (ADR 0736).
2. New purpose `server-seed` of `ServerSealHeader = [suite, "local-sealed",
   hash32, purpose]` (SCR-12) for the server's sealed signing seed. It replaces
   the borrowed client purpose `device-keys` (ADR 0739).
3. The list of AAD structures in protocol.md §3.2 names both, and
   `ExportHeader`, which SCR-09 had left out.
4. **Trusted proxy:** the source of a request is the last entry of
   `X-Forwarded-For` if the operator declares a proxy and the connection comes
   from loopback. Before, the text asked for a Unix socket, which the server
   does not have.
5. `503 Unavailable` also means: the change could not be stored, and nothing
   was changed (ADR 0735). It is signed like any other answer.
6. Audit kinds `auth.identity.ok` and `auth.identity.fail` for the login with
   the identity key.

No message between client and server changes its form. Items 1 and 2 are only
in files of the server.

## Vectors
Two new files with valid and invalid cases. `spec_manifest::PINNED`: 138 → 140
structures, 223 → 226 valid, 1081 → 1098 invalid.

## Compatibility
Backups with `PRDBAK1` and seeds sealed as `device-keys` can still be read.
Clients that already treat `503` as "try again" need no change.
