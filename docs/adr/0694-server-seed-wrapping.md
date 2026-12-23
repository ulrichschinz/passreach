# 0694 — passreachd wraps its server key seed at rest

- Status: accepted; the AAD is registered since 2026-12-22 (SCR-12), one open point left; AAD purpose and file mode rule superseded by 0739
- Date: 2026-12-14
- Work package: H-4 part 2 (H4B), item (c)

## Context
`passreachd` stored the seed of its composite signing key (ML-DSA-87 +
ECDSA P-384) in clear in `passreachd.sqlite3` (`meta.server_sig_seed`).
Anyone with a copy of the database or a backup can impersonate the server.

## Decision
- A 32-byte **wrap key** is read from a file given by `--seed-key FILE`,
  else from the systemd credential `$CREDENTIALS_DIRECTORY/passreachd-seed-key`
  (`LoadCredential=` / `LoadCredentialEncrypted=`). Format: 32 raw bytes or 64
  hex digits. A file readable by group or others is refused (Unix).
- The seed is sealed with the suite-0 `aead_seal_bounded` (commit + XChaCha20-
  Poly1305, protocol §3.2), bound to `SIGNING_SEED_LEN`, and stored as
  `commit ‖ nonce ‖ ct` in `meta.server_sig_seed_wrapped`. The key is uniformly
  random and used for nothing else (key separation). The AAD is
  `[0, "local-sealed", h("passreachd/server-seed"), "device-keys"]`. This
  value never leaves the server; it is not a wire format. When this ADR was
  written the spec had no server-local AAD structure and the AAD borrowed the
  `LocalSealedHeader` shape; SCR-12 registered the same bytes as
  `ServerSealHeader` with purpose `device-keys` (`spec/protocol.md` §11.7).
- **Migration:** with a wrap key, a plaintext seed is wrapped and the
  plaintext row deleted in one SQLite transaction with `secure_delete=ON`.
  The server identity (`server_id`) does not change.
- **Fail closed:** once a wrapped seed exists, the server refuses to start
  without the key or with a wrong key (one error for every failure). It never
  falls back to generating a new identity.
- **Without a wrap key** the old behaviour stays (plaintext seed) with a
  warning on every start, so existing test setups keep working.

## Residual risk
- The wrap key is only as safe as the place it is read from. On the same
  host as root, or as the service user, an attacker reads both. What this
  protects against: copies of the data directory (backups, snapshots, a
  leaked disk image) that do not contain the key file. Keep the key file
  out of the data directory and out of the same backup.
- `LoadCredentialEncrypted=` (TPM2 / host key) is the stronger option on
  systemd hosts; plain `LoadCredential=` only gives file permissions.
- The seed is in process memory while the server runs (zeroized buffers
  where pr-crypto offers them; the signing key object itself is pr-crypto's).
- Old plaintext copies may survive in the WAL file, free pages before
  migration, file-system snapshots and existing backups. After migrating,
  treat earlier backups as containing the clear seed.
- Losing the key file means losing the server identity: clients will refuse
  a new one. Back the key up separately.

## Open points
- ~~Register a server-local AAD in `spec/cddl/50-local.cddl`.~~ Closed by
  SCR-12: `ServerSealHeader` (`spec/protocol.md` §11.7) registers the AAD as
  it is. The bytes are unchanged, so no migration is needed.
- Decide whether a new install without a key should be refused (strict
  fail-closed) once the systemd unit (O-01) ships the credential by default.
