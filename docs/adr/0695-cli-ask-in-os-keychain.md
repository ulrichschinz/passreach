# 0695 — The CLI keeps the Account Secret Key in the macOS keychain

- Status: accepted (interim for Linux)
- Date: 2026-12-14
- Work package: H-4 part 2 (H4B), item (b)

## Context
The alpha CLI stored its secure slot (the Account Secret Key) as a 0600
file in `<data-dir>/slots/`. Anyone who can read the user's files gets the
ASK.

## Decision
- **macOS:** slots live in the login keychain as generic passwords,
  service `passreach-cli`, account `<canonical data-dir>/<slot>`. Access is
  through `/usr/bin/security` (part of the OS), so no new crate enters the
  lockfile. The value is hex-encoded and written with `security -i` over
  **stdin**: the secret never appears in argv (`ps`). Reading uses
  `find-generic-password -w`; output buffers are zeroized.
- Paths that `security -i` would need to quote (whitespace, quotes,
  backslash) are refused with a hint, never quoted by hand.
- **Migration:** if the keychain has no entry but an old slot file exists,
  the value is written to the keychain, read back, compared, and only then
  the file is deleted. On any mismatch the file stays and the read fails.
- `PASSREACH_FILE_SLOTS=1` keeps the file slots (headless machines, CI).
- **Linux:** no Secret Service crate is in the lockfile, and the candidates
  (`secret-service`, `keyring`, via `zbus`) pull a large D-Bus stack that
  could not be vetted in this package. The 0600 file slot stays on Linux,
  documented as a deviation.

## Residual risk
- Any process running as the user that may use `/usr/bin/security` can read
  the item without a prompt (items created by `security` trust that tool).
  This is stronger than a plain file (backups, file sync and other users of
  a shared home no longer see it; the keychain is encrypted at rest and
  locked when the login keychain is locked) but not a per-app ACL. A
  native Security.framework binding with an app-specific ACL is the
  follow-up once a crate is vetted.
- Old copies of the slot file may remain in backups and snapshots.

## Open points
- Vet `security-framework` (macOS) and a Secret Service crate (Linux).
