# 0120 — Restore re-upload of chain entries with their envelopes

- Status: accepted
- Date: 2026-12-12
- Work package: F-02 (critique round 3, Major 1)

## Context
After a server restore from a backup older than a rotation or a password change, clients
could re-upload commits and single chain entries (`08` §4.7), but not the atomic
`rotation_begin` + `identity_rotate` pair, and they had no path for the new password, key
and recovery envelopes. Kit and recovery login then stayed broken (data loss in effect).

## Decision
- Clients keep the **current** password, key and recovery envelopes locally (ciphertext,
  anchored by chain hashes), next to their verified chain entries (400 days).
- New `POST /v1/account/restore` with `RestoreUploadRequest`: consecutive entries in
  original form (a rotation pair never split), plus exactly the envelopes the latest
  uploaded entries name, a fresh `k_auth` whenever a password envelope is included (the
  client asks for the master password), and `recovery_auth` only if the user re-enters
  the recovery code. The server accepts only if the first entry links to its head, all
  signing rules hold and all hashes match; atomic.
- A restored recovery envelope without `recovery_auth` keeps the identity login closed
  until the user re-enters the code or sets a new one (ADR 0118 gate).

## Consequences
Restores lose no rotation or password change as long as one device still holds the state.
Validator rules `restore-upload`, `restore-envelope`, `restore-k-auth` with vectors.
