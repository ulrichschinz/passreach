# 0116 — Recovery-code flow (draft)

- Status: accepted (PROVISIONAL until R-01); identity login gated by the recovery code per ADR 0118
- Date: 2026-12-11
- Work package: F-02 (security critique, Major 4)

## Context
`08` registers `seal/recovery` and lists `recovery_set`/`recovery_revoke`, but defines no
storage, no fetch, no enrolment path without the password, and no interaction with
rotation.

## Decision
- **Store:** `PUT /v1/account/recovery {RecoveryEnvelope, recovery_set entry}`; the entry's
  hash must match. `recovery_revoke` (a chain entry) makes the server delete it.
- **Fetch:** `BootstrapResponse` key 5 carries the envelope if one is valid, else null.
- **Enrol without `k_auth`:** `POST /v1/auth/identity-challenge {account_id}` → nonce;
  `POST /v1/auth/identity {account_id, nonce, sig}` with `sig` by the **current** IK_sig
  over `IdentityAuthSigInput [suite, "auth-identity", server_id, account_id, nonce]`
  (label `passreach/v1/auth`) → enroll token. The device got `IK_sig` from the key
  envelope opened with the URK from the recovery envelope. The ASK comes from
  `IdentityKeys`, so a lost kit is no obstacle. Then `device_add_recovery`, login, new
  password envelope (`PUT /v1/account/envelope`).
- **Rotation invalidates recovery:** an envelope is valid only if its `recovery_set` entry
  follows the latest `identity_rotate` and no `recovery_revoke` follows. The server drops
  it at `identity_rotate`. The rotation assistant offers a new code and warns that without
  it a forgotten password means data loss.
- Unknown `account_id` at identity-challenge: a random nonce is returned anyway; the
  identity step fails with `BadCredentials` (no account oracle).

## Consequences
Recovery needs only the recovery code and the server; it remains PROVISIONAL until R-01
fixes the code's text form and the UI.
