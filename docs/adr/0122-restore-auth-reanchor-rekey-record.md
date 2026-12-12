# 0122 — Token-less restore upload, safe re-anchoring, rekey replay and record, F-03f decisions

- Status: accepted
- Date: 2026-12-12
- Work package: F-02 (closing step after critique round 4)

## Context
Round 4 found that a device whose `device_add` was lost with a server backup cannot log
in to upload the restore (A1), that "take over server state" could re-admit a revoked
device (A2), and that the rekey replay rule and the write-ahead record were underspecified
(B2, B3). The F-03f critique listed small encoding ambiguities.

## Decision
- **A1:** `POST /v1/account/restore` takes no session token; rate-limited per (account,
  source); every entry must pass all signing rules and link to the server head. It carries
  no secrets and no verifiers: `k_auth` and `recovery_auth` move to the new
  `PUT /v1/account/verifiers` (session token), sent after the device, now active, logs in.
  Chosen over "token from a device the upload makes active" because it needs no second
  authentication path, and over "must contain the uploader's own path" because the
  server cannot know the uploader; a stranger can only replay the account's genuine
  history.
- **A2:** re-anchoring refuses a server branch with entries or commits by a device the
  local chain revoked or excluded, naming the device. Recommendation: `passreach-admin
  restore` keeps accounts read-only until a client reconciled.
- **B2:** replay = whole request byte for byte (incl. `k_auth`, grants); identical → `{}`,
  else `ChainConflict`; no state change either way.
- **B3:** `RekeyPending` in `LocalSealed` purpose `rekey-pending`, key
  `HKDF(old URK, "passreach/v1/rekey-pending")`; deleted at `rotation_end`; reminder after
  7 days.
- **F-03f:** a bad `linked` value is preserved and shown as a broken link; writers omit
  the `Uri` default, readers keep an explicit `"host"`; id-keyed maps are a profile rule
  everywhere, including unknown values; `vault_heads` keys are 16-byte ids, at most 1024;
  the 256 KiB item limit applies before padding (Record ≤ 279 KiB).

## Consequences
New structures `VerifierUpdateRequest`, `RekeyPending`; validator rules `verifier-update`
and `id-map-limit`. The pinned cddl 0.10.7 mis-validates size-constrained map keys, so the
16-byte key size is enforced by the CBOR profile, not the CDDL.
