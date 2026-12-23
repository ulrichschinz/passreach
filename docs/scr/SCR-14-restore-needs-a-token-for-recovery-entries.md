# SCR-14 — A recovery entry in a restore upload needs a token

- Status: **proposed and implemented** 2026-12-22, from the findings of the
  account review; accepted by the owner with the merge.
- Changes SCR-01 item 12 (ADR 0122). Decision and reasons: ADR 0740.
- Affected: S-02/F-05 (`tools/mock-server`, `passreachd`), Q-02 (contract
  suite), C-07 (restore upload of the client, ADR 0725).

## Why
`POST /v1/account/restore` took no token because "the signed entries
authenticate themselves". `device_add_recovery` does not: it is signed by
`IK_sig` alone, which every device keeps after its revocation. A revoked
device could append a helper of its own to the chain of an honest server
and so got around the login gate of ADR 0118. A test against the real
`passreachd` showed it.

## Change
- `spec/api.md` §1.7, §2.6, §3: `Authorization` is optional on
  `POST /v1/account/restore`. A header that does not authenticate is refused
  like on every other endpoint. An upload that contains a
  `device_add_recovery` without a valid token is `403 Forbidden`; so is one
  with the token of another account. An `enroll_token` is spent by the
  upload that is accepted.
- `spec/protocol.md` §5.6, §6.9: who may upload what, and the order for a
  device that enrolled after the backup.
- `spec/errors.md`: `Unauthorized`, `Forbidden`.
- `spec/cddl/70-api.cddl`: comment only. No format, no vector changes.

## Tests
`a_recovery_entry_in_a_restore_needs_a_token` (contract suite);
`a_revoked_device_cannot_enrol_a_helper_through_restore` and
`the_identity_login_needs_the_identity_key` (`passreachd`, real keys);
`a_lone_kit_device_brings_its_own_entry_back` and
`a_restored_server_gets_everything_back` (real client).
