# SCR-18 — Restore phase

- Status: **accepted** by the owner 2026-12-28; proposed and implemented 2026-12-23.
- Origin: recommendation at the end of `spec/protocol.md` §6.9, which left open
  how the phase ends; ADR 0765.
- Affected: `spec/protocol.md` §6.9, `spec/api.md` §1.9, §2.6, §2.9 and §3,
  `spec/errors.md`, `spec/cddl/70-api.cddl`,
  `spec/vectors/api/Reconcile{Request,Response}.json`,
  `spec/tools/gen_vectors.py`, `crates/pr-format` (two structures),
  `tools/vectors` (pinned counts).

## Change
1. The recommendation becomes a rule: after `passreachd restore` an account takes
   only what brings lost data back.
2. New endpoint `POST /v1/account/reconcile` with `ReconcileRequest` (verified
   chain head and vault heads) and `ReconcileResponse` (still restoring or not).
3. New error code `Restoring` (503). The client state `Restoring` also covers it.
4. The phase ends when every active device has stated its heads and the server
   holds them, or by the administrator. The old text said "a client".
5. New audit kind `restore.reconciled`.
6. When the phase begins, the server ends the sessions and enrolment tokens of
   the backup, so that every device logs in and states its heads.

## Vectors
Two new files. `spec_manifest::PINNED`: 140 → 142 structures, 226 → 230 valid,
1098 → 1110 invalid.

## Compatibility
Clients that do not know the endpoint can read and sign in. Their changes are
refused with a 503, which they treat as "try again", until the administrator
reopens the account. Servers without the endpoint answer `NotFound`.
