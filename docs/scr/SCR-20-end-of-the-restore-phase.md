# SCR-20 — A person ends the restore phase, and a late device can come back

- Status: **accepted** by the owner 2026-12-28; proposed and implemented 2026-12-23.
- Origin: review of data loss and daily use after a restore; ADR 0775, ADR 0776, ADR 0777, ADR 0795,
  ADR 0796, ADR 0797, ADR 0798, ADR 0799.
- Affected: `spec/protocol.md` §6.9, `spec/api.md` §2.6, §2.7, §3, `spec/errors.md`,
  `spec/cddl/70-api.cddl`, `spec/vectors/api/Reconcile{Request,Response}.json`,
  `spec/vectors/api/RestorePhase.json` (new), `spec/tools/gen_vectors.py`,
  `crates/pr-format`, `tools/vectors` (pinned counts), and the client API
  (`crates/pr-client/src/{api,error,lib,model}.rs`).

## Change
1. The phase no longer ends by itself. `ReconcileRequest` gets the optional field
   3 `finish_without`: a person has confirmed that no device is missing except the
   ones named here.
2. `ReconcileResponse` always says whether the server holds the verifiers of the
   kit login (2) and the recovery login (3), and during the phase who is missing
   and when the backup was made (4, `RestorePhase`).
3. Deliberate re-anchoring merges the device's own state onto the server's branch
   instead of exporting and dropping it. The rules for removed devices stay.
4. Client API: `SyncApi::restore_phase`, `SyncApi::finish_restore`,
   `Account::recovery_code_lost`, `RestorePhase`, `RestoreDevice`,
   `ReanchorBlock`, new fields in `ReanchorPreview` and `ReanchorOutcome`.
5. `POST /v1/account/restore` answers `HeadsStale` if the vaults went on without a
   `device_revoke` or `rotation_begin` in the upload, and `Restoring` if the server does not
   have the commits up to the heads the entry names yet (ADR 0798). Before, the entry was taken and every client
   refused the vault from then on.
6. Client API: `ReanchorBlock::WrittenByRemoved { names, let_in }`: a device this one
   knows as removed has written on the server's branch, or let others in.
7. A device keeps its own verified branch if the server's chain cuts off commits it
   holds. After its own removal it closes only if the removal names exactly its own vault
   heads and no change waits; otherwise it stays readable (ADR 0796).
8. §6.9: re-anchoring writes an item again that only this device can still read. The vault
   keys are those of the URK and the key envelope, which are the same on both branches
   (SCR-22, ADR 0800). During the phase a client neither repairs records nor calls any
   damaged (ADR 0795, with SCR-21).
9. `POST /v1/vaults/{id}/commits` keeps a commit aside that needs a chain entry the server
   does not have yet, and answers `503 Restoring` (before: `BadSignature`). The endpoint
   takes an `enroll_token` as well, for such commits only. `/restore` takes entries and
   kept commits in one step, and clients upload the commits first (ADR 0797).
10. If `/restore` refuses an upload without a token because commits are missing or because
    of a `device_add_recovery`, the server keeps the entries before that for an hour. A
    device active at their end proves its key with `auth/identity-challenge` and
    `auth/device` and gets an `enroll_token` (`expires_in` 300). Structures and signature
    input are unchanged (ADR 0798).
11. Client API: `UntrustedReason::DeviceRemoved`: this device was removed and may hold
    something the others lack. Before, `CommitAfterRevoke` was reported (ADR 0799).

No error code is new. `HeadsStale` gets a second endpoint, `Restoring` a second meaning, and
`/restore` can answer `QuotaExceeded`.

## Vectors
`spec_manifest::PINNED`: 148 structures, 257 valid, 1183 invalid.

## Compatibility
Fields 2 and 3 of the answer are required, so a client of this version needs a
server of this version for the endpoint, and an older client does not understand
the new answer. No release carries SCR-18 yet; server and clients are updated
together. A server without the endpoint still answers `NotFound`: no phase.
