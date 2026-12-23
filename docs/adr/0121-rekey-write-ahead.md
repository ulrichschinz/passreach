# 0121 — Rekey write-ahead record and idempotent replay

- Status: accepted (UI flow: R-02); one record per request and its lifetime: 0803
- Date: 2026-12-12
- Work package: F-02 (critique round 3, Major 2)

## Context
If the signer of an atomic rekey (ADR 0118) is the only remaining device and crashes after
the server applied the request but before it stored the new keys, the new URK, ASK and
identity keys are lost and the account is unrecoverable.

## Decision
- Before sending, the client durably stores `URK_new`, `ASK_new`, the new identity keys,
  the exact request bytes and a "rekey pending" marker, sealed locally like the device
  keys, keeping the old keys.
- After a crash it checks the chain: if its pending `identity_rotate` is there, the rekey
  was applied; otherwise it re-sends the identical bytes.
- The server answers an identical replay of an applied request with `200 {}`.
- The old ASK and the pending record are discarded only after the user confirms that the
  new kit is printed. The UI flow comes from R-02.

## Consequences
A crash at any point leaves either the old or the new generation usable on the device.
The write-ahead record holds secrets of both generations for a short time; it is sealed
under the URK like other local secrets.
