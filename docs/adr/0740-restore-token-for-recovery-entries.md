# 0740 — A restore upload with a recovery entry needs a token

- Status: accepted (changes ADR 0122 in one point)
- Date: 2026-12-22
- Work package: S-02, C-03 (account review, finding B2; SCR-14)

## Context
After a server comes back from an older backup, a device uploads the chain
entries the server lacks. The device itself may be unknown there, so the
upload took no token. But `device_add_recovery` carries only the signature
of `IK_sig`, and a revoked device keeps that key until the next rotation. It
could append a helper at any time, with an honest server and without a
restore ever having happened.

## Decision
A restore upload stays possible without a token, except when it contains a
`device_add_recovery`. Then the server wants a session of a device that is
active in its chain, or an enroll token from a kit or recovery login. All
other entries are signed by a device that is active at that point, so a
revoked device can add nothing.

Rejected: a "restore mode" the operator switches on (needs expertise at the
worst moment, and stays on by mistake); refusing recovery entries always (a
restore would then lose every device that came in with the kit).

## Consequences
- The normal case needs nothing new: any device that was active at the time
  of the backup logs in and uploads. Without a recovery entry even a device
  the server does not know can upload.
- If only a device that joined with the kit is left, it does a kit login
  before the upload. If the password was changed after the backup too, that
  login needs the password from the time of the backup, or the recovery
  code. The vault on the device stays readable in every case.
- A backup from before a revocation still knows the revoked device as
  active. The other devices upload the revocation at their next sync; if the
  revoked device wrote first, they see a fork and stop (ServerUntrusted).
- In the client (ADR 0725): an upload carries the session token if there is
  one. A device the server does not know, whose missing entries contain a kit
  or recovery login, waits in the state `Restoring`; its vault stays open. A
  device the server knows brings the entries back at its next sync, or this
  one does at its next unlock with the master password, through the kit
  login. The unlock is the only moment at which the client has `k_auth`, and
  it fits only if the password is still the one of the backup.
