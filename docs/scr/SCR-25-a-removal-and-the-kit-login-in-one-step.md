# SCR-25 — A removal closes the way of the removed device in one step

- Status: **accepted** by the owner 2026-12-28, to be built after the start with real passwords.
  Not built. Until then: remove devices with new keys. The third gap (below) is decided when it is built.
- Origin: ADR [0836](../adr/0836-the-kit-login-is-set-again.md).
- Would affect: `spec/api.md` §2.5 and §2.6, `spec/cddl/70-api.cddl`, the vectors of
  `ChainAppendRequest`, `crates/pr-format`, the server and the mock server.

## Why
After "revoke only" the client sets the value of the kit login again with a second request.
Three gaps stay:
1. If the client is cut off between the two requests, a value the removed device had set opens
   the account until somebody types the master password on any device.
2. An `enroll_token` lives for five minutes and does not belong to a device. If the removed
   device fetched one right before, it can still add a helper with it.
3. A server restored from a backup made before the removal has the value of the removed device
   again. The devices bring the entry back, but not the right value, so the first gap is open
   until the master password is typed (threat model no. 9).

None is new, and a device that has seen the master password gets in anyway. Only new keys
keep it out.

## Change
1. `ChainAppendRequest` gets an optional field `2: k_auth (32 B)`, allowed only with a
   `device_revoke`. The server stores its verifier in the step that appends the entry. The entry
   extends the head, so the present password envelope is the one the client knows; no envelope
   needs to be named.
2. When a device is removed, by whatever request, the server ends all `enroll_token` of the
   account. Whoever is joining at that moment signs in with the kit again, as after an expired
   token (`spec/api.md` §1.9).

## To decide: the third gap
Item 1 does not close it, because a device that brings entries back has no value to send. In the
restore phase the server could delete the verifier when it takes back an entry that removes a
device. The price is the one named below: the good kit is refused as well until the master
password is typed on a device.

## Rejected
The server drops the value with the removal: a cut would then refuse the good kit of an honest
owner (ADR 0836).
