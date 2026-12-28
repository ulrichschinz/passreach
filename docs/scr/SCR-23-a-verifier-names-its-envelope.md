# SCR-23 — A login verifier names the envelope it belongs to

- Status: **accepted** by the owner 2026-12-28; proposed and implemented 2026-12-24.
- Origin: final review for data loss and lock-out; ADR
  [0818](../adr/0818-the-kit-login-fits-the-password-envelope.md).
- Affected: `spec/api.md` §2.6, `spec/protocol.md` §6.9, `spec/errors.md`,
  `spec/cddl/70-api.cddl`, `spec/vectors/api/VerifierUpdateRequest.json`,
  `spec/tools/{gen_vectors,validate}.py`, `crates/pr-format`, `tools/vectors` (pinned counts),
  the server and the mock server, the fuzz oracle of pr-server.

## Why
`PUT /v1/account/verifiers` was the only write that did not say on which state of the account
it builds. A device of another branch, for example one that turns up after a second restore,
replaced the correct verifier of the kit login with its own. The newest kit with the correct
password was then refused for good, and no device noticed, because the server reports only
that a verifier is there. Checking first and writing later leaves a race.

## Change
`VerifierUpdateRequest` gets two fields. Rule `verifier-update` requires each exactly together
with its verifier:

| Key | Field | Present with |
|---|---|---|
| 3 | `pw_envelope_hash` | 1 `k_auth` |
| 4 | `recovery_envelope_hash` | 2 `recovery_auth` |

The server compares them with the envelopes it holds in the step that stores the verifiers.
Another envelope → `409 ChainConflict`; nothing changes. No error code is new. No client sends
`recovery_auth` here so far; the field closes the same gap before one does.

**What this does not do (ADR 0836):** the server cannot check that the value belongs to the
envelope. An active device of the account that names the present envelope can still store any
value, close the kit login with it, and sign in with it later. The clients answer that: they set
the value again with every kit they show and after every removal of a device.

`spec/protocol.md` §6.9 said that a client whose chain has forked must not send a value. That
was the first version of ADR 0818 and is corrected: it may, for the envelope the server holds.

## Vectors
Three more invalid ones; `spec_manifest::PINNED`: 149 structures, 267 valid, 1202 invalid.

## Compatibility
Server and clients are updated together, as before. A server of this version refuses the old
request (`BadRequest`), so an honest old client can no longer do the damage; an older server refuses
the new one, and the client then says that the kit would not work yet.
