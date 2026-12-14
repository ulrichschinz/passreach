# 0691 — The client verifies every response signature

- Status: accepted
- Date: 2026-12-14
- Work package: H-4 part 1 (H4A)

## Context
The alpha client (`pr-sync`) ignored `PassReach-Server-Sig` and only
compared `H(srv_sig_pub)` from `GET /v1/server` with the pinned `server_id`.
A network attacker or a tampering server could change any other response.
`spec/api.md` §1.3 requires a check of every response.

## Decision
- `pr_sync::Api::new` takes the pinned `server_id` (invitation, kit or the
  saved account); there is no unpinned constructor.
- `HttpResp` carries the raw `PassReach-Server-Sig` header (native hyper
  transport and the wasm `fetch` transport).
- Every response is verified before anything in it is used: the composite
  signature (`pr_crypto::VerifyingKey::verify`, label
  `passreach/v1/server-response`) over `ServerResponseSigInput` built by
  `pr-format` from the method, the target as sent, `H(request body)`, the
  received status, `H(response body)` and the request's own nonce.
- The key is learned only from a signed 2xx `GET /v1/server` whose
  `srv_sig_pub` hashes to the pinned id (and whose `server_id` field equals
  it); before that every other response is refused.
- Unsigned-503 rule: an unsigned `503` to a request without
  `Authorization` becomes `Api { 503, "Unavailable" }` with the body
  ignored; every other unsigned, malformed or invalid response is
  `SyncError::ServerIdentityMismatch`, which `pr-client` maps to
  `ClientError::ServerIdentityMismatch` (fail closed).

## Consequences
- The mock server's fake signer (ADR 0502) is refused by the real client;
  the `pr-client` smoke test plugs a real composite signer into the mock.
  Other mock-based end-to-end runs of the real client need the same.
- Not covered: blob downloads and the event stream (not implemented in
  `pr-sync` yet; their exemptions in §1.3 apply when they are).
