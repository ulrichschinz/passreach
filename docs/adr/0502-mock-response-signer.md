# 0502 — A labelled fake response signer

- Status: accepted
- Date: 2026-12-12
- Work package: F-05

## Context
Every response carries `PassReach-Server-Sig` (`api.md` §1.3, ADR 0106). Clients
(C-06) must exercise the whole plumbing — header, `ServerResponseSigInput`,
pinning `server_id = H(srv_sig_pub)`, the unsigned-503 rule — before S-01 brings
real composite signatures.

## Decision
- `srv_sig_pub` of the mock is 2689 bytes (the real size): the ASCII label
  `PASSREACH-MOCK-SIGNER-NOT-A-KEY\0` followed by a SHA-512 expansion of an
  identity seed. `server_id = H(srv_sig_pub)` as specified. Different seeds give
  different server identities for `ServerIdentityMismatch` tests.
- The "signature" is 4635 bytes (the smallest valid `signature` length): the
  ASCII label `passreach/mock-signature/v1`, then
  `HMAC-SHA-512(key = H(srv_sig_pub), msg = enc(ServerResponseSigInput))`, then
  zero filler. Whoever knows the public bytes can verify — and forge — it, which is
  the point: clients verify with the pinned public key exactly as they will with
  a real one. `GET /v1/server` lists the capabilities `mock` and
  `mock-signature`.
- Signed: every response except a successful `GET /v1/blobs/{id}` (`200` or
  `206`) and the event stream. Every error on those two endpoints is a signed
  `ErrorBody`, including an unsatisfiable `Range`, which is `400 BadRequest`
  rather than an unsigned, bodiless `416` (ADR 0503, questions 3 and 4). The
  contract tests assert both directions: downloads arrive unsigned with
  `Accept-Ranges: bytes`, range errors arrive signed.
- A request without a valid `PassReach-Nonce` gets `400 BadRequest`, signed over
  16 zero bytes.
- A body above the request limit is still read to its end and hashed (not
  kept), so the `413 TooLarge` is signed over `H(request body as sent)` like
  everything else.
- The unsigned 503 exists only as a fault switch (ADR 0504).

## Consequences
Clients can test signature checks end to end against the mock; the verifier
for the mock is `pr_mock_server::sign::verify_mock`. Nothing here is
cryptography and the labels make that visible in any capture. The two choices
for missing nonces, oversized bodies, errors of the unsigned endpoints and
unsatisfiable ranges are spec questions 1–4 in ADR 0503, each with the
alternative reading.
