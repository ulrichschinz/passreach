# 0106 — Rule for signed server responses

- Status: accepted
- Date: 2026-12-11
- Work package: F-02

## Context
`08` §7.3 defines the signed tuple, but not the struct type, the header encodings, how
an empty body is hashed, whether error responses and `GET /v1/server` are signed, and
whether the nonce is mandatory.

## Decision
- Signed message: `ServerResponseSigInput = [suite, "server-response", method, target,
  H(request body), status, H(response body), nonce]`, label
  `passreach/v1/server-response` (the `08` text omits the prefix). `target` is path plus
  `?query` exactly as sent. An empty body hashes as `H("")`.
- Every response is signed, **including errors and `GET /v1/server`**, except blob
  downloads and the SSE stream (`08` §7.3). For `GET /v1/server` the client checks the
  signature with the `srv_sig_pub` from the body after checking
  `H(srv_sig_pub) = pinned fingerprint`.
- The client sends `PassReach-Nonce` (16 random bytes, base64url without padding) on every
  request; the server returns `PassReach-Server-Sig` (base64url signature). A missing or
  invalid signature puts the client into `ServerIdentityMismatch`.

## Consequences
Error codes cannot be forged by a network attacker who breaks TLS. One signature (≈ 2 ms)
per response on the server.
