# 0119 — Encoding depth, page and index limits, unsigned 503

- Status: accepted
- Date: 2026-12-12
- Work package: F-02 (critique rounds 1 and 2, F-03f critique)

## Context
Several limits and one transport exception were decided during the critique rounds
without their own record: CBOR nesting depth, records per `CommitsResponse`, size of a
persisted local index, and what a client does with an unsigned `503` that a server sends
when it is over its signing budget.

## Decision
- **Depth ≤ 32:** top-level item depth 1, each array element and map key/value +1, tag 24
  counts exactly one level (`protocol.md` §2.1 rule 8; boundary vectors in `ItemBody`).
- **`CommitsResponse.records` ≤ 500:** exactly the latest record per touched item; the
  server ends the page early.
- **Persisted local index ≤ 64 MiB** plaintext; `LocalSealed` ciphertext cap 64 MiB + 16.
- **Unsigned 503:** accepted only for a request without `Authorization`; the client acts
  on nothing in it (body and `Retry-After` beyond its own back-off cap ignored) and only
  retries. Every other unsigned response is `ServerIdentityMismatch`.
- `POST /v1/vaults` carries `kind` (`personal` | `shared`); `PUT /v1/account/envelope`
  carries the new `k_auth`, not a verifier (ADR 0105 applies).

## Consequences
`pr-format` implements the depth convention exactly; servers can shed signing load
without giving a network attacker anything to act on beyond a retry.
