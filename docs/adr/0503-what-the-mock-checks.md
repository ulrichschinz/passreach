# 0503 — What the mock checks, the zero-signature convention, unlisted errors

- Status: accepted
- Date: 2026-12-12
- Work package: F-05

## Context
The F-05 card says the mock does not verify signatures. A mock that accepts
everything would let clients pass tests that `passreachd` fails, so it should
enforce everything that needs no cryptography. Several error cases have no code
in `api.md`, and some rules of `api.md` can be read two ways.

## Decision
- **Checked:** encoding and closed schemas (ADR 0501); request `Content-Type`;
  ids, queries and limits; sessions, enroll tokens, nonce expiry and single
  use, constant-time verifier comparison with a dummy verifier for unknown
  accounts; chain links (`seq`, `prev_hash`) and the structural signing rules
  of `protocol.md` §5.3 (active signer, unique device ids, revoke targets,
  rotation order and epochs, genesis signer); `vault_heads` currency
  (`HeadsStale`) on chain appends and rekey, not on restore uploads (historic
  heads); envelope hashes against entries; commit CAS on counter **and**
  parent hash, shape (sorted ops and purged, disjoint, zero parent iff counter
  0), author account and active author device, records exactly matching the
  ops, `state_root`; quota; at most 1024 vaults per account; blob chunk sizes
  and SHA-512; the rekey replay rule (byte-for-byte comparison with the last
  applied request).
- **Not checked:** any signature; `author_chain_seq` (question 25 below);
  revision monotonicity; KDF floors.
- **Rate limits are not simulated, except `POST /v1/pairing`.** The mock
  counts only pairing creations (10 per device in a sliding hour, ADR 0115,
  `Retry-After` until the oldest leaves the window). The other limits of
  api.md §1.6 — 30/min unauthenticated per source, 10/min on `auth/*` per
  (device or account, source) **with exponential lock-out up to 15 min**,
  600/min authenticated per device — are **not** enforced. `RateLimited` on
  any endpoint exists only as a fault switch (`/mock/faults/error?code=RateLimited`,
  ADR 0504), which tests that a client honours `Retry-After`, nothing more.
  **Lock-out behaviour (escalation, the 15-minute cap, keying by pair so that
  another tailnet member cannot lock a device out) cannot be tested against
  the mock**; those tests belong to S-xx against `passreachd`. An organic
  limiter was left out: it would make shared-mock runs order-dependent and
  would still not be the server's implementation.
- **Zero-signature convention:** a signature consisting only of zero bytes is
  invalid (`BadSignature`, or `BadCredentials` on the identity login). This is
  the only signature rule and holds for a real verifier as well, so the same
  contract tests exercise `BadSignature` against the mock and `passreachd`.
- **Defensive paths.** Five error returns in `domain.rs` cannot be reached
  through the API and say so in a comment: the account of a valid challenge
  (`auth_device`, `ChallengeExpired`), the vault looked up again after the
  quota check in `commit_push` (`NotFound`), a record missing for a listed
  revision (`record`, `Gone`); and two that only the control endpoints reach
  (`set_quota`, `prune`: `NotFound`, tested through `/mock/quota` and
  `/mock/prune`). Mutation testing reports the first three as survivors.

### Spec questions for F-02
Every place where `api.md` or `errors.md` is silent or ambiguous, with the
behaviour the mock and the contract tests implement and the other reading.
The contract tests encode the chosen behaviour; F-02 confirms or changes each
item before G0. ADR 0502 and ADR 0505 refer to these numbers.

*Transport and signing*
1. **Request without a valid `PassReach-Nonce`.** Chosen: `400 BadRequest`,
   signed over 16 zero bytes as the nonce. Alternative: an unsigned `400`
   (there is no nonce to bind), which a client must then accept as an
   exception to the unsigned-response rule.
2. **Body above the request limit.** Chosen: read to the end (hashed, not
   kept), `413 TooLarge` signed over `H(body as sent)`. Alternative: stop
   reading at the limit and close the connection after a `413` signed over
   `H("")` or unsigned, which saves bandwidth but cannot bind the body.
3. **Errors on the unsigned endpoints** (`GET /v1/blobs/{id}`,
   `GET /v1/events`). Chosen: signed like every error. Alternative: unsigned
   like their success responses (§1.3 exempts the endpoint, not the status).
4. **Unsatisfiable `Range` on `GET /v1/blobs/{id}`.** Chosen: signed
   `400 BadRequest` with `ErrorBody` (errors.md has no code for it).
   Alternative: RFC 9110 `416 Range Not Satisfiable` with
   `Content-Range: bytes */<size>`, which needs a code in errors.md (e.g.
   `RangeNotSatisfiable`) and a rule whether it is signed.
5. **Missing or wrong request `Content-Type`.** Chosen: `400 BadRequest`;
   `application/cbor` on every `POST`/`PUT` under `/v1/`,
   `application/octet-stream` on blob chunks; parameters and case ignored; a
   request with an empty body (logout) may omit it. Alternative: `415
   Unsupported Media Type` with a new code in errors.md, or not checking the
   header at all and relying on the CBOR decoder.
6. **Method not allowed on a known path.** Chosen: `400 BadRequest` with
   `ErrorBody` (all endpoints may return `BadRequest`). Alternative: `405
   Method Not Allowed` with an `Allow` header and a new code.
7. **Unknown path.** Chosen: `404 NotFound` with `ErrorBody`. Alternative:
   `400 BadRequest` (errors.md defines `NotFound` as "unknown id").
8. **Query strings.** Chosen: an unknown parameter, a parameter given twice,
   a malformed pair, a number with a leading zero or sign and an id that is
   not 32 lowercase hex digits are `400 BadRequest`. Alternative: ignore
   unknown parameters (common HTTP practice) and accept non-canonical
   numbers.
9. **Body of `POST /v1/auth/logout`** ("Body empty"). Chosen: no bytes or
   `{}` (`0xa0`); anything else `400 BadRequest`. Alternative: strictly no
   bytes.

*Lifetimes and authentication*
10. **Expiry boundary.** Chosen, for challenges (60 s), sessions (900 s),
    enroll tokens (300 s) and pairing mailboxes (600 s) alike: valid at an
    age of exactly L seconds, expired from L + 1 (errors.md: "older than
    60 s"). Alternative: expired at an age of L (`now ≥ issued + L`).
11. **Enroll token on a Token endpoint** (e.g. `GET /v1/account`). Chosen:
    `401 Unauthorized` (it is not a session). Alternative: `403 Forbidden`
    (authenticated, but not allowed).
12. **`device_add_recovery` with a session token, or another entry type with
    an enroll token.** Chosen: `403 Forbidden`. Alternative: `401
    Unauthorized` for the enroll case, `400 BadRequest` for the session case.

*Account chain*
13. **Request-level rule violations** (wrong entry type for the endpoint,
    envelope hash or epoch mismatch, rekey entries not adjacent, wrong grant
    set, split rotation pair, restore envelope missing or not named by an
    entry). Chosen: `400 BadRequest`. Alternative: `BadSignature` (they are
    signing rules of `protocol.md` §5.3 in part) or `ChainConflict`.
14. **Entry types with their own endpoint** (`genesis`, `pw_envelope_hash`,
    `recovery_set`, `rotation_begin`, `identity_rotate`) on
    `POST /v1/account/chain`. Chosen: `400 BadRequest`. Alternative:
    accept them there too, or `ChainConflict` for `genesis` (it never extends
    a head), matching question 15.
15. **`genesis` in a restore upload.** Chosen: `409 ChainConflict` (it cannot
    link to any server head). Alternative: `400 BadRequest`, matching
    question 14.
16. **Restore upload for an unknown account.** Chosen: `404 NotFound` (not
    listed for the endpoint). Alternative: `409 ChainConflict` (nothing to
    link to) or `400 BadRequest`.
17. **`vault_heads` on restore uploads.** Chosen: not compared (the entries
    are historic). Alternative: compare and answer `HeadsStale`, which would
    reject every restore after later commits.
18. **Restore upload with a new password or recovery envelope.** Chosen: the
    matching verifier is cleared until `PUT /v1/account/verifiers`
    (ADR 0122), so kit or identity login is closed meanwhile. Alternative:
    keep the old verifier.

*Pairing*
19. **Second `POST /v1/pairing` with the same id, hand-over deposited twice.**
    Chosen: `409 AlreadySet`. Alternative: `200 {}` for an identical repeat
    (idempotent retry), `AlreadySet` only for a different one.
20. **Hand-over before hello.** Chosen: `400 BadRequest`. Alternative:
    accept it (the mailbox holds both independently) or `409`.
21. **Window of the pairing limit.** Chosen: sliding 3600 s per device,
    `Retry-After` until the oldest creation leaves it. Alternative: fixed
    clock hours.

*Vaults*
22. **Identical `POST /v1/vaults` retry** (same id, same genesis commit).
    Chosen: `200 {}`. Alternative: `400 BadRequest` "vault exists".
23. **The 1025th vault of an account.** Chosen: `413 TooLarge` (a limit).
    Alternative: `507 QuotaExceeded` or `400 BadRequest`.
24. **Commit whose `vault_id` differs from the path.** Chosen: `400
    BadRequest`. Alternative: `403 Forbidden`.
25. **`author_chain_seq` of commits.** Chosen: not checked, because the spec
    vectors use 1 for genesis commits made at chain seq 0. Alternative: check
    that the author was active at that seq and that it is not beyond the chain
    head — which needs the vectors fixed first.
26. **Base record that was never stored.** Chosen: `410 Gone`. Alternative:
    `404 NotFound` (api.md lists only `Gone` and `Forbidden`).

*Paging (ADR 0505)*
27. **Snapshot `page` cursor.** Chosen: exclusive — the page holds the
    records with `item_id > page`; `next` is the last delivered id (matches
    the vector `SnapshotResponse/first-page`). Alternative: inclusive
    ("starting at `page`"), which repeats one record per page.
28. **Commits without `after`.** Chosen: from counter 0. Alternative:
    `after` required.
29. **Commits `limit`.** Chosen: capped at the page size; `limit=0` is
    `400 BadRequest`. Alternative: `limit` above the page size is `400`;
    `limit=0` gives an empty page.
30. **Commits `after` at or beyond the head.** Chosen: an empty page with the
    server head (a client ahead sees a lower head: ServerBehind).
    Alternative: `400` or `404`.
31. **Chain list `after` beyond the head.** Chosen: an empty page.
    Alternative: `400 BadRequest`.
32. **Bootstrap `after` at or beyond `head_seq`.** Chosen: `400 BadRequest`
    (the page must hold 1–500 entries). Alternative: an empty page.
33. **Audit `after`.** Chosen: an event id, exclusive; without it, from the
    first event. Alternative: inclusive, or an opaque cursor.

*Blobs*
34. **Blob size above the attachment maximum.** Chosen: `413 TooLarge`.
    Alternative: `400 BadRequest` (the vectors call it a schema failure).
35. **Blob completion with chunks missing; a short chunk that is not the
    last.** Chosen: `400 BadRequest`. Alternative: `422 HashMismatch` for the
    completion, `413 TooLarge` for the chunk.
36. **Chunk index beyond the blob size.** Chosen: `413 TooLarge`.
    Alternative: `400 BadRequest` or `404 NotFound`.

## Consequences
The contract tests encode these choices; the numbered list above is the
whole set handed to F-02. Rate-limit and lock-out behaviour stay untested
until a test suite runs against `passreachd`.
