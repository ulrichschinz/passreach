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

## Amendment 2026-12-13 — aligned to SCR-03

SCR-03 (`docs/scr/SCR-03-api-edge-cases.md`, ADR 0123) decided the questions
above and wrote the answers into `spec/`; the mock and the contract tests now
follow the spec, and the F-05 list of SCR-03 (19 items) is applied. Where this
ADR's decision text and the spec differ, the spec wins.

**What changed in "Checked" and "Not checked".**
- Now checked: `author_chain_seq` and the author checks of `protocol.md` §6.4
  steps 2–3 against the mock's own chain (author account, device in the
  chain, seq at most the head, active at that seq, revoke and rotation
  cut-offs), for commits and `POST /v1/vaults`; revisions (an op of an item
  in the state raises it; a purged `item_id` is never written again while
  the purging commit is held). KDF floors were already part of the closed
  schema; tests now show them.
- Still not checked: any signature (the zero-signature convention stays).
- **Rate limits are simulated**, but off by default: the mock also serves
  tests of other packages that send many requests from one address. They
  are switched on by `Config::rate_limits`, the binary's `--rate-limits` or
  `/mock/rate-limits` (ADR 0504), run on the mock clock, and cover all of
  api.md §1.6 and the signing budget of §1.3: per source, per pair with
  lock-out and a bounded table, the failure bucket, per device. The
  paragraph "Rate limits are not simulated" above is superseded; lock-out
  behaviour can now be tested against the mock.
- The defensive paths: the record lookup in `commits` is no longer one
  (a missing record is `SnapshotRequired`, SCR-03 item 5); the held
  `(item_id, revision)` clause of the revision check is new and not
  reachable through the API (a comment says why).

**Status of the 36 questions.** "Same": SCR-03 chose what the mock did.
"Changed": the mock now does what SCR-03 chose instead.

| # | Topic | SCR-03 | Mock |
|---|---|---|---|
| 1 | Missing or invalid nonce | decision 1 (also repeated and all-zero nonce) | same, extended |
| 2 | Body above the request limit | decision 2 (configured limit vs protocol ceiling) | changed: unsigned 413 above the ceiling |
| 3 | Errors of the unsigned endpoints | decision 14, fix round 1 M4 | same |
| 4 | Unsatisfiable `Range` | decision 14: new `416 RangeNotSatisfiable` | changed |
| 5 | Request `Content-Type` | decision 16: exactly the type, no parameters | changed (parameters no longer ignored) |
| 6 | Method not allowed | decision 17: `400`; other methods unsigned `400` | same, extended |
| 7 | Unknown path | decision 17: `404` | same |
| 8 | Query strings | decision 17 (also a bare `?`, also on `POST`) | same, extended |
| 9 | Body of logout | api.md §1.1 (decision 16): zero bytes, a body is `400` | changed (`{}` refused) |
| 10 | Expiry boundary | **not decided** | unchanged (valid at age L) |
| 11 | Enroll token on a Token endpoint | decision 10: `401` | same |
| 12 | Token kind vs entry type | decision 10: `403` | same |
| 13 | Request-level rule violations | decision 8: `400` | same |
| 14 | Own-endpoint types on the chain | decision 10: `400` | same |
| 15 | `genesis` in a restore upload | only implied (first entry not on the head → `ChainConflict`) | unchanged |
| 16 | Restore of an unknown account | decision 11: `404` | same |
| 17 | `vault_heads` on restore | api.md §2.6: not compared | same |
| 18 | Verifiers after a restore | decision 11 | same, every case tested |
| 19 | Pairing repeats | decision 12: idempotent | changed |
| 20 | Hand-over before hello | decision 12: `400` | same |
| 21 | Window of the pairing limit | **not decided** (only "every call counts") | unchanged (sliding) |
| 22 | Identical vault creation | decision 15: `200`; any other request `HeadMoved` | same, extended |
| 23 | The 1025th vault | **not decided** | unchanged (`TooLarge`) |
| 24 | Commit `vault_id` other than the path | covered by the general request rule (§1.7 step 6) | same |
| 25 | `author_chain_seq` | decision 15: checked, vectors fixed | changed (checked) |
| 26 | Base record never stored | decision 13: `Gone` | same |
| 27 | Snapshot cursor | decision 3: exclusive, renamed `after` | changed name |
| 28 | Commits without `after` | decision 4 | same |
| 29 | Commits `limit` | decision 4 | same |
| 30 | Commits `after` at or beyond the head | decision 5 | same |
| 31 | Chain list `after` beyond the head | decision 6 | same |
| 32 | Bootstrap `after` at or beyond `head_seq` | decision 6: empty page | changed |
| 33 | Audit `after` | decision 7 (also: every page but the last is full) | same, tested |
| 34 | Blob size above the maximum | decision 14 (attachment limit key 4; below 584 `400`) | same, extended |
| 35 | Completion with chunks missing; short chunk | decision 14: `400` | same |
| 36 | Chunk index beyond the size | decision 14: `400` | changed |

**Questions that remain (for the second spec job).** Questions 10, 15, 21
and 23 above, and these from applying SCR-03:
- R1 (question 10). One expiry rule for challenges, sessions, enroll tokens
  and mailboxes: valid at an age of exactly L seconds or not. `errors.md`
  says "older than 60 s" for challenges only.
- R2 (question 15). Say explicitly that a `genesis` entry in a restore
  upload is `ChainConflict` (it never extends a head), or make it a request
  rule (`400`).
- R3 (question 21, and every limit of §1.6). Window shape (sliding or fixed)
  and the meaning of `Retry-After` now that "every request counts, whatever
  its response": the mock counts refused requests and names the time at
  which a caller that sends nothing more is below the limit.
- R4 (question 23). The error code of the 1025th vault of an account:
  `TooLarge` is not in the §1.7 list of `TooLarge` bounds.
- R5. The lock-out of §1.6 is "exponential up to 15 min" without a start
  value or base; the mock starts at 60 s and doubles, and requests during a
  lock-out count but do not lengthen it.
- R6. The signing budget has no unit; the mock counts per minute. Whether
  requests answered with the unsigned `503` or a closed connection count
  toward the budget or (for a failing token) the failure bucket: the mock
  counts neither (contract test
  `ratelimits::closed_failures_above_the_budget_do_not_fill_the_failure_bucket`).
- R7. Order on `POST /v1/accounts`: §2.2 checks the invitation first, §1.7
  puts request rules (step 6) before state (step 8). The mock treats the
  invitation as the request's authentication (§1.4 kind "Invite") and checks
  it first, so rule-stage vectors need a known invitation to reach their
  rule.
- R8. "Exactly `application/cbor`": media types are case-insensitive in
  RFC 9110; the mock compares exactly (case-sensitive), as the text says.
- R9. Blob chunk checks: the order of `AlreadySet` (completed), index and
  length errors is not stated; the mock answers `AlreadySet` first.

## Amendment 2026-12-13 — critique round 2 of F-05

**Order fixes.** Path ids, number segments and query parameters are now
checked in the pipeline at §1.7 step 3, before authentication; the
`POST /v1/pairing` limit is counted at step 4 for every call, before the
body; restore's "more entries than key 8" (`413`) comes before its pair
limit. A hand-over is refused with `Forbidden` unless `existing_device_id`
is the caller (§2.3). An absolute-form target's authority replaces `Host`
for the `/mock/*` guard (ADR 0504).

**Defensive paths, complete list.** These error returns cannot be reached
through the API; each says so in a comment, and error-site mutation reports
them as survivors on purpose:
- `domain.rs`: the account of a valid challenge (`auth_device`,
  `ChallengeExpired`); the vault looked up again after the quota check in
  `commit_push` (`NotFound`); a record missing for a listed revision
  (`record`, `Gone`); the held `(item_id, revision)` clause of the revision
  check; `device_caller` refusing an enroll token (the pipeline refuses it at
  step 4); in `apply_entry` an entry of another account, a `genesis` entry
  and an unknown entry type (every caller, or the closed schema, refuses
  them first); restore with no entries (schema minimum 1) and restore with
  more entries than key 8 (the handler refuses it first).
- `server.rs`: the bootstrap handler's "account_id is required"
  (`check_target` refuses it at step 3); the router fallbacks `not_found`
  and `method_not_allowed` (the pipeline answers first); "too large" for a
  rate-limit count (a `u64` always fits a 64-bit `usize`). The handlers
  parse path ids and queries again after `check_target`; those parses share
  `parse_id`, `parse_query` and `q_uint` with it and cannot fail there.
- `parse.rs`: `field`, `elem`, `fixed`, `uint`, `text` and `array` refuse a
  missing or mistyped part, which the closed schema check of the body step
  has already refused for every request that reaches them.
- Reached only through the control endpoints: `set_quota` and `prune`
  (`NotFound`, tested through `/mock/quota` and `/mock/prune`).

## Amendment 2026-12-13 — critique round 3 of F-05

No change to what the mock checks; three rules it already kept were not
held by any contract test, so a server that dropped them would pass:
- The commit author account is the vault's account (protocol.md §6.7):
  `authors::author_account_must_be_the_vaults_account` (push) and
  `authors::genesis_author_account_must_be_the_callers_account`
  (`POST /v1/vaults`). Named mutant n14 now fails both.
- The `POST /v1/pairing` limit is per device (api.md §1.6):
  `pairing::pairing_limit_is_per_device`. Named mutant n04 now fails it.
  The shape of the hour window stays open (R3 of the SCR-03 amendment).
- `/mock/*` refuses more than one `Host` field with `400` (ADR 0504).

## Amendment 2026-12-14 — remaining questions answered by SCR-08
Questions 10, 15, 21 and 23 and R5 to R9 above, and the `Host` rule for
`/v1/*`, are decided in ADR 0127 (`docs/scr/SCR-08-spec-job-2.md` §6). The mock
already follows them except the `Host` rule on `/v1/*` and the new pairing
endpoint (SCR-08 work list).

## Amendment 2026-12-14 — SCR-08 work for F-05
The F-05 row of `docs/scr/SCR-08-spec-job-2.md` ("Work for the owning
packages") is done. Open points were decided by security > data
preservation > simple use > simple code > features:
1. **`PUT /v1/pairing/{id}/confirm`** (ADR 0124). Checks in the order of
   api.md §2.3: per-source limit (Open class, like `hello`), mailbox
   (`NotFound`, `Expired`), a stored hello (`BadRequest`), then once only
   (identical repeat `200 {}`, any other decision `AlreadySet`). The mock does
   not check the MAC (it never sees `ps`) and does not make the hand-over
   wait for a decision, nor refuse a decision once a hand-over is stored but
   not yet fetched: api.md gives the server no such rule, the existing device
   enforces the order, and an extra server rule would only make the mock
   stricter than `passreachd` may be (simple code, no security loss).
   `GET` serves the decision as key 3 until the hand-over is fetched.
2. **Target host on `/v1/*`** (ADR 0127, HTTP/1.1 half). Exactly one `Host`
   field, otherwise a signed `400 BadRequest`. Its place inside §1.7 step 3
   follows the order the step lists: after path, method and query (a path
   that names no endpoint stays `404`), before `Content-Type`, the
   authentication of step 4 and the configured body limit. Both answers are
   signed refusals, so the order inside the step carries no security weight;
   the listed order is the simplest to state and test. An absolute-form
   target still needs the field (RFC 9112 §3.2.2). The value is not compared
   with a configured name: api.md counts fields only and the mock has no
   name. **HTTP/1.0** is held to the same rule (security: no request under
   `/v1/` names no host; no conforming client sends HTTP/1.0, so it costs
   nothing); api.md names only HTTP/1.1 and HTTP/2 (see open question below).
   `/mock/*` keeps its own guard (ADR 0504).
3. **`sealed-rekey-grant`** (protocol.md §2.4). `DeviceGrant`, `StoredGrant`
   and the grants of `RekeyRequest` carry ct 116 … 120 bytes, not the generic
   `SealedTo` bound. Outside it is `400 BadRequest`, not `413`: a per-use
   bound, not one tied to `ServerLimits` (the vectors mark it `cddl`).
4. **Item limit** (api.md §1.5, §1.7). A commit or vault genesis after which
   the vault state holds more than 100 000 entries is `413 TooLarge`. Entries
   are those of the state after the commit: a tombstone keeps its item's
   entry, a purge removes it. In a push the check sits after `state_root`
   and before the quota, as api.md says; for a vault genesis (account
   creation and `POST /v1/vaults`) it is part of the genesis checks right
   after `state_root`, so on `POST /v1/vaults` it comes before the author
   checks and the 1025th-vault check (api.md fixes only "after `state_root`,
   before the quota"; one shared check is the simplest code). The limit is
   not a `ServerLimits` key and is never advertised; `Limits::vault_items`
   (and `/mock/config?vault_items=`, ADR 0504) lowers it for tests, because
   reaching 100 000 through the API takes 200 full commits. A unit test pins
   the default as a literal.
5. **Lock-out level reset** (api.md §1.6, SCR-08 critique m7). Unchanged
   behaviour; now held by `ratelimits::requests_during_a_lockout_delay_the_level_reset`.

Contract tests: `pairing::confirm_*`, `pairing::rejection_is_served_*`,
`ratelimits::confirm_is_limited_per_source_before_the_mailbox_lookup`,
`host::*`, `rekey_restore::rekey_grants_carry_the_rekey_grant_bound`,
`vectors::schemas_agree_with_the_scr08_vectors`,
`spec_errors::vault_item_limit_*`, and `PairingConfirm` in the `REQUESTS`
table of `vectors.rs`.

Open question for the spec owner (not decided here): api.md §1.1 states the
host rule for HTTP/1.1 and HTTP/2 only; whether a server must refuse or may
serve HTTP/1.0 requests at all is not stated. The mock holds HTTP/1.0 to the
HTTP/1.1 rule.
