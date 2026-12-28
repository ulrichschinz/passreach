# PassReach HTTP API v1 — draft (suite 0)

Status: **frozen** at checkpoint G0 on 2026-12-28 (F-02; request handling, paging and edge cases settled by SCR-03). Source: `docs/08-protokoll-praezisierung.md` §8 (binding).
Schemas: `spec/cddl/70-api.cddl` (and the structures it references); vectors:
`spec/vectors/api/`. Error codes: `spec/errors.md`. Licence: CC-BY-4.0.

## 1. General rules

### 1.1 Transport and encoding
- HTTPS only (TLS 1.3; see `docs/03` §10). Base path `/v1`.
- Request and response bodies are deterministic CBOR (`spec/protocol.md` §2.1),
  `Content-Type: application/cbor`, maps with small integer keys, **closed schemas**:
  unknown keys are rejected by both sides (`BadRequest` on the server, ServerUntrusted on
  the client). Exceptions: blob chunks and blob downloads (`application/octet-stream`) and
  the event stream (`text/event-stream`).
- Ids in paths are lowercase hex of the 16-byte id. Query values are decimal integers or
  lowercase hex.
- A response with no data has the body `EmptyBody` = `{}` (one byte `0xa0`).
- Errors: HTTP status + `ErrorBody {1: code (text, ≤ 64), 2: detail (text ≤ 1024) | null}`.
- **Request `Content-Type` (SCR-03).** A request with a body carries exactly
  `Content-Type: application/cbor` (no parameters); the chunk upload
  `PUT /v1/blobs/{id}/chunks/{n}` carries exactly `application/octet-stream`. A request
  without a body (every `GET`, and `POST /v1/auth/logout`) has zero body bytes; a
  `Content-Type` on it is ignored. A missing or other `Content-Type` on a request with a
  body, or a body on a request that takes none → `400 BadRequest`. "Exactly" is a
  case-sensitive byte comparison: `Application/CBOR` is refused, although RFC 9110 treats
  media types case-insensitively; conforming clients send the lower-case form (SCR-08,
  ADR 0127).
- **Host and `:authority` (SCR-08, ADR 0127).** A request under `/v1/` names exactly one
  target host, per HTTP version; otherwise → `400 BadRequest`, at step 3 of §1.7, signed
  like every response.
  - HTTP/1.1 (RFC 9112 §3.2): exactly one `Host` field. No `Host` field, or more than one,
    → `400`. If the request target is in absolute form, its authority replaces `Host`
    (RFC 9112 §3.2.2): the request still needs exactly one `Host` field, and the server
    uses the authority of the target.
  - HTTP/2 (RFC 9113 §8.3.1): the target host is the `:authority` pseudo-header; a `Host`
    field may be absent. More than one `Host` field, or a `Host` field whose value differs
    from `:authority`, → `400`. Without `:authority` (an intermediary that keeps `Host`,
    RFC 9113 §8.3.1), exactly one `Host` field names the target host; neither `:authority`
    nor `Host` → `400`.
  A server behind a proxy never picks one of several hosts.
- **Response `Content-Type`:** `application/cbor` for every CBOR body including errors,
  `application/octet-stream` for successful blob downloads, `text/event-stream` for the
  event stream. The header is not signed: clients decode by endpoint and status, never by
  the response `Content-Type`.
- **Paths, methods and queries (SCR-03).** A path that names no endpoint of this document
  → `404 NotFound`. A known path with a method of `GET`, `POST`, `PUT` or `DELETE` that the
  path does not define → `400 BadRequest` (there is no `405`). A path id that is not
  exactly 32 lowercase hex digits → `400 BadRequest`; a well-formed but unknown id → the
  endpoint's `NotFound` (or `Forbidden`, where stated). Query parameters: only those listed
  for the endpoint, each at most once, in any order; values canonical (decimal: digits
  only, no sign, no leading zero except `0` itself, at most 2^64 − 1; hex: lowercase,
  exactly the id length). An unknown, repeated or non-canonical parameter, or any query
  string (also a bare `?`) on an endpoint without parameters → `400 BadRequest`.

### 1.2 Headers
| Header | Direction | Value |
|---|---|---|
| `Authorization` | request | `PassReach <base64url(token)>` — session token (32 B) or `enroll_token` (32 B) |
| `PassReach-Nonce` | request | base64url (no padding) of 16 random bytes; **required on every request** |
| `PassReach-Server-Sig` | response | base64url (no padding) of the `SRV_sig` signature over `ServerResponseSigInput` |
| `Retry-After` | response | seconds, with `RateLimited` and `Unavailable` |
| `Range` / `Content-Range` | blob download | byte ranges |

### 1.3 Response-signature rule (ADR 0106)
Every response — success **and** error, including `GET /v1/server` and `GET /v1/health` —
carries `PassReach-Server-Sig`, a signature with label `passreach/v1/server-response` over
```
ServerResponseSigInput = [0, "server-response", method, target, H(request body), status,
                          H(response body), nonce]
```
`method` is the upper-case HTTP method, `target` the path plus `?query` exactly as sent
(1–2048 bytes), `H` = SHA-512 truncated to 32 bytes, `H("")` for an empty body, `nonce` the
16 bytes of `PassReach-Nonce`. Exempt: `GET /v1/blobs/{id}` (integrity via `H(blob)` in the
item) and the `200` event stream of `GET /v1/events` (hints only; every follow-up request
is signed). Every other status of `GET /v1/events` is a CBOR `ErrorBody`, signed like any
response (SCR-03 fix round 1). Snapshot pages
are signed one by one. Signing costs the server 2–4 ms. The rate limits (§1.6) do **not**
bound that load, because every `429` is signed as well; only a **global signing budget**
does (SCR-03 fix round 3). A server SHOULD keep such a budget. The budget covers every
response signed before a token has authenticated: every request to an unauthenticated
endpoint, and every request to a Token or Enroll endpoint answered at §1.7 steps 2–4.
Above it the server answers unauthenticated endpoints with an unsigned `503` and closes
the connection of every other such request without an answer (SCR-03 round 4). Requests
whose token authenticates are not counted and not affected. The budget is a number of
signatures per minute (configurable, sliding window); a request answered with the unsigned
`503` or a closed connection counts neither toward the budget nor toward the failure
bucket of §1.6 (SCR-08, ADR 0127). While the cap is reached,
every unauthenticated request, also every login (`auth/*`), gets `503`: a residual risk to availability
(`threat-model.md` §7, G5). **Unsigned 503 rule:** a client
accepts an unsigned response only if it is a `503` to a request without `Authorization`
(an unauthenticated endpoint); it acts on nothing in it (body and `Retry-After` ignored
beyond its own back-off) and only retries later. Every other unsigned response is
`ServerIdentityMismatch`. The client verifies with the pinned `SRV_sig_pub`; for
`GET /v1/server` it first checks `H(srv_sig_pub) == pinned server_id`. A missing or invalid
signature → discard the response, state `ServerIdentityMismatch`. The exemption for
`GET /v1/blobs/{id}` covers only `200` and `206` responses: every other status of that
endpoint is a CBOR `ErrorBody` and signed like any response (SCR-03). A missing or invalid
nonce, and requests that cannot be signed at all: §1.7.

### 1.4 Authentication kinds
| Kind | Meaning |
|---|---|
| — | no authentication (rate-limited as unauthenticated) |
| Invite | `invite_token` in the body |
| Token | session token of a non-revoked device |
| Enroll | `enroll_token` from the emergency-kit login (5 min, one use) |

### 1.5 Limits
| Limit | Default | `ServerLimits` key |
|---|---|---|
| Item plaintext | 262 144 B (256 KiB) | 1 |
| Records per commit | 500 | 2 |
| Commit including records | 8 388 608 B (8 MiB) | 3 |
| Attachment file | 104 857 600 B (100 MiB) | 4 |
| Request body | 9 437 184 B (9 MiB) | 5 |
| Blob upload chunk | 4 194 304 B (4 MiB) | 6 |
| Account chain entries | 10 000 | 7 |
| Page size (chain, commits, snapshot, audit) | 500 | 8 |
| Encoded `CommitsResponse` / `SnapshotResponse` page (SCR-08) | 16 777 216 B (16 MiB); the server ends a page early | — |
| Items per vault, tombstones included (SCR-08) | 100 000 | — |
| Pairing mailbox lifetime | 600 s | — |
| Challenge nonce lifetime | 60 s | — |
| Session token lifetime | 900 s | — |
| Enroll token lifetime | 300 s | — |

**Expiry boundary (SCR-08, ADR 0127).** A challenge, session, enroll token or pairing
mailbox with lifetime L is valid while its age (server time minus issue time, whole
seconds) is at most L, and expired from age L + 1 ("older than L seconds", as `errors.md`
says for challenges). Clients do not rely on the last second: they renew a session before
`expires_in` runs out.

### 1.6 Rate limits (defaults, configurable)
| Class | Limit | Key |
|---|---|---|
| Unauthenticated (incl. `POST /v1/accounts`, `pairing/{id}/hello`, `pairing/{id}/confirm`, `GET pairing/{id}`, bootstrap, paths that name no endpoint), except the next row | 30/min | source |
| Unauthenticated `auth/*` (`challenge`, `device`, `emergency-kit`, `identity-challenge`, `identity`) and `POST /v1/account/restore` | 10/min, then exponential lock-out up to 15 min | **only** the (device or account, source) pair |
| Authenticated (Token, Enroll) | 600/min | device (Enroll: the token) |
| `POST /v1/pairing` | 10/hour (ADR 0115) | device |
| Failed token authentication (SCR-03 fix round 2) | 30 failures/min | source; refuses only requests whose token fails authentication |

**Source** = peer address. If the operator declares a trusted proxy
(`passreachd --trusted-proxy`) and the connection comes from a loopback address, it is the
**last** entry of the last `X-Forwarded-For` field, the one the proxy itself added; if that
is missing or no IP address, the peer address. In every other case the header is ignored
(SCR-13).
Exceeding a limit → `429 RateLimited` with `Retry-After`. Every request counts toward its
limits, whatever its response, refused requests included. **Window and `Retry-After`
(SCR-08, ADR 0127):** every limit is a sliding window of its length (60 s, or 3600 s for
`POST /v1/pairing`); `Retry-After` is the number of whole seconds, rounded up, after which
a caller that sends nothing more is below the limit again. **Lock-out:** the first excess
of a pair locks it for 60 s; each further excess while the level is above zero doubles the
lock-out, up to 15 min. Requests during a lock-out get `429`, count, but do not lengthen
it; the level returns to zero after 15 minutes without a request over the pair's limit.
A request during a lock-out **is** a request over the limit for this purpose: it does
not lengthen the running lock-out, but it moves the start of those 15 minutes, so the
level returns to zero only 15 minutes after the last request that was over the limit or
fell into a lock-out (SCR-08).

**Sharing a source alone does not let anyone lock a device out (SCR-03 fix rounds 2
and 3).** Many devices can share one source (a subnet router, one host, a reverse proxy).
Therefore:
- `auth/*` and `POST /v1/account/restore` are limited **only** per (device or account,
  source) pair (the key is the `device_id` or `account_id` of the body), never per source:
  another tailnet member behind the same address cannot lock a device out **without
  knowing its `device_id` or the `account_id`**, and a device cannot be locked out of its
  own login by failures of another device. Whoever shares the source and knows the key can
  keep that pair over its limit and so lock that device's login (with the `account_id`:
  the account's kit and identity login and restore) out for up to 15 minutes at a time, as
  long as they keep sending; device ids are in the account chain, which bootstrap serves
  to anyone who knows the `account_id` (§2.4). Residual risk, `threat-model.md` §7 (G5).
  Only the global signing budget (§1.3) bounds the load of many pairs from one source.
- **Limiter state.** The server bounds the number of pair entries (configurable) and sizes
  the table so that the global signing budget cannot fill it with locked-out entries
  within the 15-minute maximum lock-out. It evicts, oldest first, only entries that carry
  no lock-out: no running lock-out and a lock-out level back at zero (the level returns to
  zero after 15 minutes without a request over the pair's limit). An entry is never
  evicted before that, so eviction never resets a lock-out. If every entry still carries a
  lock-out, a request for a new pair gets `429`. A request answered with the unsigned `503`
  or a closed connection creates and advances no pair entry (SCR-03 round 4).
- Requests to Token and Enroll endpoints are limited per device after authentication. A
  request whose token **fails authentication** (it would get `401` in §1.7 step 4: missing,
  unknown, spent or expired token, or a token of the wrong kind) counts toward the source's
  **failure bucket**. While the source is over it, such requests get `429` instead of
  `401`. A request whose token authenticates is **never** affected by the failure bucket or
  by any per-source limit. Clients authenticate again when their session token has expired
  by `expires_in` instead of sending it, so an honest client meets the failure bucket only
  with a token the server dropped early.
- **Dropped token behind a busy source (SCR-03 fix round 3).** If someone at the same
  source keeps the failure bucket full, a device whose token the server dropped early gets
  `429`, never `401`. Therefore a client that gets `429` on a Token endpoint while it is
  below its own per-device limit (it counts its own requests: fewer than 600 in the last
  minute, and for `POST /v1/pairing` fewer than 10 in the last hour) discards its session
  token and authenticates again (`POST /v1/auth/challenge`, `POST /v1/auth/device`; these
  are limited only per pair, so the failure bucket does not reach them) before it retries.
  It does the same after three transport failures in a row on Token endpoints (above the
  signing budget the server closes the connection of a Token or Enroll request
  answered before its token has authenticated, §1.3). It re-authenticates so at most once
  per episode: if the request with the fresh token gets `429` again, the client waits
  `Retry-After` with back-off and does not re-authenticate again until a Token request has
  succeeded; the same back-off applies after transport failures (SCR-03 round 4).

### 1.7 Request handling and order of checks (SCR-03)
**Requests a conforming client never sends.** A request whose method is not `GET`, `POST`,
`PUT` or `DELETE`, whose target is longer than 2048 bytes, or whose body exceeds the
**protocol ceiling** of 9 437 184 bytes (`protocol.md` §2.4, independent of the configured
limit) cannot be answered with a valid `ServerResponseSigInput`. The server answers it
with an **unsigned** `400`, `414` or `413` respectively, without body, with
`Connection: close`, and closes the connection. For an oversized body it stops reading at
the ceiling; with a `Content-Length` above the ceiling it reads nothing. Clients never send
such requests (they never exceed the protocol limits); a client that receives such a
response treats it like every unsigned response (`ServerIdentityMismatch`).

**Nonce.** A `PassReach-Nonce` that is missing, repeated, not base64url without padding,
not exactly 16 bytes after decoding, or all zero → `400 BadRequest`. Every response to
such a request is signed with 16 zero bytes in place of the nonce (vector
`ServerResponseSigInput/bad-nonce`; only `400`, `429` and `503` can carry the zero nonce).
Clients draw every nonce fresh from the CSPRNG and never send the zero nonce, so a response
signed over it never verifies for a client: it is `ServerIdentityMismatch` like any badly
signed response, and the client never retries verification with the zero nonce.

**Body above the configured limit.** A body above the server's configured
`max_request_bytes` (`ServerLimits` key 5) but within the protocol ceiling is read to its
end and hashed without being kept; the answer is `413 TooLarge`, signed over
`H(body as sent)` like every response. A client with stale limits thus gets a verifiable
answer.

**Order.** When a request violates several rules, the first failing step decides:
1. Server state and the per-source limit: `503 Unavailable` (standby, maintenance, signing
   budget; unsigned only as in §1.3), then `429 RateLimited` for the per-source limit
   (30/min, §1.6). That limit covers every request to an endpoint without Token or Enroll
   authentication **except** the unauthenticated `auth/*` endpoints and
   `POST /v1/account/restore` (limited only per (device or account, source) pair, see
   below), and every request to a path that names no endpoint. It never applies to Token
   and Enroll endpoints (step 4). For a Token or Enroll endpoint the server checks the
   signing budget (§1.3) here: above it, the request gets no answer at steps 2–4 (the
   connection is closed instead) and is answered only once its token has authenticated.
2. Nonce → `400 BadRequest`.
3. Path, method, query, `Host` and `Content-Type` (§1.1) → `404 NotFound` /
   `400 BadRequest`; body above the configured limit → `413 TooLarge`.
4. Authentication on Token and Enroll endpoints: a missing, unknown or expired token, or a
   token of the wrong kind (an `enroll_token` anywhere but `POST /v1/account/chain`,
   `POST /v1/account/restore` and `POST /v1/vaults/{vault_id}/commits`, §2.7) →
   `401 Unauthorized` — or `429 RateLimited` while the source is over its failure bucket
   (§1.6), or no answer (connection closed) above the global signing budget (step 1); every
   such failure counts toward that bucket. A revoked or excluded device →
   `403 DeviceRevoked`. Then the per-device limits (600/min; `POST /v1/pairing` 10/hour) →
   `429`. A request whose token authenticates is never refused by a per-source limit.
   Clients send `Authorization` only to Token and Enroll endpoints and, where §2.6 asks for
   it, to `POST /v1/account/restore`: there a header is optional, but one that is sent must
   authenticate (`401`, `403 DeviceRevoked`), checked after the pair limit (§1.6) and not
   counted toward the failure bucket. Everywhere else the server ignores it.
5. Body: deterministic CBOR and closed schema → `400 BadRequest`; a count or size above a
   bound tied to `ServerLimits` → `413 TooLarge` (list below).
6. **Request rules:** everything that can be checked on the request alone — the entry types
   an endpoint takes, hashes, epochs, seqs and links between parts of the same request, the
   grant set, the envelopes of a restore upload (the `rule` stage of `spec/vectors`) →
   `400 BadRequest`. A correct client never violates them; they are not retried.
7. Authorization: entry type not allowed for the token kind, a chain entry of another
   account, another account's vault, a blob of a vault the device may not use (§2.8), wrong
   device for a pairing payload → `403 Forbidden`; well-formed but unknown id →
   `404 NotFound` (exceptions where an endpoint says so).
8. Checks against server state, in the order the endpoint's section gives (chain entries:
   `protocol.md` §5.4; commits: §2.7).

Endpoints rate-limited per (device or account, source) — the unauthenticated `auth/*`
endpoints and `POST /v1/account/restore` — check that limit as soon as the key is decoded
(after step 5) and before any check that reveals whether an account, device, nonce or entry
exists; they have no per-source limit (§1.6).

**Bounds that give `413 TooLarge`, not `400`.** In the body step (step 5) — the vectors
mark these `cddl`, because the schema check finds them; the HTTP answer is `TooLarge` (the
client splits or refuses): request body (key 5; above the configured value already in
step 3); records or ops per commit, also in `VaultGenesis` and `CreateVaultRequest`
(key 2); a commit with its records (key 3); a `sealed_body` whose ciphertext exceeds the
**protocol maximum** of 278 544 bytes (`protocol.md` §2.4) — the configured key 1 bounds
the item plaintext, which the server cannot see; clients enforce it before sealing and the
server checks only the protocol maximum; a `BlobCreateRequest` size **above** the blob size
of a file of the configured attachment limit (key 4) or above the protocol maximum
104 989 256 (§2.8); a chunk longer than key 6; more entries in a `RestoreUploadRequest`
than key 8. In the state step (step 8, after the link to the head, `protocol.md` §5.4) and
not a schema bound: an append that would make the chain longer than key 7 (`TooLarge`,
no vector stage); the 1025th vault of an account (`POST /v1/vaults`, `protocol.md` §2.4;
SCR-08, ADR 0127); a commit (also a vault genesis) after which the vault would hold more
than 100 000 items, tombstones included (`protocol.md` §2.4, SCR-08; after `state_root`,
before the quota, §2.7). Every other schema violation, **including a size or count below its
minimum** (for example a blob size below 584), is `400 BadRequest`.

### 1.8 Paging and cursors (SCR-03, ADR 0105)
| Endpoint | Cursor | A page holds | Listing ends when |
|---|---|---|---|
| `GET /v1/account/chain` | `after` = seq | entries `after + 1 …`, ascending, ≤ key 8 | the last entry received is `head`, or the page is empty |
| `GET /v1/account/bootstrap` | `after` = seq | the same; `head_seq` | the last entry received has seq `head_seq`, or the page is empty |
| `GET /v1/vaults/{id}/commits` | `after` = counter, `limit` | commits `after + 1 …`, gap-free, ≤ min(`limit`, key 8), may end early (§2.7) | the last commit received is `head`, or the page is empty |
| `GET /v1/vaults/{id}/snapshot` | `after` = item id | records with `item_id > after`, ascending, ≤ key 8 | `next` is `null` |
| `GET /v1/audit` | `after` = event id | events with `id > after`, ascending, ≤ key 8 | the page holds fewer than key 8 events |

- **Every cursor is exclusive and named `after`.** Without `after` a listing starts at the
  beginning: chain seq 0, commit counter 0, the smallest item id, the oldest retained audit
  event.
- **`after` at or beyond the end is not an error:** the page is empty and, where the
  response has one, carries the current head (`head`, `head_seq`). The same holds for
  `after` beyond the head. This lets a client see a server that is behind.
- **One consistent read (SCR-03 fix round 2).** A page and the head it carries come from
  one consistent read of the server state (one transaction): every entry or commit up to
  the head the server reports is visible to the query that fills the page, and a snapshot
  page holds the records of the state at the `head_commit` it carries. A server never
  reports a head that its page query could not yet see; otherwise an honest server would
  produce the empty or short page that the next rules treat as withholding.
- **Bootstrap has no head hash.** `BootstrapResponse` carries only `head_seq`. Wherever the
  rules below compare a head with the client's position by seq **and** hash, bootstrap
  compares by seq only; the hash of the entry at `head_seq` is checked when the client
  verifies the delivered entries against its chain (`protocol.md` §5.5).
- **A head below the client's position.** If a listing returns a head lower than the
  `after` the client sent, or (chain, commits) the same position with another hash than the
  client holds, the client runs the ancestor check of `protocol.md` §6.9 (ServerBehind, or
  ServerUntrusted for a fork); it never reads such a page as "nothing new".
- **An empty page below the head (SCR-03 fix round 1).** A chain, bootstrap or commits page
  that holds no entries or commits although its head (`head`, `head_seq`) is **above** the
  `after` the client sent (or that is empty without `after`; for bootstrap that case is
  `GenesisMismatch`, §2.4) withholds what the
  server claims to hold: the client goes to ServerUntrusted (`ChainGap` for chain and
  bootstrap, `CommitGap` for commits) and never reads the page as "up to date". An empty
  page is up to date only when its head equals the client's position (same seq or counter
  and, for chain and commits, the hash the client holds; bootstrap: the same seq); a lower
  head is the previous rule.
- Servers fill every page up to key 8 except the last; only commit pages may end early.
  Clients stop by the "ends when" column, never by a shorter page (except audit).
- Snapshot: `next` is the item id of the **last record delivered** when more records
  follow, else `null`; a page with `next ≠ null` holds at least one record. The next page
  is requested with `after = next`. If `head_commit` differs from the first page's, the
  head moved: the client starts again without `after` (vector rule `snapshot-cursor`), at
  most 5 times in a row with jitter; then it stops, keeps its local state and tries again
  at the next sync (`protocol.md` §6.7, SCR-03 fix round 3).
- Audit: ids are unique and ascending but may have gaps (retention). `after` below the
  oldest retained id starts at the oldest retained event; it is not an error.

### 1.9 Retries (SCR-03)
Any request may be repeated after a lost response. The result of a repeat:
- **Idempotent** (an identical repeat returns the first success again and changes nothing):
  every `GET` except `GET /v1/pairing/{id}` once it has delivered the hand-over (the mailbox
  is then deleted, §2.3; a repeat gets `NotFound`, and a new device that lost that response
  starts pairing again); `POST /v1/pairing` by the same device for an unexpired mailbox;
  `PUT /v1/pairing/{id}/hello` and `PUT /v1/pairing/{id}/payload` with an identical body;
  `PUT /v1/account/rekey` (ADR 0121, 0122); `PUT /v1/account/verifiers`;
  `POST /v1/account/reconcile`;
  `POST /v1/accounts` (below); `POST /v1/vaults`;
  `POST /v1/blobs` (returns the resume point); `PUT /v1/blobs/{id}/chunks/{n}` before
  completion; `POST /v1/blobs/{id}/complete` with the same hash. A **different** body for
  an object that already exists gets the endpoint's conflict code (`AlreadySet`,
  `ChainConflict`, `HeadMoved`).
- **Appends are not replayed:** a repeated `POST /v1/account/chain`,
  `PUT /v1/account/envelope`, `PUT /v1/account/recovery` or `POST /v1/account/restore`
  gets `409 ChainConflict` (an Enroll append: `401` or `ChainConflict`, see below), a repeated
  `POST /v1/vaults/{id}/commits` gets
  `409 HeadMoved`. The client then reloads the chain or pulls, and first looks for its own
  entry or commit at the position it used (same hash of the embedded content) before it
  rebuilds anything.
- **Lost response to an Enroll append (SCR-03 fix rounds 1 and 2).** The enroll token is
  spent together with the append, so a repeat of a `device_add_recovery` append that the
  server did apply gets `401 Unauthorized` (step 4, before the link check), not
  `ChainConflict`. A repeat that races the first request (both pass step 4 before either is
  applied) gets `409 ChainConflict` once the first is appended. After a lost response, a
  `401` or a `ChainConflict` on an Enroll append (or an expired enroll token) is therefore
  not yet a failure: the client first looks for its **own entry**, which is **any** entry it
  sent during this enrolment (every rebuilt entry carries the same device keys). It reads
  `GET /v1/account/bootstrap?account_id=<id>&after=<s − 1>`, where `s` is the lowest `seq`
  among those entries, pages up to `head_seq` (§1.8), verifies the pages against the chain
  it verified at the kit login (`protocol.md` §5.5), and compares entries by
  `H(embedded content)`, never byte for byte (signatures are malleable, ADR 0101).
  - An own entry is in the chain: the device is enrolled; it authenticates with the new
    device key (`POST /v1/auth/challenge`, `POST /v1/auth/device`).
  - No own entry, and `head_seq ≥ t − 1`, where `t` is the `seq` of the latest entry it
    sent (another entry at `t`, or `head_seq = t − 1`: nothing at `t`): the append was not
    applied, and the token is unspent (it is spent only by an append). The client rebuilds
    the entry on the new head with the same device keys and appends it — with the same
    enroll token while it is unexpired, otherwise after logging in with the kit again
    (`POST /v1/auth/emergency-kit`).
  - `head_seq < t − 1`: the head is below the position the client built on; this is the
    head-below rule of §1.8 (ancestor check of `protocol.md` §6.9), not a failed append.
  It never creates a second device for one enrolment.
- **`POST /v1/accounts` (SCR-03 fix rounds 1–3).** The server keeps `H(request body)`
  with the consumed invitation, for as long as it keeps the consumed invitation and at
  least until the later of the invitation's expiry and **7 days after the consumption**
  (so that a repeat soon after consumption works also for an invitation close to its
  expiry). While it keeps the hash, a byte-identical repeat
  (compared by that hash in constant time) → `200` with the same `CreateAccountResponse`,
  nothing changes, **also after the invitation's expiry** (the repeat check comes before the
  expiry check); any other request with a consumed invitation → `InviteUsed`. A client that
  lost the response repeats the request with the same bytes.
- Single-use values are spent: a repeated `POST /v1/auth/device` or `POST /v1/auth/identity`
  gets `ChallengeExpired` (new challenge); a repeated `POST /v1/auth/logout` gets
  `401 Unauthorized`, which the client treats as success.

## 2. Endpoints

Notation: `{k: name (type)}`; types refer to `spec/cddl`. “→” separates request and
response. All endpoints may also return `BadRequest`, `RateLimited`, `Unavailable`,
`Internal`; token endpoints also `Unauthorized`, `DeviceRevoked`; endpoints with a body also
`TooLarge` (§1.7). Which error wins when several apply: §1.7.

### 2.1 Server
**`GET /v1/server`** — auth: —
→ `ServerInfoResponse {1: server_id (H(srv_sig_pub), 32 B), 2: srv_sig_pub (2689 B),
3: version (text), 4: min_client (text), 5: capabilities ([text], ≤ 32), 6: limits
(ServerLimits)}`. Errors: —. Signed as in §1.3 (this is the “+ signature” of `08`).
`version`, `min_client` and `capabilities` never change cryptographic behaviour
(`protocol.md` §2.7).

**`GET /v1/health`** — auth: — → `HealthResponse {1: status ("ok" | "degraded"),
2: role ("primary" | "standby")}`.

### 2.2 Account creation
**`POST /v1/accounts`** — auth: Invite (rate-limited as unauthenticated)
`CreateAccountRequest {1: invite_token (32 B), 2: genesis_entry (SignedChainEntry, type
genesis), 3: pw_envelope (PwEnvelope), 4: key_envelope (KeyEnvelope), 5: k_auth (32 B),
6: account_vault_genesis (VaultGenesis), 7: personal_vault_genesis (VaultGenesis)}`
→ `CreateAccountResponse {1: account_id}`.
`VaultGenesis = {1: genesis commit (SignedCommit, counter 0), 2: records ([Record] ≤ 500)}`.
**Order (SCR-08, ADR 0127):** the invitation is this request's authentication (§1.4 kind
Invite). It is read from the body once encoding and schema have passed (§1.7 step 5) and
checked before the request rules (step 6), so an unknown invitation is `InviteInvalid`
even when the body also breaks a request rule. Server checks: first, a consumed invitation
whose kept request hash equals `H(request body)` → the repeat rule below; then token valid
(known, unexpired) and unused; genesis
signatures (both); the genesis payload's
envelope hashes match fields 3 and 4; `account_id` equal everywhere; vault genesis commits
valid with matching records, each authored by the first device of the genesis entry for
this account with `author_chain_seq = 0` (`protocol.md` §6.2, SCR-03); the ids of
the account vault and the personal vault equal the genesis payload (keys 6 and 7). Of `k_auth` it stores only the verifier
`HMAC-SHA-512(pepper, k_auth)`; with the consumed invitation it also keeps `H(request
body)` for repeats (§1.9), never the body itself. `08`'s `first_device_entry` is inside the genesis
entry; `auth_verifier` is `k_auth` (ADR 0105).
**Retry (SCR-03 fix rounds 1–3):** a byte-identical repeat with the invitation this
request consumed → `200` with the same `account_id`, also after the invitation's expiry
(the server keeps `H(request body)` as long as the consumed invitation, at least until the
later of its expiry and 7 days after the consumption, and compares in constant time); any other request with a consumed invitation →
`InviteUsed` (§1.9).
Errors: `InviteInvalid`, `InviteUsed`, `BadSignature`, `TooLarge`.

### 2.3 Pairing
**`POST /v1/pairing`** — auth: Token (existing device)
`PairingCreateRequest {1: pairing_id (16 B)}` → `{}`. Mailbox lives 600 s, single use.
The per-device limit (10/hour) is checked before the mailbox is looked up, and every call
counts. A repeat by the **same** device while its mailbox is unexpired → `200 {}`, nothing
changes (the lifetime is not extended); the id held by another device's mailbox →
`AlreadySet`. An expired and deleted id may be created again (clients never reuse a pairing
secret). Errors: `RateLimited`, `AlreadySet`.

**`PUT /v1/pairing/{pairing_id}/hello`** — auth: — (rate-limited)
`PairingHello {1: device_id, 2: dk_sig_pub, 3: dk_kem_pub, 4: name (1–64), 5: platform
(1–32), 6: mac (64 B)}` → `{}`. The name obeys rule `device-name-text` (`protocol.md` §5.2,
else `BadRequest`). Accepted once: a byte-identical repeat → `200 {}`, any
other hello once one is stored → `AlreadySet`. The per-source limit is checked before the
mailbox is looked up. Errors: `NotFound`, `Expired`, `AlreadySet`.

**`PUT /v1/pairing/{pairing_id}/confirm`** — auth: — (rate-limited like `hello`; SCR-08,
ADR 0124)
`PairingConfirm {1: accept (bool), 2: mac (64 B, over PairingConfirmMacInput)}` → `{}`. The
new device's decision on the safety number (`protocol.md` §9.1 step 3). Checks in this
order: the per-source limit before the mailbox is looked up; mailbox exists (`NotFound`)
and is unexpired (`Expired`); a hello is stored (else `BadRequest`: the decision answers
a hello); accepted once: a byte-identical repeat → `200 {}`, any other decision once one is
stored → `AlreadySet`. The server cannot check the MAC (it never sees `ps`); the existing
device does. The server does **not** make the hand-over wait for a decision: the existing
device enforces the order, and a server that withholds or forges a decision only makes the
pairing fail closed. Errors: `NotFound`, `Expired`, `BadRequest`, `AlreadySet`.

**`GET /v1/pairing/{pairing_id}`** — auth: —
→ `PairingStatusResponse {1: hello (PairingHello | null), 2: handover (PairingHandover |
null), 3: confirm (PairingConfirm), absent until the new device has decided (SCR-08)}`.
Errors: `NotFound`, `Expired`. The mailbox is deleted after the handover has been
fetched by the new device or on expiry.

**`PUT /v1/pairing/{pairing_id}/payload`** — auth: Token (the device that created the
mailbox)
`PairingHandover {1: existing_device_id, 2: kem_ct (1665 B), 3: sealed
(sealed-pairing-payload: ct 173 … 62 641 bytes, SCR-08)}` → `{}`. A conforming existing
device sends it only after the new device's `PairingConfirm` with `accept = true` and a
valid MAC (`protocol.md` §9.1). Checks in this order: mailbox exists (`NotFound`) and is
unexpired (`Expired`); the caller created it and `existing_device_id` is the caller
(`Forbidden`); a hello is stored (else `BadRequest`: the hand-over is built from the hello's
transcript, so a correct client cannot send it earlier); no hand-over is stored yet — a
byte-identical repeat → `200 {}`, another hand-over → `AlreadySet`. After the new device
has fetched the hand-over the mailbox is gone (`NotFound`). Errors: `Expired`, `NotFound`,
`Forbidden`, `BadRequest`, `AlreadySet`.

### 2.4 Bootstrap (emergency kit)
**`GET /v1/account/bootstrap?account_id=<hex>[&after=<seq>]`** — auth: — (rate-limited)
→ `BootstrapResponse {1: chain page ([SignedChainEntry] 0–500, ascending seq, starting at
`after + 1` or 0), 2: pw_envelope (current), 3: key_envelope (current), 4: head_seq,
5: recovery_envelope (RecoveryEnvelope | null)}`. The client pages until
it reaches `head_seq` (§1.8). The page is empty only when `after ≥ head_seq` (SCR-03; was
`BadRequest`): the response then still carries the current envelopes and `head_seq`, and a
`head_seq` below the client's `after` is handled as in §1.8. A response to a request
without `after` that holds no entries, or whose first entry is not the genesis the client
pinned, is ServerUntrusted (`GenesisMismatch`). Devices also use this endpoint to fetch the
new key envelope when authenticating a rotation grant (`protocol.md` §8.2). Errors:
`NotFound` (unknown account), `RateLimited`.

### 2.5 Authentication
**`POST /v1/auth/challenge`** — auth: —
`AuthChallengeRequest {1: device_id}` → `AuthChallengeResponse {1: nonce (32 B)}`
(60 s, single use). Errors: `UnknownDevice`, `RateLimited`.

**`POST /v1/auth/device`** — auth: —
`AuthDeviceRequest {1: device_id, 2: nonce, 3: sig (over AuthSigInput, label
passreach/v1/auth)}` → `AuthDeviceResponse {1: token (32 B), 2: expires_in (900)}`.
**A device the restored server does not know (SCR-20, ADR 0798):** with a nonce from
`auth/identity-challenge` the device proves its key against the chain entries the server
keeps aside for that account (§2.6), and must be active at their end. The token is then an
`enroll_token` and `expires_in` is 300. Every failure (no kept entries, not active there,
wrong signature) → `BadSignature`.
Errors: `BadSignature`, `DeviceRevoked`, `ChallengeExpired`, `RateLimited`.

**`POST /v1/auth/emergency-kit`** — auth: —
`AuthEmergencyKitRequest {1: account_id, 2: k_auth (32 B)}` →
`AuthEmergencyKitResponse {1: enroll_token (32 B), 2: expires_in (300)}`. The token allows
exactly one `POST /v1/account/chain` with a `device_add_recovery` entry. Errors:
`BadCredentials`, `RateLimited`.

Unknown `account_id` → `BadCredentials` after the same work as a wrong `k_auth` (dummy
verifier, constant-time comparison); no account oracle.

**`POST /v1/auth/identity-challenge`** — auth: — (rate-limited like `auth/*`, keyed by
(account, source)). (R-01, ADR 0116.)
`AuthIdentityChallengeRequest {1: account_id}` → `AuthChallengeResponse {1: nonce}` (60 s,
single use). An unknown account also receives a random nonce. Used for `auth/identity`, and
for `auth/device` after a refused restore upload (SCR-20, ADR 0798).

**`POST /v1/auth/identity`** — auth: —. (R-01, ADR 0116.)
`AuthIdentityRequest {1: account_id, 2: nonce, 3: sig, 4: recovery_auth (32 B)}` with
`sig` by the **current** `IK_sig` over `IdentityAuthSigInput [0, "auth-identity",
server_id, account_id, nonce]`, label `passreach/v1/recovery-login` →
`AuthEmergencyKitResponse {1: enroll_token, 2: 300}`. Used by a recovery login, where
`k_auth` is unknown. **Gate (ADR 0118):** only while a valid recovery envelope exists, and
only if `HMAC(pepper, recovery_auth)` equals the stored verifier (constant time) and the
signature verifies; otherwise `BadCredentials`. The `IK_sig` alone never suffices. Errors: `BadCredentials`, `ChallengeExpired`,
`RateLimited`.

**`POST /v1/auth/logout`** — auth: Token. Body empty → `{}`. Deletes the session.

### 2.6 Account
**`GET /v1/account`** — auth: Token
→ `AccountResponse {1: account_id, 2: chain_head (ChainHead [seq, H(entry content)]),
3: vaults ([VaultInfo {1: vault_id, 2: kind ("account" | "personal" | "shared"), 3: head
(VaultHead [counter, H(commit content)]), 4: epoch}] ≤ 1024), 4: quota (Quota {1:
used_bytes, 2: limit_bytes})}`. Head hashes never include signatures (ADR 0101).

**`GET /v1/account/chain?after=<seq>`** — auth: Token
→ `ChainListResponse {1: entries ([SignedChainEntry] ≤ 500, ascending from after + 1),
2: head (ChainHead)}`. Without `after`, from seq 0; `after ≥ head` gives an empty page with
the head (§1.8).

**`POST /v1/account/chain`** — auth: Token or Enroll
`ChainAppendRequest {1: entry (SignedChainEntry)}` → `ChainAppendResponse {1: seq}`.
**Entry types (SCR-03):** this endpoint takes only `device_add`, `device_add_recovery`,
`device_revoke`, `device_rename` (SCR-10), `security_state`, `recovery_revoke` and
`rotation_end`. The types that
travel with other data have their own endpoint and are `400 BadRequest` here: `genesis`
(`POST /v1/accounts`), `pw_envelope_hash` (`PUT /v1/account/envelope`), `recovery_set`
(`PUT /v1/account/recovery`), `rotation_begin` and `identity_rotate`
(`PUT /v1/account/rekey`). **Token kinds:** `device_add_recovery` only with an Enroll token,
every other type only with a session token; the other combination → `403 Forbidden`. An
entry whose `account_id` is not the account of the token (session token: the device's
account; enroll token: the account of the kit login) → `403 Forbidden` (§1.7 step 7). The
enroll token is spent **atomically with the append** — in the same transaction, so that it
is spent if and only if its entry is appended — and not by a failed attempt (it still
expires after 300 s). A lost response to an Enroll append is resolved through bootstrap,
not by a repeat (§1.9). An entry that extends the head is accepted whoever uploads it; the
re-upload after a server restore (`protocol.md` §6.9) uses `POST /v1/account/restore`.
Server checks after the request rules, in this order (`protocol.md` §5.4): link to the head
(`ChainConflict`); chain length (`TooLarge`); signatures and signing rules
(`BadSignature`); `vault_heads` currency of `device_revoke` (`HeadsStale`). Errors:
`ChainConflict`, `BadSignature`, `HeadsStale`, `TooLarge` (chain limit), `Forbidden`,
`BadRequest`.

**`POST /v1/account/restore`** — auth: **optional** (rate-limited per (account, source) like
`auth/*`). Restore re-upload (`protocol.md` §6.9, ADR 0120, 0122). The signed entries
authenticate themselves, except `device_add_recovery`: an upload that contains one needs a
session token or an `enroll_token` of the account (SCR-14, ADR 0740), otherwise
`403 Forbidden`. A token of another account → `403 Forbidden` for every upload. An accepted
upload spends the `enroll_token`; a refused one does not.
`RestoreUploadRequest {1: entries ([SignedChainEntry] 1–500, consecutive, original
form; a rotation pair never split), 2?: pw_envelope, 3?: key_envelope, 4?: recovery_envelope
(each exactly the one the latest uploaded entry names, and present if one is named)}` →
`ChainAppendResponse {1: head seq}`. No secrets or verifiers in it. Accepted only if the
first entry links to the server head, every entry passes all signing rules and every hash
matches; atomic. **Error mapping (SCR-03):** entries of more than one account, entries that
do not link to each other, a split rotation pair, an envelope that the latest uploaded
entry does not name or a named envelope that is missing → `400 BadRequest` (request
rules); an `account_id` the server does not hold → `404 NotFound` (a restore never creates
an account; `account_id`s are random and bootstrap already answers `NotFound`); first entry
not on the server head → `409 ChainConflict` — also when the first entry is a `genesis`
entry, which never links to the head of an account the server holds (SCR-08, ADR 0127);
a signing rule → `422 BadSignature`; more
than key 8 entries → `413 TooLarge`. `vault_heads` are historic here and need not be the
current heads, but the vaults must not have gone on without the entry (ADR 0777): a
`device_revoke` or `rotation_begin` one of whose heads has another hash in the vault, or
after whose heads a device it ends has a commit → `409 HeadsStale`, for every caller; a head
the vault has not reached → `503 Restoring`. Before
such an entry the server adds the commits it keeps aside (§2.7) up to the named heads, as
far as they pass all checks; entries and commits take effect together or not at all
(ADR 0797). If those commits exceed the quota → `QuotaExceeded`. **Entries kept aside
(SCR-20, ADR 0798):** if an upload without a token fails with this `Restoring`, or with
`Forbidden` because of a `device_add_recovery`, the server keeps its valid entries up to the
first `device_add_recovery` for one hour, for the proof in `auth/device` (§2.5). A later
upload replaces them. When the chain of the account changes they go, together with every
`enroll_token` issued for them. **Verifiers after a restore (ADR 0122):** when the server accepts an
upload that contains a `pw_envelope_hash` or `identity_rotate` entry it deletes the
`k_auth` verifier, and when it contains a `recovery_set`, `recovery_revoke` or
`identity_rotate` entry it deletes the `recovery_auth` verifier, and the stored recovery
envelope becomes the one field 4 carries — none if field 4 is absent, because then the
latest of those entries is a `recovery_revoke` or `identity_rotate` (`protocol.md` §4.4).
An upload without these entry types leaves envelope and verifier unchanged. Until `PUT /v1/account/verifiers` sets a new one,
the matching login answers `BadCredentials`. Rotation grants are not restored (SCR-01 B1).
Errors: `ChainConflict`, `BadSignature`, `HeadsStale`, `Restoring`, `Forbidden`, `NotFound`,
`BadRequest`, `TooLarge`, `QuotaExceeded`, `RateLimited`.

**`PUT /v1/account/verifiers`** — auth: Token (a device active after the restore). ADR 0122.
`VerifierUpdateRequest {1?: k_auth (fresh, after a password prompt), 2?: recovery_auth
(only if the user re-entered the recovery code; requires a valid recovery envelope), 3?:
pw_envelope_hash, 4?: recovery_envelope_hash}`, at least one verifier → `{}`. Field 3 is
present exactly with field 1 and names the password envelope whose opening gave `k_auth`;
field 4 likewise with field 2. **The server compares them with the envelopes it holds, in the
same step in which it stores the HMACs; another envelope → `409 ChainConflict`, nothing
changes (SCR-23).** Otherwise a device of another branch would close the login for every
other device. Errors: `BadRequest`, `Forbidden`, `ChainConflict`.

**`POST /v1/account/reconcile`** — auth: Token. SCR-18, SCR-20, ADR 0765, ADR 0775;
`protocol.md` §6.9.
`ReconcileRequest {1: chain_head (ChainHead), 2: vault_heads ({vault_id => VaultHead} ≤
1024), 3?: finish_without ([device_id] ≤ 64)}` → `ReconcileResponse {1: restoring (bool),
2: k_auth_set (bool), 3: recovery_auth_set (bool), 4?: phase (RestorePhase)}` with
`RestorePhase {1: waiting ([device_id] ≤ 64), 2?: backup (timestamp)}`: the heads the
calling device has verified itself, and whether the account is still in the restore phase.
Fields 2 and 3 are present in every answer and say whether the server holds the verifiers
for the kit login and the recovery login; a client sets a missing `k_auth` with
`PUT /v1/account/verifiers` at the next master password it sees, whatever that is asked for,
and shows no emergency kit as one that works before that (SCR-23, ADR 0818, ADR 0836). It does not report a
recovery code without a verifier as set up. `phase` is present exactly while `restoring`
is `true`: the devices still missing and, if the backup states it, when it was made.
`finish_without` ends the phase on behalf of a person (`protocol.md` §6.9); it counts only
if `chain_head` is the server's head and it names every missing device but the caller, who
must not be missing. If it does not count, that is no error: `restoring` stays `true`.
Outside the phase the answer is `false` and nothing is compared or stored. In the phase the statement replaces
an earlier one of the same device. A chain head at or below the server's head with another
hash → `409 ChainConflict`; a vault head the server holds with another hash →
`409 HeadMoved`; a vault of another account → `403 Forbidden`; nothing is stored then. A
head above the server's, or a vault the server does not hold, is what the device is now
going to upload; one below the oldest commit the server keeps counts as held. Idempotent.
While the phase lasts, `POST /v1/account/chain`, `PUT /v1/account/envelope`,
`PUT /v1/account/recovery` and `PUT /v1/account/rekey` answer `503 Restoring` (after the
link to the head), `POST /v1/pairing` too, and `POST /v1/vaults` and
`POST /v1/vaults/{id}/commits` (after the compare-and-swap) for everything beyond what the
calling device has stated. Errors: `ChainConflict`, `HeadMoved`, `Forbidden`, `BadRequest`.

**`PUT /v1/account/envelope`** — auth: Token (password change)
`EnvelopeUpdateRequest {1: pw_envelope, 2: k_auth (new), 3: chain_entry (SignedChainEntry
of type pw_envelope_hash, hash = H(field 1))}` → `{}`. Atomic. Errors: `ChainConflict`,
`BadSignature`.

**`PUT /v1/account/rekey`** — auth: Token (rotation start, `protocol.md` §8.1, ADR 0118)
`RekeyRequest {1: rotation_begin entry, 2: identity_rotate entry (seq + 1, same signer and
epoch; hashes of fields 3 and 4), 3: pw_envelope (new URK, new ASK), 4: key_envelope (new
IK, same epoch), 5: k_auth (new), 6: grants ([DeviceGrant {1: device_id, 2: SealedTo of
RekeyGrant}] ≤ 63, sorted, exactly one per remaining device except the signer)}` → `{}`.
**Atomic:** the server appends both entries and stores envelopes and grants together, or
changes nothing; it checks `rotation_begin.vault_heads` (`HeadsStale`). It drops the
recovery envelope and verifier. **Idempotent (ADR 0121, 0122):** the server compares the
whole request byte for byte (including `k_auth` and grants) with the applied one;
identical → `200 {}`, different → `ChainConflict`; a replay never changes state. The client
re-sends it after a crash from its write-ahead record. Errors: `ChainConflict`, `BadSignature`, `HeadsStale`.

**`PUT /v1/account/recovery`** — auth: Token. (R-01, ADR 0116.)
`RecoveryUpdateRequest {1: recovery_envelope, 2: recovery_set entry (hash = H(field 1)),
3: recovery_auth (32 B; the server stores only HMAC(pepper, recovery_auth))}` → `{}`.
Atomic. Removing the recovery code is a `recovery_revoke` chain entry; the server
then deletes the envelope; it also deletes it when it accepts an `identity_rotate`.
Errors: `ChainConflict`, `BadSignature`.

**`GET /v1/account/grants`** — auth: Token
→ `GrantsResponse {1: StoredGrant {1: epoch, 2: SealedTo} | null}` — the calling device's
rotation grant, if any. **The client MUST authenticate it as in `protocol.md` §8.2**;
the server's word is not enough (ADR 0111): the grant's epoch must be that of the latest
`identity_rotate` and higher than the device's current epoch.

**`GET /v1/devices`** — auth: Token
→ `DevicesResponse {1: [DeviceInfo {1: device_id, 2: name, 3: platform, 4: last_seen
(time | null), 5: revoked (bool)}] ≤ 1024}`. `name` is the current name (after the latest
`device_rename`, `protocol.md` §5.2). Informational; the chain is authoritative.

### 2.7 Vaults
**`POST /v1/vaults`** — auth: Token
`CreateVaultRequest {1: kind ("personal" | "shared"), 2: genesis commit (SignedCommit,
counter 0), 3: records ([Record] ≤ 500)}` → `{}`. The vault id is the genesis commit's.
The server checks the commit as in `POST …/commits` (author checks, records match the ops,
`state_root`). **Retry (SCR-03):** if the vault exists and the request is byte-identical
to the one that created it (same account) → `200 {}`, nothing changes; any other request
for an existing vault id → `409 HeadMoved` (counter 0 is not on its head). Errors:
`QuotaExceeded`, `BadSignature`, `TooLarge`, `HeadMoved`.

**`GET /v1/vaults/{vault_id}/commits?after=<counter>&limit=<n>`** — auth: Token
→ `CommitsResponse {1: commits ([SignedCommit] ≤ min(limit, 500), ascending, gap-free from
after + 1), 2: records ([Record] ≤ 500), 3: head (VaultHead)}`. `records` holds exactly,
for every item touched by the delivered commits, the record of its latest op in the page,
unless a later commit of the page purges it; nothing else. The server ends the page early
so that records stay ≤ 500 and the encoded body ≤ 16 MiB (§1.5; at least one commit, which
with its records always fits: a commit is ≤ 8 MiB including records; SCR-08, which
replaces the earlier 8 MiB page bound that one maximal commit could not meet). A missing record
puts the client into ServerUntrusted (`RecordMissing`); `head` is `[counter, H(commit
content)]`, and if it names the last delivered commit its hash must match.
**Parameters (SCR-03):** without `after`, from counter 0 (the genesis commit). `limit` is
optional, at least 1 (`limit=0` → `BadRequest`), and only an upper bound: a value above the
page size (key 8) is capped, never an error; without it the page size applies. `after` at
or beyond the head → empty page with the server's head (§1.8; ServerBehind detection).
**`SnapshotRequired`** when the server no longer holds commit `after + 1`, or no longer
holds a record that this page must carry (a superseded record past its retention,
`protocol.md` §6.7); never when `after` is at or beyond the head. An honest server never
answers `SnapshotRequired` to a client that reached its head less than 90 days ago; such
a client treats it as ServerUntrusted (`SnapshotUnexpected`, 89 days by its own clock). Errors:
`SnapshotRequired` (410), `Forbidden`, `NotFound`, `BadRequest`.

**`GET /v1/vaults/{vault_id}/snapshot?after=<item_id hex>`** — auth: Token
→ `SnapshotResponse {1: head_commit (SignedCommit), 2: records ([Record] ≤ 500, ascending
item_id, all with item_id > after), 3: next (item_id | null)}`, encoded ≤ 16 MiB (the
server ends a page early, §1.5). Each page signed. The
cursor is exclusive: without `after` the first page; `next` is the item id of the last
record delivered when more follow, else `null`, and the following page is requested with
`after = next` (§1.8). (SCR-03 renamed the parameter from `page` and settled the exclusive
reading the vectors already used.) If the head moves between pages the client starts
again (at most 5 times in a row, §1.8). A client with a known head loads the snapshot
only after `SnapshotRequired`, and only if its last pull that reached the server head is
at least 89 days old by its own clock (else `SnapshotRequired` is ServerUntrusted,
`SnapshotUnexpected`); the head commit's counter must be above its known head
(`protocol.md` §6.7, SCR-03 fix round 3). Errors: `Forbidden`, `NotFound`.

**`POST /v1/vaults/{vault_id}/commits`** — auth: Token or Enroll
`CommitPushRequest {1: commit (SignedCommit), 2: records ([Record] ≤ 500, exactly the ops)}`
→ `CommitPushResponse {1: head (VaultHead)}`. Also accepts re-uploaded commits
(`protocol.md` §6.9); the author need not be the uploading device. **Server checks, in this
order (SCR-03):** request rules (records match the ops, shape of the commit) →
`BadRequest`; vault of another account → `Forbidden`, unknown vault → `NotFound`;
compare-and-swap on the head →
`HeadMoved`; author checks of `protocol.md` §6.7 (signature, author account, author device
active at `author_chain_seq` ≤ the server's chain head seq, revoke and rotation cut-offs)
→ `BadSignature`; revisions and reuse of a purged `item_id` or of a held
`(item_id, revision)` (`protocol.md` §6.7) → `BadRequest`; `state_root` →
`StateRootMismatch`; more than 100 000 items in the vault after the commit → `TooLarge`
(SCR-08); quota → `QuotaExceeded`. Errors: `HeadMoved` (409), `BadSignature`, `Forbidden`,
`StateRootMismatch`, `TooLarge`, `QuotaExceeded`, `Restoring`, `BadRequest`, `NotFound`.
**Commits kept aside (SCR-20, ADR 0797, `protocol.md` §6.9):** a commit whose
`author_chain_seq` is beyond the server's chain head, or that follows a commit kept aside,
is not checked beyond its account and the quota but kept → `503 Restoring`; the
compare-and-swap then counts the last commit kept as the head. It becomes part of the vault
only with a later `POST /v1/account/restore`. The server keeps such commits for one hour
after the last one at most, and drops them when the head of the vault moves elsewhere. With
an `enroll_token` every commit is only kept; one the vault already has is answered with the
vault's head and changes nothing. The token is not spent.

**`GET /v1/vaults/{vault_id}/records/{item_id}/{revision}`** — auth: Token
→ `RecordResponse {1: record}` (base fetch). The server returns a record while it is current
and for at least 90 days after the server accepted the commit that superseded or purged it
(`protocol.md` §6.7). A record no longer held **and a record that was never stored** both
give `410 Gone` (SCR-03): the client asks only for revisions it saw in verified commits, and
`Gone` lets it merge without base, the safe fallback. The client checks the returned record
against the `H(Record)` of the op it knows (mismatch: ServerUntrusted,
`RecordHashMismatch`). Unknown vault → `NotFound`; another account's vault → `Forbidden`.
Errors: `Gone`, `Forbidden`, `NotFound`.

### 2.8 Blobs (attachments)
**`POST /v1/blobs`** — auth: Token
`BlobCreateRequest {1: blob_id, 2: vault_id, 3: size (584 … 104 989 256)}` →
`BlobCreateResponse {1: chunks_stored}` (resume point). A blob of `size` bytes has
`count = ⌈size / c⌉` chunks, where `c` is the chunk size `ServerLimits` key 6 (4 MiB);
chunk `n < count − 1` is exactly `c` bytes, the last one `size − (count − 1) · c`. **(SCR-03)** A size **above** the blob size of a file of the configured attachment limit
(key 4; `protocol.md` §6.8) or above 104 989 256 → `413 TooLarge`; a size **below** 584 →
`400 BadRequest` (§1.7; the vectors mark both `cddl`). A repeat for an existing `blob_id` with the same vault and size returns the
resume point (`count` for a completed blob); with another vault or size → `BadRequest`.
Quota is reserved for `size` here. Errors: `TooLarge`, `QuotaExceeded`, `Forbidden`,
`BadRequest`.

**Authorization (SCR-03 fix round 1).** Chunk upload, `complete` and download are allowed
only for a device of the account that owns the blob's vault (the vault named in
`BlobCreateRequest`; Phase 4: for upload and `complete`, a device of a member allowed to
write in that vault, for download one allowed to read it); any other authenticated
device → `403 Forbidden` (§1.7 step 7). An unknown `blob_id` → `404 NotFound`.

**`PUT /v1/blobs/{blob_id}/chunks/{n}`** — auth: Token. Body: raw bytes
(`application/octet-stream`), exactly 4 MiB except the last chunk. → `{}`.
**Rules (SCR-03):** chunks are uploaded in order; `chunks_stored` is the number of chunks
`0 … chunks_stored − 1` held. `n < chunks_stored` replaces that chunk (a repeat),
`n = chunks_stored` appends; `n > chunks_stored` (a gap) or `n ≥ count` (beyond the
announced size) → `BadRequest`. A body longer than key 6 → `TooLarge`; any other length
than the one chunk `n` must have → `BadRequest`. A chunk for a completed blob →
`AlreadySet`; for an unknown blob (never created, or deleted) → `NotFound`; for a blob of
a vault the device may not write → `Forbidden`. **Order (SCR-08, ADR 0127):** `NotFound`,
`Forbidden`, then `AlreadySet` for a completed blob, then the index (`BadRequest`), then
the length (`TooLarge`, then `BadRequest`).
Errors: `TooLarge`, `NotFound`, `Forbidden`, `BadRequest`, `AlreadySet`.

**`POST /v1/blobs/{blob_id}/complete`** — auth: Token
`BlobCompleteRequest {1: sha512 (64 B of the whole blob)}` → `{}`. **(SCR-03)** Fewer than
`count` chunks stored → `BadRequest` (the client resumes from `POST /v1/blobs`). SHA-512
mismatch → `HashMismatch`, and the server discards all chunks (`chunks_stored` = 0). A
completed blob is immutable: a repeat with the same hash → `200 {}`, with another hash →
`HashMismatch` (the blob stays). A blob of a vault the device may not write →
`Forbidden`. Errors: `HashMismatch`, `NotFound`, `Forbidden`, `BadRequest`.

**`GET /v1/blobs/{blob_id}`** — auth: Token. Supports `Range`. → raw bytes, **not signed**.
**(SCR-03)** `200` (whole blob) and `206` (with `Content-Range`) are the only unsigned
answers; every error is an `ErrorBody`, signed (§1.3). `Range` takes one range
`bytes=a-b` or `bytes=a-`; another syntax or several ranges → `400 BadRequest`; a range
that starts at or beyond the blob size → `416 RangeNotSatisfiable` with
`Content-Range: bytes */<size>`; that header is not signed, so clients ignore it and
never learn the size from it. A blob that is not complete → `NotFound`. A client that
receives a blob shorter than `H(blob)` in the item implies, or a `416` for a range inside
the size it knows, treats the attachment as damaged. Errors: `NotFound`, `Forbidden`,
`BadRequest`, `RangeNotSatisfiable`.

### 2.9 Events and audit
**`GET /v1/events`** — auth: Token. Server-sent events; the `200` stream is not signed,
every error is a signed `ErrorBody` (§1.3):
`event: vault` / `data: <hex of VaultEvent {1: vault_id, 2: counter}>`,
`event: chain` / `data: <hex of ChainEvent {1: seq}>`, `event: ping` every 25 s.
Events are hints; the client fetches and verifies.

**`GET /v1/audit?after=<id>`** — auth: Token
→ `AuditResponse {1: [AuditEvent {1: id (ascending), 2: device_id | null, 3: kind (text),
4: source (text | null), 5: time}] ≤ 500}`. Kinds: `auth.device.ok`, `auth.device.fail`,
`auth.emergency_kit.ok`, `auth.emergency_kit.fail`, `auth.identity.ok`,
`auth.identity.fail` (SCR-13), `chain.append`, `envelope.update`,
`rekey`, `pairing.create`, `session.logout`, `reanchor` (client-reported), `quota.exceeded`,
`restore.reconciled` (the restore phase has ended, SCR-18).
**Paging (SCR-03):** `after` is an event id, exclusive; without it the listing starts at
the oldest retained event; ids are unique and strictly ascending (vector rule
`audit-ascending`) but may have gaps; every page but the last holds exactly key 8 events,
so a shorter page (also an empty one) ends the listing (§1.8). The listing covers the
caller's account.

### 2.10 Phase 4 (reserved, not part of the G0 freeze)
`GET/POST /v1/vaults/{id}/members` (member log, `SignedMemberLogEntry`),
`GET/POST /v1/vaults/{id}/grants` (`SignedVaultKeyGrant`),
`GET /v1/contacts/{account_id}` (`SignedContactCard`). Bodies are defined by a spec change
request before Phase 4.

## 3. Endpoint summary
| Method and path | Auth | Request → Response | Error codes |
|---|---|---|---|
| `GET /v1/server` | — | → `ServerInfoResponse` | — |
| `GET /v1/health` | — | → `HealthResponse` | — |
| `POST /v1/accounts` | Invite | `CreateAccountRequest` → `CreateAccountResponse` (identical repeat: same response) | `InviteInvalid`, `InviteUsed`, `BadSignature` |
| `POST /v1/pairing` | Token | `PairingCreateRequest` → `{}` | `RateLimited`, `AlreadySet` |
| `PUT /v1/pairing/{id}/hello` | — | `PairingHello` → `{}` | `NotFound`, `Expired`, `AlreadySet` |
| `PUT /v1/pairing/{id}/confirm` | — | `PairingConfirm` → `{}` (SCR-08) | `NotFound`, `Expired`, `BadRequest`, `AlreadySet` |
| `GET /v1/pairing/{id}` | — | → `PairingStatusResponse` | `NotFound`, `Expired` |
| `PUT /v1/pairing/{id}/payload` | Token | `PairingHandover` → `{}` | `Expired`, `NotFound`, `Forbidden`, `BadRequest`, `AlreadySet` |
| `GET /v1/account/bootstrap` | — | → `BootstrapResponse` | `NotFound`, `RateLimited` |
| `POST /v1/auth/challenge` | — | `AuthChallengeRequest` → `AuthChallengeResponse` | `UnknownDevice`, `RateLimited` |
| `POST /v1/auth/device` | — | `AuthDeviceRequest` → `AuthDeviceResponse` | `BadSignature`, `DeviceRevoked` |
| `POST /v1/auth/emergency-kit` | — | `AuthEmergencyKitRequest` → `AuthEmergencyKitResponse` | `BadCredentials`, `RateLimited` |
| `POST /v1/auth/identity-challenge` | — | `AuthIdentityChallengeRequest` → `AuthChallengeResponse` | `RateLimited` |
| `POST /v1/auth/identity` | — | `AuthIdentityRequest` → `AuthEmergencyKitResponse` | `BadCredentials`, `ChallengeExpired` |
| `POST /v1/auth/logout` | Token | → `{}` | — |
| `GET /v1/account` | Token | → `AccountResponse` | — |
| `GET /v1/account/chain` | Token | → `ChainListResponse` | — |
| `POST /v1/account/chain` | Token/Enroll | `ChainAppendRequest` → `ChainAppendResponse` | `ChainConflict`, `BadSignature`, `HeadsStale`, `TooLarge`, `Forbidden` |
| `PUT /v1/account/envelope` | Token | `EnvelopeUpdateRequest` → `{}` | `ChainConflict` |
| `PUT /v1/account/rekey` | Token | `RekeyRequest` → `{}` | `ChainConflict` |
| `PUT /v1/account/recovery` | Token | `RecoveryUpdateRequest` → `{}` | `ChainConflict`, `BadSignature` |
| `POST /v1/account/restore` | — (rate-limited; Token or Enroll for `device_add_recovery`) | `RestoreUploadRequest` → `ChainAppendResponse` | `ChainConflict`, `BadSignature`, `HeadsStale`, `Restoring`, `Forbidden`, `NotFound`, `TooLarge`, `QuotaExceeded`, `RateLimited` |
| `PUT /v1/account/verifiers` | Token | `VerifierUpdateRequest` → `{}` | `BadRequest`, `Forbidden` |
| `POST /v1/account/reconcile` | Token | `ReconcileRequest` → `ReconcileResponse` | `ChainConflict`, `HeadMoved`, `Forbidden` |
| `GET /v1/account/grants` | Token | → `GrantsResponse` | — |
| `GET /v1/devices` | Token | → `DevicesResponse` | — |
| `POST /v1/vaults` | Token | `CreateVaultRequest` → `{}` | `QuotaExceeded`, `BadSignature`, `TooLarge`, `HeadMoved` |
| `GET /v1/vaults/{id}/commits` | Token | → `CommitsResponse` | `SnapshotRequired` |
| `GET /v1/vaults/{id}/snapshot?after=` | Token | → `SnapshotResponse` | — |
| `POST /v1/vaults/{id}/commits` | Token/Enroll | `CommitPushRequest` → `CommitPushResponse` | `HeadMoved`, `BadSignature`, `Forbidden`, `StateRootMismatch`, `TooLarge`, `QuotaExceeded`, `Restoring` |
| `GET /v1/vaults/{id}/records/{item}/{rev}` | Token | → `RecordResponse` | `Gone`, `NotFound` |
| `POST /v1/blobs` | Token | `BlobCreateRequest` → `BlobCreateResponse` | `TooLarge`, `QuotaExceeded` |
| `PUT /v1/blobs/{id}/chunks/{n}` | Token | bytes → `{}` | `TooLarge`, `AlreadySet`, `NotFound`, `Forbidden` |
| `POST /v1/blobs/{id}/complete` | Token | `BlobCompleteRequest` → `{}` | `HashMismatch`, `Forbidden` |
| `GET /v1/blobs/{id}` | Token | → bytes (`200`/`206` unsigned) | `NotFound`, `Forbidden`, `RangeNotSatisfiable` |
| `GET /v1/events` | Token | SSE (`200` unsigned; errors signed) | — |
| `GET /v1/audit` | Token | → `AuditResponse` | — |
