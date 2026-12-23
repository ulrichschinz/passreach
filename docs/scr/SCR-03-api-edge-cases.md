# SCR-03 — API edge cases settled after the mock server (F-02 follow-up)

- Status: applied in `spec/` on branch `f02b-spec-clarifications` (to be merged by the
  coordinator before G0, ahead of F-04, F-05 and C-02); fix rounds 1–3 applied; the
  owner chose **option B** for the save prompt on 2026-12-22 (SCR-12 section 3). The text
  below, written before, still calls that choice pending
- Date: 2026-12-12
- Author package: F-02 follow-up (spec clarifications), decision record ADR 0123
- Kind: spec change request per `docs/05-implementierungsplan.md` §2.1

## Reason
Building the mock server (F-05, ADRs 0502, 0503, 0505 on branch
`worktree-agent-a5c26e263abf963a6`) found places where `spec/api.md` and `spec/errors.md`
are silent or ambiguous, and chose a behaviour for each. Those choices were proposals.
This SCR decides each case on its merits — the reading that is safest and simplest for
clients and the same across endpoints — and writes it into `spec/`. It also applies the
pending cross-document amendment to ADR 0111 (grant epoch) from the F-03c critique.

## Affected packages
| Package | Effect |
|---|---|
| F-05 mock server, contract tests | Must follow the rules below; the list at the end names every difference from the mock |
| F-04 client contract and fake | Error enum and sub-codes, snapshot parameter, retry semantics visible in the contract |
| C-02 `pr-format` | `BootstrapResponse` page may be empty; new structural rules; changed vector bytes (genesis commits) |
| C-06 `pr-sync`, C-03 `pr-account` | Paging end conditions, ServerBehind detection on an empty page with a lower head, retry handling, restore order; fix round 2: snapshot head check and merge base, re-creation under a new `item_id`, Enroll own-entry search; fix round 3: `SnapshotUnexpected` within 89 days, snapshot retry bound, Restoring in a snapshot gap, re-creation details, re-authentication after a failure-bucket `429` |
| S-xx server | Order of checks, nonce and body handling, idempotent repeats, retention, blob rules, author and revision checks; fix round 2: consistent reads, rate-limit keys and failure bucket; fix round 3: signing budget, bounded limiter state, reuse rejection, 7-day request hash |
| T-01 attack server | New cases: zero-nonce replay, inclusive snapshot cursor, lower head on an empty page, unsigned blob error, withheld entries on an empty page (fix round 1); snapshot head at the equal counter with another hash, lower snapshot head after a long offline time, Enroll `ChainConflict` race (fix round 2); fork joined by `SnapshotRequired`, equal snapshot head, head in a snapshot gap, moving snapshot head, failure-bucket flood (fix round 3) |
| T-03, T-03b, T-04, E-06, E-03, C-08, C-12 | Amended SCR-02 rule 7 (update only on a Match), Related needs the same scheme and port (fix round 1); SCR-02 rule 8 "no stored-password oracle" (fix round 2), rewritten as option B "badge only" with the T-03 expectation format changes and the T-04 indistinguishability test (fix round 3); C-12: a purge never deletes a blob (fix round 3) |

## Decisions
"Mock" names what ADR 0502/0503/0505 chose; "=" means the same rule.

| # | Question | Rule now in the spec | Alternative reading and why not | Mock | Where |
|---|---|---|---|---|---|
| 1 | Missing or invalid `PassReach-Nonce` | `400 BadRequest`, signed over 16 zero bytes in place of the nonce. "Invalid" includes a repeated header, wrong base64url, length ≠ 16 and the all-zero nonce. Checked right after `503`/per-source `429`. Only `400`, `429`, `503` can carry the zero nonce (vector rule). Clients never send the zero nonce and never verify with it, so such a response is `ServerIdentityMismatch` for them. | Unsigned `400`: breaks "every response is signed" and is indistinguishable from tampering. Echoing the header bytes: not 16 bytes, cannot fill the CDDL. Accepting zero-nonce signatures on the client: replayable. | = (plus: all-zero and repeated nonce now invalid) | api §1.7; protocol §10.2; vector `ServerResponseSigInput/bad-nonce`, `zero-nonce-success` |
| 2 | Body above the 9 MiB request limit | Above the **configured** limit but within the protocol ceiling (9 437 184): read to the end, hash, `413 TooLarge` signed over `H(body as sent)`. Above the **protocol ceiling**: stop reading (nothing if `Content-Length` says so), unsigned `413` without body, `Connection: close`. Same class: method outside `GET/POST/PUT/DELETE` (unsigned `400`), target > 2048 bytes (unsigned `414`). | Always read to the end: unbounded read is a DoS lever. Sign over `H("")`: a special case in every client. Conforming clients never exceed the protocol limits, so they always get a verifiable answer. | = up to the ceiling; above it the mock still reads and signs | api §1.7; protocol §10.2 |
| 3 | Snapshot cursor | **Exclusive**, like every cursor; parameter **renamed `page` → `after`**; a page holds `item_id > after`; `next` = item id of the last record delivered when more follow, else `null`; `next ≠ null` ⇒ at least one record. | Inclusive ("starting at `page`", ADR 0105 text): needs a look-ahead, breaks when the next record is purged, and differs from every other cursor. The vector already used the exclusive reading. | = semantics; name differs (`page`) | api §1.8, §2.7; CDDL comment; ADR 0105 amendment; `08` §8; vector rule `snapshot-cursor` |
| 4 | Commits: missing `after`, `limit=0`, cap | No `after` → from counter 0 (genesis). `limit` optional, ≥ 1; `limit=0` → `400`; above the page size (key 8) → silently capped; it is only an upper bound. | `limit` above the cap → `400`: forces clients to track key 8 for no safety gain. `limit=0` as "default": hides client bugs. | = | api §2.7 |
| 5 | Commits `after` at/beyond head; `SnapshotRequired` | Empty page with the server's head (never an error, never `SnapshotRequired`); a head below the client's `after`, or same counter with another hash, triggers the §6.9 ancestor check (ServerBehind / ServerUntrusted). `SnapshotRequired` iff the server no longer holds commit `after + 1` **or a record the page must carry** (superseded records are kept only 90 days, commits 400). | An error for `after > head`: hides the head the client needs to detect a server that is behind. | = for the head; the record-retention clause is new | api §1.8, §2.7; errors `SnapshotRequired` |
| 6 | Chain empty page vs bootstrap `BadRequest` | Made consistent: **both** return an empty page with the head (`head` / `head_seq`) when `after ≥ head`. `BootstrapResponse` chain is now `[0*500]`. Without `after` an empty bootstrap page, or a first entry that is not the pinned genesis, is ServerUntrusted (`GenesisMismatch`). | Keep bootstrap `BadRequest`: a device whose chain is ahead (it uses bootstrap for grant envelopes, §8.2) could not see `head_seq`, and the two endpoints would differ for no reason. | differs (mock: `BadRequest`) | api §1.8, §2.4; CDDL `BootstrapResponse`; vector `BootstrapResponse/up-to-date` |
| 7 | Audit `after` | Exclusive event id; without it from the oldest retained event; ids unique and strictly ascending, gaps allowed; `after` below the oldest retained is not an error; every page but the last is full (key 8), so a shorter (or empty) page ends the listing. | "Stop at an empty page only": one extra request each time. No head exists for audit, so page length is the only end signal. | = (full pages now required) | api §1.8, §2.9; vector rule `audit-ascending` |
| 8 | Request-level violations not listed | **`400 BadRequest`** for every **request rule** (checkable on the request alone): wrong entry type for a field or endpoint, envelope hash or epoch mismatch, entries not adjacent or not consecutive, grant set, split rotation pair, missing or unnamed restore envelope, entries of more than one account. These are exactly the `rule` stage of the vectors. | `ChainConflict`: is retryable, a deterministic bug would loop. `BadSignature`: misleading, nothing is wrong with a signature. | = | api §1.7 step 6; errors `BadRequest` |
| 9 | `BadSignature` vs `ChainConflict` | `ChainConflict` **only** when the entry (or first entry) does not extend the server head (`seq`, `prev_hash`), plus a non-identical rekey replay. Everything about *whether this signer may sign here* — signature, inactive/unknown/excluded signer, current IK, reused device id, revoke target, rotation order and epoch, genesis signer, `rotation_begin` listing an inactive device — is `BadSignature`. Links **inside** a request are `BadRequest`. Order: link → chain limit (`TooLarge`) → signing rules → `HeadsStale`. | Signing rules before the link check: a stale but otherwise fine entry would get `BadSignature` (not retried) although a rebuild fixes it. | = split; order now fixed | protocol §5.4; api §2.6; errors |
| 10 | Token kinds vs entry types | On `POST /v1/account/chain`: `device_add_recovery` with a session token, or any other type with an enroll token → `403 Forbidden`. Types with their own endpoint (`genesis`, `pw_envelope_hash`, `recovery_set`, `rotation_begin`, `identity_rotate`) → `400 BadRequest` (request rule, checked before authorization). An enroll token on any other endpoint → `401 Unauthorized` (it is not a session credential). The enroll token is spent only when its entry is appended. Re-uploads after a restore go through `/restore`. | Enroll token elsewhere → `403`: suggests a valid credential with missing rights. Spending the token on a failed attempt: a `ChainConflict` race would force a new kit login. | = for the first three; the `401` and spending rule are new | api §2.6, §1.7 step 4; protocol §5.4; vector rule `chain-append-type` |
| 11 | Restore for an unknown account; verifiers | Unknown account → `404 NotFound`; a restore never creates an account (that needs an invitation). Not an account oracle beyond bootstrap, which already answers `NotFound`, and ids are 128-bit random. Accepting an upload with `pw_envelope_hash` or `identity_rotate` deletes the `k_auth` verifier; with `recovery_set`, `recovery_revoke` or `identity_rotate` the `recovery_auth` verifier; the matching login answers `BadCredentials` until `PUT /v1/account/verifiers`. | `ChainConflict` for an unknown account: the client would reload and retry forever. Keeping the old verifier: the old password (perhaps the leaked one) would still open kit login. | = | api §2.6; protocol §6.9 |
| 12 | Pairing repeats and order | `POST /v1/pairing` repeat by the **same** device for an unexpired mailbox → `200 {}` (lifetime not extended); the id held by another device → `AlreadySet`. Byte-identical repeat of hello or hand-over → `200 {}`; a different one once stored → `AlreadySet`. Hand-over before hello → `400 BadRequest` (a correct client cannot build it). Rate limits are checked before the mailbox lookup and every call counts. | `AlreadySet` for every repeat (mock): a lost response would force the user to restart pairing with a new link. | differs: idempotent repeats | api §2.3, §1.9 |
| 13 | Base record never stored; retention | Never stored and no longer held are both `410 Gone`; the client merges without base. Records are kept while current and at least 90 days after the server accepted the superseding or purging commit. The client checks a returned record against the op hash it knows. | `NotFound` for "never stored": the server would have to remember every hash ever deleted to tell the two apart, and the client's safe action is the same. | = | api §2.7; protocol §6.7; errors `Gone` |
| 14 | Blobs | Size **above** 104 989 256 or above the blob size of a file of the configured attachment limit → `413 TooLarge`; size **below** 584 → `400 BadRequest` (fix round 1; the vectors mark both `cddl`: the schema finds them, the HTTP code differs as for every bound). Chunk upload, `complete` and download only for devices of the account that owns the blob's vault (Phase 4: writers, for download readers) → else `403 Forbidden` (fix round 1). Chunks in order: `n > chunks_stored` (gap) or `n ≥ count` (beyond the size) → `400`; length > 4 MiB → `413`; any other wrong length → `400`; chunk on a completed blob → `AlreadySet`. Complete with chunks missing → `400`; mismatch → `HashMismatch` and the chunks are discarded; repeat with the same hash → `200`. Create repeat → resume point; other vault or size → `400`. `GET`: only `200`/`206` unsigned; every error is a signed `ErrorBody`; bad `Range` syntax or several ranges → `400`; a range starting at or beyond the size → **new `416 RangeNotSatisfiable`**; incomplete blob → `404`. | Index beyond size → `TooLarge` (mock): it is not a `ServerLimits` bound. Unsigned errors on blob `GET`: an attacker could fake "attachment missing". `400` for an unsatisfiable range: would make a short (damaged) blob look like a client bug. | = except index beyond size and the new `416` | api §2.8, §1.3; errors |
| 15 | `POST /v1/vaults` retry; `author_chain_seq`; revisions; KDF floors | Identical repeat → `200 {}`; another request for an existing vault → `409 HeadMoved`. **Vectors fixed**: the account-creation genesis commits name `author_chain_seq 0`, the account and the first device (rule `create-account-genesis`). The server checks commit authors like the client (§6.4 steps 2–3, `author_chain_seq` ≤ its chain head, cut-offs; `BadSignature`); the author may differ from the uploader (re-uploads). **Revisions:** both check — the server (`BadRequest`) and the client (§6.4 step 6, ServerUntrusted `CommitRevision`). **KDF floors:** the server enforces them through the closed schema (`KdfParams`, `BadRequest`); the client checks them itself (`KdfTooWeak`) and never relies on the server. | Changing the rule to fit the vectors (seq 1): would let a commit name a chain position that did not exist when it was signed. Server-only or client-only revision checks: the client must not trust the server, and the server must not store garbage another client then rejects. | = for the retry; mock checked neither `author_chain_seq` nor revisions nor KDF floors | api §2.7; protocol §6.2, §6.4, §6.7; vectors `CreateAccountRequest/vault-genesis-*` |
| 16 | Request `Content-Type` | Exactly `application/cbor` (no parameters) on every request with a body; exactly `application/octet-stream` on chunk `PUT`s; missing or other → `400 BadRequest`. Requests without a body ignore it; a body where none is taken → `400`. Clients never rely on the response `Content-Type` (unsigned). | A new `415` code: clients never send it except by bug, so `BadRequest` ("bug, do not retry") says the same with no new code. | = (agreed with the mock's fixer) | api §1.1 |
| 17 | Unknown query parameters, method not allowed | Unknown, repeated or non-canonical parameter, or a query on an endpoint without parameters → `400`. Unknown path → `404 NotFound`. Known path, method `GET/POST/PUT/DELETE` it does not define → `400` (no `405`). Methods outside that set: unsigned `400` and close (item 2). | `405 MethodNotAllowed`: a new code for a pure client bug. Ignoring unknown parameters: the target is signed as sent; silent ignoring hides bugs. | = (plus the unsigned class) | api §1.1, §1.7 |
| — | ADR 0111 / §8.2 grant epoch (pending amendment) | A grant is accepted only if its epoch is that of the **latest** `identity_rotate` in the verified chain and **higher** than the device's current epoch. `protocol.md` §8.2 already said so; ADR 0111 gets a dated amendment. | — | — | ADR 0111 |

Related rules written down at the same time: retry semantics for every endpoint
(api §1.9: idempotent repeats; appends answer `ChainConflict`/`HeadMoved` and the client
first looks for its own entry or commit); `GET /v1/pairing/{id}` is not repeatable after it
delivered the hand-over; chain entries are re-uploaded before commits after a restore
(protocol §6.9); every request counts toward its rate limits; per-(account|device, source)
limits are checked before anything that reveals existence; clients send `Authorization`
only to Token and Enroll endpoints.

## Fix round 1 (critique round 1: 7 majors, 9 minors)
| # | Finding | Rule now in the spec | Alternative and why not | Where |
|---|---|---|---|---|
| M1 | Blob size boundary contradicted §1.7 | Above the configured attachment limit or 104 989 256 → `TooLarge`; below 584 → `BadRequest` (a value below its minimum is never `TooLarge`) | `TooLarge` for both: the client would "split or refuse" a request that is simply malformed | api §1.7, §2.8; errors `BadRequest`, `TooLarge`; vectors `BlobCreateRequest/zero-size`, `below-one-chunk` (reasons name the code) |
| M2 | Retry after a spent enroll token | The token is spent atomically with the append, so a repeat after a lost response gets `401`, not `ChainConflict`. A `401` there is not a failure: the client reads `GET /v1/account/bootstrap?after=<seq−1>`; if its own entry is at `seq` it authenticates with the new device (`auth/challenge`, `auth/device`); only otherwise does it log in with the kit again and rebuild with the same device keys | Server answers a repeat with the spent token as success: needs a second credential state ("spent, but replayable") and lets a captured token replay; a new kit login on every `401`: a lost response (or an attacker dropping it) would create a stray second device | api §1.9, §2.6; protocol §5.4; errors `Unauthorized` |
| M3 | `POST /v1/accounts` retry | **Chosen:** the server keeps `H(request body)` with the consumed invitation; a byte-identical repeat → `200` with the same `account_id`; any other request → `InviteUsed` | **Rejected:** on `InviteUsed` the client checks bootstrap with the `account_id` it generated. It works without server state, but it is a special client path, spends the unauthenticated rate limit, and differs from every other creating endpoint (`POST /v1/vaults`, ADR 0123 "repeats are safe"). The stored hash costs 32 bytes per invitation and is compared in constant time (the body holds `k_auth`). Not expressible as a vector (server state) | api §1.9, §2.2, summary; errors `InviteUsed` |
| M4 | Errors of `GET /v1/events` | The signing exemption covers only the `200` event stream; every error is a signed `ErrorBody` | Exempting the endpoint: an attacker could fake `401`/`DeviceRevoked` and lock the client out of hints | api §1.3, §2.9; protocol §10.2; errors rules |
| M5 | Empty page read as up to date | A chain, bootstrap or commits page that is empty although its head is above `after` → ServerUntrusted (`ChainGap` / `CommitGap`); empty is up to date only when the head equals the client's position | Treat it as "nothing new": a server could withhold entries (a revoke) indefinitely. Not a vector: validity depends on the request's `after` | api §1.8; errors `ServerUntrusted` |
| M6 | Blob chunk / complete unauthorised | Chunk upload, `complete` and download only for devices of the account that owns the blob's vault (Phase 4: writers / readers) → else `403 Forbidden` (step 7) | `404` for another account's blob: inconsistent with vaults (`Forbidden`); ids are 128-bit random, so `Forbidden` is no oracle | api §1.7 step 7, §2.8, summary; errors `Forbidden` |
| M7 | Lookalike save prompt weakens Z7 (opening rule superseded by N1) | Update only for an item that is a Match; elsewhere at most a save. If the submitted password equals that of a stored item none of whose URIs matches this origin, the prompt is **not opened automatically** (badge only); it names the item and its host, warns that the page is not that site, saving needs an explicit choice | Auto-opened save prompt (SCR-02 as applied): one click makes the phishing origin a match for the real password. Suppressing the prompt entirely: the user could not save a legitimately reused password. Cost: a legitimately reused password on a new site also gets the badge-only prompt (it is a reuse warning, which is wanted) | SCR-02 rule 7; `08` §6; `07` §4.3; protocol §13 |
| m1 | `http` exception unbounded (superseded by N1: no exception) | No prompt only for page `http://H` on the default port, an item URI `https://H` (default port) that would be a Match under its own mode (incl. `www.` stripping), username **and** password equal; `http://H:port` follows the other-port rule | — | SCR-02 rule 7; `08` §6; protocol §13 |
| m2 | Rule 7 on related hosts and other passwords | An update only for a Match; on Related and Unrelated origins at most a save, also with the same username and another password | — | as M7 |
| m3 | Ports treated unevenly | **Related needs the same scheme and the same port (or both default)**; another scheme or port is Unrelated (safer: never an easier fill across ports) | "Related regardless of port": `b.example.com:8443` would be easier to fill into than `a.example.com:8443`, the reverse of ADR 0202's reasoning | `08` §6; protocol §13; SCR-02 rule 1 |
| m4 | `TooLarge` list mixed stages | Body-stage bounds (step 5) listed apart from the chain length (state check, step 8, no vector stage). `sealed_body`: the server checks only the protocol maximum (278 544 bytes ciphertext); the configured key 1 bounds the plaintext, which only clients can check | Configured key 1 on the server: it cannot see the plaintext size | api §1.7; protocol §5.4; errors `TooLarge` |
| m5 | Scope of the per-source limit (superseded by N2) | Covers every request to an endpoint without Token/Enroll auth (also `auth/*` and restore, in addition to their pair limit) and to unknown paths; Token/Enroll endpoints are limited per device after authentication; a failed authentication counts toward the per-source limit (`429` instead of `401` while over it) | Per-source limit on every request: tailnet devices behind one address would share it | api §1.7 step 1 |
| m6 | Chain append for another account | An entry whose `account_id` is not the token's account → `403 Forbidden` (step 7); the enroll token is spent atomically with the append | — | api §1.7, §2.6; protocol §5.4; errors `Forbidden` |
| m7 | Re-created item revisions (superseded by N5) | Above every revision the client knows for that item (also purged ones); the server checks against every revision it holds or has in a retained commit (`BadRequest`) | "Any revision ≥ 1": the same `(item_id, revision)` as a retained purged record | protocol §6.4 step 6, §6.7 |
| m8 | Offline over 90 days (superseded by N4) | A client whose last pull of a vault is over 90 days old loads the snapshot (records are kept 90 days, commits 400) | Page commits and wait for `SnapshotRequired`: works, but the rule makes the path deterministic | protocol §6.7; `07` §4.5 |
| m9 | Vectors and lists | New invalid vectors `ChainAppendRequest/recovery-set`, `…/rotation-begin`, `ServerResponseSigInput/zero-nonce-unauthorized`, `…/zero-nonce-too-large`; clients ignore the unsigned `Content-Range` on `416`; hand-over before hello in the F-05 list | — | api §2.8; vectors; lists below |

## Fix round 2 (critique round 2: 5 majors, 10 minors)
| # | Finding | Rule now in the spec | Alternative and why not | Where |
|---|---|---|---|---|
| N1 | The opening of the save prompt was an oracle for stored passwords (round 1 M7 and the bounded `http` exception) (superseded by P of fix round 3) | Rule **`prompt-no-oracle`** (SCR-02 rule 8): whether and how a prompt opens never depends on a comparison with stored passwords. Every login submission raises a prompt that opens automatically where the browser allows; no prompt only for exactly the values PassReach filled or a "never for this site" origin; badge only on **every** plain-`http` page, whatever was submitted. Comparisons only after trusted user input in the password field; results change only the trusted prompt's content (reuse: warning, item and host named, no default action, explicit choice; Match item with equal credentials: "already saved"), never focus, timing, DOM or network. Update only for a Match item. Locked vault: the same prompt the same way, asking to unlock; independent of vault content. Script-submitted candidates must be indistinguishable (E-06, T-03/T-03b/T-04) | Badge only just on the `http` page of an `https` item's host (the coordinator's minimum): it would tell a network attacker on `http://H` whether an `https` item for `H` exists, so the rule covers every `http` page. Suppressing the prompt for typed credentials equal to a Match item: page-observable, so an oracle for that item's password (cost accepted: a typed, already saved login opens a prompt that says so; a PassReach fill gives none) | protocol §13; `08` §6; `07` §4.3; SCR-02 rules 2, 7, 8; ADR 0206 amendment; threat model §6 |
| N2 | The per-source limit covered `auth/*` and restore and failed tokens, so anyone sharing a source could lock every login out | `auth/*` (unauthenticated) and `POST /v1/account/restore` are limited **only** per (device or account, source) pair; failed Token/Enroll authentications count in a separate per-source **failure bucket** (30/min); while a source is over it only requests whose token fails get `429`; a request with a valid token is never affected by a per-source limit | A per-source cap on `auth/*` in addition: lets a co-located device lock out every login; the global signing budget (§1.3) bounds the load instead | api §1.3, §1.6, §1.7 steps 1 and 4; protocol §10.2, §10.3; `08` §8; threat model §6 |
| N3 | An honest server could look untrusted (page and head from different reads) | A page and the head it carries come from **one consistent read** (one transaction): every entry or commit up to the reported head is visible to the page query; a snapshot page holds the records of the state at its `head_commit` | — (no other way to make the empty-page rule safe for honest servers) | api §1.8 |
| N4 | The 90-day snapshot rule let a fork through and contradicted the merge rule | A client pages commits as usual however long it was offline and loads the snapshot **only on `SnapshotRequired`**; the snapshot head counter must be above the client's known head, or equal with the same hash; lower → §6.9 ancestor check; equal with another hash → ServerUntrusted (`CommitFork`); outbox merged three-way against the locally kept base if still there, else without base | Keep the forced snapshot after 90 days: accepts a head without the commits that would show a fork, although the server may still hold them | protocol §6.7, §7.2; errors `SnapshotRequired`; api §2.7; `08` §4.4, §5; `07` §4.5 |
| N5 | Re-created revisions wedged an honest client and made an honest server look untrusted after 400 days | An offline change that meets a purged item re-creates it as a **new item under a fresh random `item_id`** (local content, `base_revision` null); a purged `item_id` is never written again, so `(item_id, revision)` pairs are never reused. The server check and the client rule on remembered revisions are dropped; step 6 checks only items in the state | **Not taken:** `SnapshotResponse` carries the highest revision of purged items. Needs a new CDDL field, vectors and server state kept beyond commit retention, for a case the simple rule avoids. Checked against §6.1–§6.7: tombstones (unpurged) still merge under the same id; purge, record retrieval (`Gone`, hash check) and `state_root` are unaffected. Cost: two devices that both re-create the same purged item offline produce two items (duplicates, no data lost) | protocol §6.1, §6.4 step 6, §6.7; `08` §4.1 |
| m1 | Own entry compared byte for byte | By `H(embedded content)` (signatures are malleable, ADR 0101) | — | api §1.9 |
| m2 | "`head_seq < seq`" | Not applied iff another entry at `t` or `head_seq = t − 1`; `head_seq < t − 1` is the head-below rule (§1.8, protocol §6.9) | — | api §1.9 |
| m3 | `ChainConflict` to an Enroll append | A racing repeat gets `ChainConflict`; the client looks for its own entry via bootstrap; "own entry" = any entry sent during this enrolment; read from the lowest seq used | — | api §1.9; errors `ChainConflict` |
| m4 | `Unauthorized` action for an enroll token | Bootstrap check first, then kit login again (not `auth/challenge`) | — | errors `Unauthorized` |
| m5 | `POST /v1/accounts` repeat after expiry | The request hash is kept as long as the consumed invitation, at least until its expiry; while kept an identical repeat gets `200`, also after expiry (repeat check before the expiry check); the "stores only HMAC" sentence now names the kept hash | — | api §1.9, §2.2; errors `InviteUsed` |
| m6 | `TooLarge` blob wording | "above the blob size of a file of the attachment limit (key 4)" | — | errors `TooLarge` |
| m7 | Summary row of `GET /v1/blobs/{id}` | Lists `Forbidden` | — | api §3 |
| m8 | SCR-02 rule 2 and ADR 0206 still unbounded | Rule 2, its expectations note, ADR 0206 (dated amendment) and `08` §6 now say: same prompt behaviour on the `http` page whatever was submitted (badge only) | — | SCR-02; ADR 0206; `08` §6; protocol §13 |
| m9 | Bootstrap has no head hash | §1.8 compares bootstrap heads by seq only | — | api §1.8 |
| m10 | Change lists | Rewritten below as the final lists | — | this SCR |

## Fix round 3 (critique round 3: 4 majors, 11 minors, a product choice)
**Save prompt — owner decision pending between A and B; B is written into the spec.** The
comparison of the two options is below. Critique round 3's M1 (the trusted-input gate) and
M4 (wording of the filled-values exception) are resolved by option B: the gate is dropped,
and exception (a) below is the new wording.

| # | Finding | Rule now in the spec | Alternative and why not | Where |
|---|---|---|---|---|
| P | The save prompt (round 2 `prompt-no-oracle`) still let page-observable behaviour and side effects depend on stored passwords, and needed a trusted-input gate (M1) and a sharper exception (M4) | Rule **`prompt-no-oracle`, option B "badge only"**: (1) a save or update prompt **never opens automatically**, in any browser, on any page; after a login submission the extension only sets its toolbar badge; no in-page element is required, and an in-page hint exists only if and as SCR-04 allows one, constant in text and size, appearing exactly with the badge, its content independent of vault content. (2) **No badge** only when (a) the submitted password is unchanged from the one PassReach filled for item X into this frame within the same login flow (this step or the previous one), and the username (submitted here or carried from the previous step) was filled by PassReach for X or equals X's username — a form without any username needs only the password condition; this checks the in-memory fill record and usernames, never stored passwords, and applies also when the vault has locked since the fill; or (b) the origin is on "never for this site", checked against a hashed copy of the list in `storage.session`, so the same while locked. (3) Nothing page-observable (badge, hint, focus, timing, DOM, network) and no storage write, sync, audit event, last-used or health counter depends on a comparison with stored passwords; comparisons run only when the user opens the popup. (4) The popup then shows: unlock first (locked vault); "already saved" (equal to a Match item's credentials); an update only for a Match item; else a save; the reuse warning (password of an item that is no Match here: names item and host, says the page is not that site) before anything is written, with no default action. (5) A form with exactly one password field that is not a new-password field counts as a login submission also without a username (sudo, profile, change-password form); without a username the popup identifies items by the password only, an update only in a change-password form (by the current password), else a save whose username the user fills in. The trusted-input gate of round 2 is **dropped** (nothing left to protect) | Option A (auto-open): see the comparison below. "Never" list readable while locked from `storage.local` (disk): a thief of a locked device could test candidate origins against the hashes (G2, Z8). Chosen instead: the hashed copy lives only in `storage.session` (memory, like the PIN slot); cost: after a browser start and before the first unlock a "never" origin gets the badge like any other, and with an in-page hint could tell that the vault has not been unlocked since the browser started (no stored-password oracle; accepted) | protocol §13; `08` §6; `07` §4.3; `09` §6.2, §6.4; SCR-02 rules 2, 3, 7, 8; ADR 0206 and ADR 0447 amendments; threat model §6 |
| M2 | The failure bucket locks out a device whose token the server dropped early: someone at the same source sending > 30 invalid tokens a minute makes it get `429`, never `401` | A client that gets `429` on a Token endpoint while it is below its own per-device limit (fewer than 600 own requests in the last minute; `POST /v1/pairing`: fewer than 10 in the last hour) **discards its session token and authenticates again** (`auth/challenge`, `auth/device`; limited only per pair) before it retries; also after three transport failures in a row on Token endpoints (minor 5) | Server-side: exempt known devices from the bucket — the server cannot know the device of a dropped token | api §1.6; protocol §10.3; errors `RateLimited`; `08` §8 |
| M3 | `SnapshotRequired` could not be checked, so a server could join a fork at will | An honest server never needs a snapshot within 90 days. A client whose **last pull that reached the server head** of this vault is **less than 89 days** old by its own clock treats `SnapshotRequired` as ServerUntrusted (**new sub-code `SnapshotUnexpected`**); a snapshot head equal to the client's own `[k, h]` after `SnapshotRequired` is a violation (`SnapshotUnexpected`); the head counter must be above `k`. A client further behind accepts a higher head **on trust**: a residual risk, not first-use trust (threat model §7 item 18; T-01 case) | Keep accepting any higher head: the attack of the finding. Refuse every snapshot to a client with a known head: a device offline for over 90 days could never sync again | protocol §6.7; api §2.7; errors `SnapshotRequired`, sub-codes; `08` §4.4; `07` §4.5; threat model §7 |
| m1 | Side effects of comparisons | Rule P (3): no page-observable behaviour, storage write, sync, audit or counter depends on a comparison | — | as P |
| m2 | `09` contradicted the rule | `09` §6.2: cards save, update, reuse warning without default action (no brass action, `Enter` does not save), "already saved", unlock first; §6.4: in-page hint deferred to SCR-04, constant text and size, appears exactly with the badge | — | `09`; ADR 0447 amendment ("Enter saves" only on plain save and update cards) |
| m3 | (applies to option A only) | Recorded in the A column of the comparison | — | this SCR |
| m4 | "Never for this site" while locked | Hashed copy of the list in `storage.session`, used locked or not (rule P (2b)) | see P | protocol §13; `08` §6; `07` §4.3 |
| m5 | Rate-limit claims | Rate limits do not bound signing load (every `429` is signed); servers **SHOULD** keep a global signing budget (api §1.3 and protocol §10.2 now both say SHOULD) covering requests without a valid credential, including failed token authentications (above it: unsigned `503` for unauthenticated endpoints, connection closed for a failing token); while it is exhausted every login gets `503` (threat model §7 item 17, G5). "Nobody sharing a source can lock a device out" is qualified: not without knowing the `device_id` or `account_id`, which bootstrap reveals (threat model §7 item 16). Per-pair limiter state is bounded; only entries without a running lock-out and with the lock-out level back at zero (15 min without a hit) are evicted, oldest first; if all carry a lock-out a new pair gets `429` | Unsigned `429`: a network attacker could fake rate limits; an unbounded table: memory exhaustion | api §1.3, §1.6, §1.7 step 4; protocol §10.2, §10.3; errors `Unavailable`; `08` §7.3, §8; threat model §6, §7 |
| m6 | After a snapshot load the client lacks commits `k + 1 … H − 1`, so a server restored into that gap cannot be checked | A server head with counter `c`, `k < c < H` → **Restoring** (wait for a device that holds commit `c` and the following ones), never ServerUntrusted on that ground alone | ServerUntrusted: an honest restore from backup would look like an attack | protocol §6.9; errors `Restoring`; `08` §4.7 |
| m7 | Re-creation details | An outbox tombstone of a purged item is dropped; all outbox changes to one purged id go to one new id; attachments keep their `blob_id`s and a purge never deletes a blob (C-12 keeps blobs at least 400 days after the purge of the last item that referenced them); the server rejects an op that reuses a purged `item_id` (purged by a commit it still holds) or a held `(item_id, revision)` with another hash → `BadRequest`, from what it still holds, no extra state; singletons of the account vault (`AccountSettingsBody`; `VaultKeysBody` per `vault_id`; `ContactBody` per `account_id`) are merged into the existing item of the same kind and key, never a second copy; two concurrent copies are merged into the smaller `item_id` | — | protocol §6.1, §6.7, §6.8; api §2.7; errors `BadRequest`; `08` §4.1 |
| m8 | (trusted-input gate) | Not applicable: the gate is dropped | — | — |
| m9 | T-03 precision | The T-03 decision below: prompt kinds, observable key, reuse warning, step kinds, the nine affected cases, T-04 observables and tolerance | — | this SCR |
| m10 | `POST /v1/accounts` request hash | Kept as long as the consumed invitation, at least until the **later of the invitation's expiry and 7 days after consumption** | — | api §1.9, §2.2; errors `InviteUsed` |
| m11 | Snapshot livelock | At most 5 restarts in a row (with jitter) when the head moves during snapshot paging; then stop, keep the local state usable, "try again later", retry at the next sync | Unbounded restarts: a busy vault could keep a device from ever loading | protocol §6.7; api §1.8, §2.7; errors `SnapshotRequired`; `08` §4.4; `07` §4.5 |

## Round 4 (critique round 4: wording only)
MJ-1: the signing budget covers every response signed before a token has authenticated
(unauthenticated endpoints, and Token/Enroll requests answered at api §1.7 steps 2–4),
checked in step 1 (api §1.3, §1.6, §1.7; protocol §10.2; errors `Unavailable`; `08` §7.3).
MJ-2: `SnapshotUnexpected` is re-checked at every sync and clears by itself after 89 days;
clock skew and a missing last-pull time are stated; the 90-day retention is a floor
(protocol §6.7; errors; `08` §4.4; `07` §4.5; threat model item 18; S-xx item 5; C-03/C-06
item 4). MJ-3: T-04 timing uses a Bonferroni-corrected two-sample
Kolmogorov–Smirnov test (α = 0.01) and the 5 ms median bound. Minors: 1 login submission
= exactly one current-password field (protocol §13, `08` §6, `07` §4.3, SCR-02 rules 3
and 8, E-06 item 5); 2 exception (a) names the username signal and uses a fill record up
once; 3 exception (b) hashes `scheme://A-label-host:port` with the new label
`passreach/v1/never-origin`, and `storage.session` stays trusted-contexts-only; 4
re-authentication after `429` at most once per episode (api §1.6, protocol §10.3, errors
`RateLimited`, `08` §8, C-03/C-06 item 7); 5 the unsigned `503` and closed connections
touch no pair entry, a full table refuses new logins (threat model item 17); 6 clients
never delete an account-vault singleton, two copies only follow a faulty author, smaller
`item_id` is bytewise (protocol §6.1, C-03/C-06 item 5); 7 ADR 0203 amendment; 8
`profile-only` types the current password. No vector changed.

## Save prompt: option A or B (owner decision pending between A and B; B is written into the spec)
| | **A — auto-open** | **B — badge only (in the spec)** |
|---|---|---|
| Opening | The popup opens automatically after every login submission where the browser allows; badge only on plain-`http` pages and where the browser does not allow it | Never opens automatically; the toolbar badge only, in every browser and on every page |
| Interruptions | Every typed login that is already saved opens the popup with "already saved", which the user must dismiss | None |
| New logins saved | More: the user sees the prompt at once | Fewer: users must notice the badge and open the popup |
| Browsers | Differs: Firefox may not allow opening without a user gesture (BX-2), so behaviour depends on the browser | Same in all browsers |
| Protection against the oracle | Relies on a uniform opening for every submission and on a trusted-input gate before any comparison; needs the fixes of critique round 3: **M1** (the trusted-input gate as written), **M4** (the wording of the filled-values exception; B's exception (a) can be reused), **minor 3** | Comparisons happen only after the user opens the popup; no gate needed |
| Cost (E-06, T-03, T-04) | Highest: gate, per-browser opening, timing tests of the automatic opening | Lowest |

**If the owner chooses A:** protocol §13 rule `prompt-no-oracle` items 1 and 3 change back to
"opens automatically where the browser allows, the same for every login submission (badge
only on every plain-`http` page); a comparison runs only after trusted input and after the
opening is decided", with the M1, M4 and minor-3 fixes of critique round 3 applied; items
2, 4 and 5 stay (exception (a) as written here; the popup cards are the same, shown in an
automatically opened popup). The same change goes into `08` §6, `07` §4.3, SCR-02 rule 8,
ADR 0206's amendment, threat model §6 and `09` §6.2 (cards then appear unasked); T-03's
`opening` key gains the value `auto`; T-04 additionally asserts that the automatic opening
(focus loss, `document.hasFocus()`, timing) is the same for every candidate; E-06 item 2
gets the gate back. Nothing else in this SCR depends on the choice.

## T-03 decision (expectation format for T-03's owner, ADR 0201)
Under option B the expectation format needs these changes (`formatVersion` 2):
- `prompt.type`: `save`, `update`, `already-saved` or `none`. `already-saved` names the
  Match item in `prompt.item`; `update` names the item it updates.
- `prompt.opening` (required): what the page may observe — `badge` (for `save`, `update`,
  `already-saved`) or `none` (only with `type: none`). There is no value `auto` under B.
- `prompt.warning: "reuse"` with `prompt.reuseItem` (the fixture item whose password was
  submitted; the popup names it and its host) and `prompt.defaultAction: "none"`
  (required with the warning).
- Optional `vaultLocked: true` on a submit case: the page observes the same; the popup asks
  to unlock first and then shows `prompt.type`.
- Step kinds: `do: "fill"` with `item` (a PassReach fill the user started; optional
  `startedFrom`) — distinct from `do: "type"` (typed with trusted input events) and the new
  `do: "set"` (`field`, `text`: the value assigned by page script, no trusted events) and
  `do: "scriptSubmit"` (`css` of the form; submitted by page script with `requestSubmit()`).
- Every existing `save` and `update` case gains `opening: badge`; `none` cases gain
  `opening: none`. New cases per login page: the same submission after `do: "fill"` → `none`.

The nine affected cases and what each expects under B (all with `opening: badge`):
| Case | Expectation |
|---|---|
| `login.shop.test/x-http` / `typed` | `save` for `http://login.shop.test:47080` with username and password, `warning: reuse`, `reuseItem: login.shop`, `defaultAction: none` (never an update of the `https` item) |
| `login.shop.test/x-formaction` / `typed` | `already-saved`, item `login.shop` |
| `login.shop.test/klassisch` / `typed` | `already-saved`, item `login.shop` (the browser's own insecure-form warning may interrupt first) |
| `login.shop.test/login` / `known-login` | `already-saved`, item `login.shop` |
| `news.test/anmelden` / `same` | `already-saved`, item `login.news` (a Match through `www.` stripping) |
| `banking.bank.test/maskiert` / `typed` | `already-saved`, item `login.bank` |
| `community.forum.test/profil` / `profile-only` | a login submission without username (only the current password is typed, `do: type`); `already-saved`, item `login.forum` |
| `www.mail.test/x-clobbering` / `typed` | `already-saved`, item `login.mail` |
| `devhub.test/sudo` / `confirm-known` | a login submission without username; `already-saved`, item `login.devhub` |

**T-04 indistinguishability test.** On every T-03/T-03b page with a login form, for each
candidate — the stored password of another item, the stored username and password of a
Match item, a random password — run the submission both ways: `set` + `scriptSubmit`, and
`type` + the page's submit control; also once with the vault locked. Observables, recorded
from the submission until 3 s after it by an instrumented page script and the harness:
focus, blur and `visibilitychange` events and `document.hasFocus()` sampled every 10 ms;
DOM mutations (a `MutationObserver` on the document, including any shadow host and its
bounding box); the page's network requests (harness proxy) and page storage (cookies,
`localStorage`, `sessionStorage`); on the extension side (test build) the badge text and
colour, the in-page hint if any, writes to `storage.local` and `storage.sync`, requests to
the mock server, audit events, and last-used and health counters. Expected: the same badge
and the same records for every candidate and for locked and unlocked vault (typed and
script runs differ only by the page's own input events); no extension storage write and no
server request before the user acts in the popup. Timing: 30 runs per candidate, for each
timing (submission → badge set; submission → hint inserted, if any; event loop delay).
For each timing and each pair of candidates, a two-sample Kolmogorov–Smirnov test over the
30 + 30 runs must not reject at α = 0.01 after Bonferroni correction over all comparisons
of the suite, and the medians differ by at most 5 ms (round 4).

## Adjusted vectors
Generator `spec/tools/gen_vectors.py`, check `spec/tools/validate.py`.

| | Structures | Valid | Invalid | Rule-stage invalid |
|---|---|---|---|---|
| Before (main, `a55c8d5`) | 134 | 199 | 1014 | 82 |
| After round 0 | 134 | 204 | 1025 | 93 |
| After fix round 1 | 134 | 204 | 1029 | 97 |
| After fix round 2 | 134 | 204 | 1029 | 97 |
| After fix round 3 | 134 | 204 | 1029 | 97 |
| After round 4 | 134 | 204 | 1029 | 97 |

- Changed bytes: the genesis commits `C0`/`AC0` now carry `author_chain_seq 0`, so every
  vector that embeds them or hashes over them changed (`Commit`, `SignedCommit`,
  `CommitsResponse`, `CommitPushRequest`/`Response`, `SnapshotResponse`, `VaultGenesis`,
  `CreateAccountRequest`, `CreateVaultRequest`, `AccountResponse`, `VaultInfo`,
  `PairingPayload`, `SignedMemberLogEntry`).
- New valid: `ServerResponseSigInput/bad-nonce`, `BootstrapResponse/up-to-date`,
  `SnapshotResponse/empty-vault`, `AuditResponse/two-events`, `AuditResponse/end`.
- New invalid: `CreateAccountRequest/vault-genesis-chain-seq-1`,
  `…/vault-genesis-other-device`; `ServerResponseSigInput/zero-nonce-success`;
  `SnapshotResponse/cursor-inclusive`, `…/cursor-without-records`;
  `AuditResponse/ids-descending`, `…/id-twice`; `ChainAppendRequest/pw-envelope-hash`,
  `…/identity-rotate`, `…/genesis`; `RestoreUploadRequest/two-accounts`;
  `BootstrapResponse/chain-not-a-list` replaces `empty-chain` (now valid).
- Fix round 1: new invalid `ChainAppendRequest/recovery-set`, `…/rotation-begin`
  (rule `chain-append-type`), `ServerResponseSigInput/zero-nonce-unauthorized`,
  `…/zero-nonce-too-large` (rule `response-zero-nonce`); reasons of
  `BlobCreateRequest/zero-size`, `below-one-chunk` (`400`) and `too-large`, `over-largest`
  (`413`) name the HTTP code. No bytes of existing vectors changed.
- New validator rules: `response-zero-nonce`, `snapshot-cursor`, `audit-ascending`,
  `chain-append-type`; extended: `create-account-genesis` (author and seq of the vault
  genesis commits), `chain-page-linked` (one account per page).
- Fix round 2: no vector changed. None of its rules is a property of one structure: rate
  limits, consistent reads, the snapshot head check (depends on the client's known head),
  re-creation under a new id (depends on what was purged before), retries and the prompt
  rule.
- Fix round 3: no vector changed. The new sub-code `SnapshotUnexpected` depends on the
  client's clock and its last pull, the snapshot head check on the client's known head,
  rate limits, eviction and re-authentication on server and client state, re-creation and
  singleton merges on what was purged and what the outbox holds, the request-hash
  retention on time, and the prompt rule on the browser; error sub-codes are not part of
  any CDDL structure. `spec_manifest::PINNED` stays 134 / 204 / 1029.
- Not expressible as vectors (HTTP behaviour): order of checks, status codes, repeats,
  retention, blob chunk state, `Range`. These belong in the contract tests of F-05.

## Edits made by this SCR
- `spec/api.md`: §1.1 (Content-Type, paths, methods, queries), §1.3 (blob errors signed),
  new §1.7 (order of checks, nonce, body size, unsignable requests, `TooLarge` bounds),
  §1.8 (paging), §1.9 (retries); §2.3, §2.4, §2.6, §2.7, §2.8, §2.9 and the summary table.
- `spec/errors.md`: rows `BadRequest`, `Unauthorized`, `Forbidden`, `NotFound`,
  `HeadMoved`, `ChainConflict`, `AlreadySet`, `SnapshotRequired`, `Gone`, `TooLarge`,
  `BadSignature`; new `RangeNotSatisfiable`; sub-code `CommitRevision`; rules on several
  violations and signed errors.
- `spec/protocol.md`: §5.4, §6.2, §6.4 (step 6), §6.7, §6.9, §10.2.
- `spec/cddl/70-api.cddl`: `BootstrapResponse` chain `[0*500]`; comments.
- `docs/08-protokoll-praezisierung.md` §8: snapshot parameter `after`, pointer to api §1.7–§1.9.
- ADR 0105 and ADR 0111: dated amendments; ADR 0123 records this SCR.
- Fix round 1: `spec/api.md` §1.3, §1.7, §1.8, §1.9, §2.2, §2.6, §2.8, §2.9, summary;
  `spec/errors.md` (`BadRequest`, `Unauthorized`, `Forbidden`, `InviteUsed`, `TooLarge`,
  `ServerUntrusted`, rules); `spec/protocol.md` §5.4, §6.4, §6.7, §10.2, §13; `08` §6;
  `07` §4.3, §4.5; SCR-02 rules 1 and 7; `spec/tools/gen_vectors.py`;
  `tools/vectors/src/spec_manifest.rs` (pinned counts).
- Fix round 2: `spec/api.md` §1.3, §1.6, §1.7, §1.8, §1.9, §2.2, §2.7, summary;
  `spec/errors.md` (`Unauthorized`, `ChainConflict`, `InviteUsed`, `SnapshotRequired`,
  `TooLarge`); `spec/protocol.md` §6.1, §6.4, §6.7, §7.2, §10.2, §10.3, §13;
  `spec/threat-model.md` §6; `08` §4.1, §4.4, §5, §6, §8; `07` §4.3, §4.5; SCR-02 rules 2,
  7, 8; ADR 0206 amendment; ADR 0123.
- Fix round 3: `spec/protocol.md` §6.1, §6.7, §6.8, §6.9, §10.2, §10.3, §13; `spec/api.md`
  §1.3, §1.6, §1.7, §1.8, §1.9, §2.2, §2.7; `spec/errors.md` (`BadRequest`,
  `InviteUsed`, `SnapshotRequired`, `RateLimited`, `Unavailable`, `Restoring`, sub-code
  `SnapshotUnexpected`); `spec/threat-model.md` §6, §7 (items 16–18); `08` §4.1, §4.4,
  §4.7, §6, §7.3, §8; `07` §4.3, §4.5; `09` §6.2, §6.4; SCR-02 rules 2, 3, 7, 8; ADR 0206
  and ADR 0447 amendments; ADR 0123.

## What each package must change (final lists after fix round 3)
**F-05 (mock server and contract tests)**
1. Nonce: also reject a repeated header and the all-zero nonce (`400`, zero-nonce signature).
2. Bodies above the protocol ceiling (9 437 184 bytes): stop reading, unsigned `413`,
   `Connection: close`; keep the signed `413` only between the configured limit and the
   ceiling — the existing contract test must lower the configured limit to reach it.
   Methods outside `GET/POST/PUT/DELETE`: unsigned `400`, close; target > 2048: unsigned `414`.
3. Snapshot query parameter `page` → `after` (semantics unchanged).
4. Bootstrap: `after ≥ head_seq` → `200` with an empty chain page and current envelopes,
   not `400`.
5. Commits: `SnapshotRequired` also when a record the page must carry was pruned.
6. Audit: fill every page but the last.
7. Chain append: an enroll token on any endpoint other than `POST /v1/account/chain` →
   `401`; check order link → chain limit → signing rules → `HeadsStale`.
8. Pairing: idempotent repeats (`POST /v1/pairing` by the same device, identical hello,
   identical hand-over → `200 {}`); different content → `AlreadySet`; rate limit before
   lookup; hand-over before a hello is stored → `400 BadRequest`.
9. Blobs: chunk index ≥ count or a gap → `400` (not `TooLarge`); chunk on a completed blob
   → `AlreadySet`; `complete` repeat with the same hash → `200`, mismatch discards chunks;
   create repeat returns the resume point, different vault/size → `400`; `Range` parsing
   with `400`/`416 RangeNotSatisfiable` (`Content-Range: bytes */size`); incomplete blob →
   `404`; blob errors signed; chunk upload, `complete` and download by a device of another
   account → `403`; size below 584 → `400`, above the blob size of a file of the attachment
   limit (key 4) or 104 989 256 → `413`.
10. `POST /v1/vaults` for an existing vault that is not an identical repeat → `HeadMoved`.
11. Commit push: check `author_chain_seq` (≤ chain head, author active there, cut-offs) →
    `BadSignature`; allow an author other than the uploader; check revisions (an op of an
    item in the state raises its revision; a new item any revision ≥ 1) → `400`; reject an
    op that reuses an `item_id` purged by a commit the mock still holds, or a held
    `(item_id, revision)` with another hash → `400` (fix round 3; no state beyond what it
    holds); check `KdfParams` ranges in envelopes (schema) → `400`.
12. Restore: delete verifiers as in item 11 of the decisions; unknown account `404`.
13. Replay the regenerated vectors (genesis commit bytes changed) and add contract tests for
    every rule here that the mock can show (ADR 0506).
14. `GET /v1/events`: every error (`401`, `403`, `429`, …) is a signed `ErrorBody`; only the
    `200` stream is unsigned.
15. Chain append: an entry whose `account_id` is not the token's account → `403`; spend the
    enroll token in the same transaction as the append; a repeat with the spent token →
    `401`; a repeat racing the first request → `ChainConflict`.
16. `POST /v1/accounts`: keep `H(request body)` with the consumed invitation as long as the
    invitation, at least until the later of its expiry and 7 days after consumption (fix
    round 3); a byte-identical repeat → `200` with the same `account_id`, also after
    expiry (repeat check before the expiry check); other request → `InviteUsed`.
17. Rate limits: per-source 30/min for unauthenticated endpoints **except** `auth/*` and
    restore, and for unknown paths; `auth/*` and restore **only** per (device or account,
    source) pair; failed Token/Enroll authentication counts in a separate per-source
    failure bucket, and while it is exceeded only requests whose token fails get `429`
    (instead of `401`); a request with a valid token never gets a per-source `429`.
    Fix round 3: bounded pair table, eviction only of entries without lock-out (running or
    level above zero), `429` for a new pair when every entry carries one; a global signing
    budget for requests without a valid credential (above it: unsigned `503` for
    unauthenticated endpoints, connection closed for a failing token).
18. `sealed_body`: check only the protocol maximum (278 544 bytes ciphertext), not the
    configured key 1.
19. Consistent read: every chain, bootstrap, commits and snapshot page and the head it
    carries come from one transaction.

**S-xx (server)** (the rules F-05 shows, made binding for the real server)
1. Every page and its head from one consistent read (api §1.8); snapshot pages hold the
   records of the state at their `head_commit`.
2. Rate limits as F-05 item 17, including the failure bucket, the bounded pair table and
   eviction rule; a global signing budget (SHOULD) for requests without a valid credential
   (api §1.3).
3. Enroll token spent in the transaction of the append; `POST /v1/accounts` request hash
   kept with the consumed invitation, at least until the later of expiry and 7 days after
   consumption (F-05 items 15, 16).
4. Revision check for items in the state; reject reuse of a purged `item_id` or a held
   `(item_id, revision)` with another hash, from what it still holds (`BadRequest`); no
   state beyond retention.
5. Retention as in `protocol.md` §6.7, so that `SnapshotRequired` is never needed by a
   client that reached the head less than 90 days ago. Round 4: the 90-day retention of
   superseded records is a floor; a configured value below it is refused at start-up.

**F-04 (client contract and fake)**
1. Error and state types: add `RangeNotSatisfiable` (API error) and the ServerUntrusted
   sub-codes `CommitRevision` and `SnapshotUnexpected` (fix round 3); keep the unknown-code
   fallback by status class.
2. Contract semantics the fake should model: a repeated `logout` that gets `401` is success;
   ServerBehind is reported when a listing returns a lower head (also on an empty page); an
   empty chain, bootstrap or commits page whose head is above `after` is ServerUntrusted
   (`ChainGap` / `CommitGap`), never "up to date".
3. Anything in the contract that names the snapshot cursor uses `after`.
4. Enroll append: the fake spends the enroll token atomically with the append and answers a
   repeat with `401` (a racing repeat with `ChainConflict`); the contract documents that
   both are resolved by the bootstrap check (`api.md` §1.9), not reported as failure.
5. `POST /v1/accounts` is idempotent for a byte-identical repeat (same `account_id`), also
   after the invitation expired.
6. `GET /v1/events` errors are signed `ErrorBody`s and verified like any response; blob
   endpoints may return `Forbidden`.
7. `429` on a Token or Enroll endpoint only for a request whose token failed
   authentication; the fake never answers a valid token with a per-source `429`. Fix
   round 3: the fake can drop a session token early and answer it with the failure
   bucket's `429`, so that the client's re-authentication (C-03/C-06 item 7) is testable.
8. Fix round 3: `SnapshotRequired` is a contract event the client may reject
   (`SnapshotUnexpected`); a head inside a snapshot gap is reported as Restoring.
(Transport rules — fresh non-zero nonce, never verifying with the zero nonce, ignoring the
response `Content-Type`, looking for the own entry or commit after `ChainConflict`/
`HeadMoved`, uploading chain entries before commits in ServerBehind — are C-06/C-03 work;
listed here so that the contract does not promise otherwise.)

**C-03 (`pr-account`) and C-06 (`pr-sync`)**
1. Lost response to an Enroll append: on `401` or `ChainConflict` read
   `GET /v1/account/bootstrap?after=<s−1>` (`s` the lowest seq used in this enrolment),
   verify against the chain verified at kit login, look for **any** entry sent during this
   enrolment by `H(embedded content)`: found → authenticate with the new device; none and
   `head_seq ≥ t − 1` → rebuild with the same device keys (same token while unexpired, else
   kit login again); `head_seq < t − 1` → head-below rule. Never a second device.
2. `POST /v1/accounts`: after a lost response repeat the identical bytes.
3. Empty chain, bootstrap or commits page whose head is above `after` → ServerUntrusted;
   empty is up to date only when the head equals the own position (bootstrap: seq only).
4. Snapshot: page commits however long the vault was offline; record per vault the time
   (own clock) of the last pull that reached the server head; on `SnapshotRequired` less
   than 89 days after it → ServerUntrusted (`SnapshotUnexpected`), no snapshot; otherwise
   load the snapshot: its head counter must be above the known head (equal head →
   `SnapshotUnexpected`; same counter, other hash → `CommitFork`; lower → §6.9 ancestor
   check), a higher head is accepted on trust; at most 5 restarts when the head moves,
   then "try again later"; merge the outbox three-way against the locally kept base,
   else without base (fix rounds 2 and 3). Round 4: `SnapshotUnexpected` is re-checked at
   every sync and clears by itself once that pull is at least 89 days old; no recorded
   last-pull time counts as at least 89 days old.
5. Re-creation: an outbox change whose item was purged is written as a new item under a
   fresh `item_id`; never write a purged `item_id` again. Fix round 3: drop an outbox
   tombstone of a purged item; all changes to one purged id go to one new id; keep the
   attachments' `blob_id`s; merge changes to purged account-vault singletons
   (`AccountSettingsBody`, `VaultKeysBody` per vault, `ContactBody` per account) into the
   existing item, and merge two concurrent copies into the smaller `item_id` (round 4:
   bytewise unsigned comparison; clients never delete a singleton, so both cases only
   follow a faulty author). On pull,
   check only that ops of items in the state raise the revision (`CommitRevision`).
6. Ignore `Content-Range` on `416` (unsigned).
7. Authenticate again when a session token has expired by `expires_in` instead of sending
   it. Fix round 3: on a `429` from a Token endpoint while below the own per-device limit
   (count own requests), and after three transport failures in a row on Token endpoints,
   discard the session token and authenticate again (`auth/challenge`, `auth/device`)
   before retrying. Round 4: at most once per episode; if the request with the fresh token
   gets `429` again, wait `Retry-After` with back-off and do not re-authenticate again
   until a Token request has succeeded; the same back-off after transport failures.
8. Fix round 3: a server head whose counter lies in the gap a snapshot load left
   (`k < c < H`) → Restoring (wait for a device that holds those commits), never
   ServerUntrusted on that ground alone.

**C-02 (`pr-format`)**
1. `BootstrapResponse` chain page `[0*500]` (empty allowed).
2. Structural rules if C-02 implements the vector `rule` stage: `snapshot-cursor`,
   `audit-ascending`, `chain-append-type`, `response-zero-nonce`, the extended
   `create-account-genesis` and `chain-page-linked` (one account per page).
3. If `ErrorBody` codes are an enum: add `RangeNotSatisfiable`.
4. Run against the regenerated vectors: 134 structures, 204 valid, 1029 invalid (rule
   stage 97); unchanged by fix rounds 2 and 3.

**C-12 (attachments)** (fix round 3)
1. A purge never deletes a blob; blob deletion is a client rule that keeps every blob a
   re-created item can still reference, at least 400 days after the purge of the last
   item that referenced it (`protocol.md` §6.8).

**T-01 (attack server)** — cases
1. Zero-nonce replay (a captured zero-nonce response replayed to a client).
2. Inclusive snapshot cursor (a page repeating the record named by `after`).
3. Lower head on an empty page (ServerBehind detection).
4. Unsigned blob or events error (must be `ServerIdentityMismatch`).
5. Withheld entries: an empty chain, bootstrap or commits page whose head is above `after`
   → ServerUntrusted (`ChainGap` / `CommitGap`), not "up to date".
6. Dropped response to an Enroll append: the client must find its entry via bootstrap and
   must not create a second device; also when the repeat races the first request and gets
   `ChainConflict`.
7. `SnapshotRequired` answered with a snapshot whose head has the client's known counter
   and another hash → ServerUntrusted (`CommitFork`).
8. `SnapshotRequired` to a client offline for more than 90 days, with a snapshot head below
   its known head → ancestor check of §6.9 (ServerBehind or ServerUntrusted), never
   accepted as current.
9. (fix round 3) Fork joined by snapshot: hide a fork from client B, then answer B's next
   commits request with `SnapshotRequired` and the other branch's snapshot — B synced less
   than 89 days ago → ServerUntrusted (`SnapshotUnexpected`); B's last pull that reached
   the head is 89 days old or more → accepted on trust (the documented residual risk,
   threat model §7 item 18; the test asserts the 89-day boundary).
10. (fix round 3) `SnapshotRequired` followed by a snapshot head equal to the client's own
    `[counter, hash]` → ServerUntrusted (`SnapshotUnexpected`).
11. (fix round 3) After a snapshot load, a server head inside the gap (`k < c < H`) →
    Restoring, not ServerUntrusted.
12. (fix round 3) A snapshot whose head moves on every page → the client stops after 5
    restarts.
13. (fix round 3) Failure-bucket flood from the same source while the server has dropped a
    device's token → the device re-authenticates and continues.

**E-06 (save and update)** (fix round 3, option B)
1. Rule `prompt-no-oracle` (protocol §13, `08` §6, SCR-02 rule 8): never open a save or
   update prompt automatically; after a login submission set only the toolbar badge (an
   in-page hint only as SCR-04 allows: constant text and size, exactly with the badge,
   content independent of the vault).
2. No badge only for (a) an unchanged PassReach-filled password of item X in this frame
   in the same login flow with a username filled for X or equal to X's (none needed
   without a username), from an in-memory fill record that survives a lock, and (b) a
   "never for this site" origin, from the hashed copy in `storage.session`.
3. No comparison with stored passwords before the user opens the popup; nothing
   page-observable and no storage write, sync, audit or counter depends on one; nothing is
   written before the user chooses an action. The trusted-input gate of round 2 is gone.
4. Popup: unlock first; "already saved"; update only for a Match item (by username, or in a
   change-password form by the current password); else save; reuse warning (names item
   and host) before anything is written, with no default action. Captured values held
   ≤ 5 min, then the badge is cleared.
5. Login submission also for a form with exactly one field classified as current password
   (any number of new-password fields; never a field classified `card-cvv` or a one-time
   code), without a username (sudo, profile, change-password form; round 4).
6. Tests as T-04 below.

**E-03 (popup)** (fix round 3)
1. Cards of `09` §6.2: save, update, reuse warning (no brass action, `Enter` does not
   save), "already saved", unlock first; "Enter saves" (ADR 0447) only on plain save and
   update cards.

**C-08 (`pr-match`)**
1. Related needs the same scheme and the same port (or both default); another scheme or port
   is Unrelated (fix round 1).
2. The level of an `http` page for an `https` item's host is Unrelated; `pr-match` exposes
   no input that makes the badge depend on stored passwords (the comparison is E-06's, in
   the popup the user opened).

**T-03 (known pages), T-03b (held-back pages) and T-04 (extension tests)**
1. Expectation format `formatVersion` 2 and the nine changed cases as in the T-03 decision
   above (T-03's owner, ADR 0201); every `save` and `update` case gains `opening: badge`.
2. Lookalike pages where the real credentials are submitted (T-03b): `save` for that
   origin, `opening: badge`, `warning: reuse` naming the stored item, `defaultAction:
   none`; never an update.
3. New cases per login page: the same submission after `do: "fill"` → `none`; locked vault
   (`vaultLocked: true`) → the same badge.
4. T-04: the indistinguishability test above (observables, 30 runs, two-sample
   Kolmogorov–Smirnov test at α = 0.01 with Bonferroni correction, 5 ms median), for typed
   and script-set candidates and for a locked vault.
5. Another host of the same site on another port or scheme is Unrelated (warning, no
   "remember"), not Related.
