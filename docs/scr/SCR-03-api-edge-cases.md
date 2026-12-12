# SCR-03 — API edge cases settled after the mock server (F-02 follow-up)

- Status: applied in `spec/` on branch `f02b-spec-clarifications` (to be merged by the
  coordinator before G0, ahead of F-04, F-05 and C-02)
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
| C-06 `pr-sync`, C-03 `pr-account` | Paging end conditions, ServerBehind detection on an empty page with a lower head, retry handling, restore order |
| S-xx server | Order of checks, nonce and body handling, idempotent repeats, retention, blob rules, author and revision checks |
| T-01 attack server | New cases: zero-nonce replay, inclusive snapshot cursor, lower head on an empty page, unsigned blob error, withheld entries on an empty page (fix round 1) |
| T-03b held-back test pages, E-06, C-08 | Fix round 1: amended SCR-02 rule 7 (update only on a Match, badge-only save prompt for a reused stored password), bounded `http` exception, Related needs the same scheme and port |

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
| M7 | Lookalike save prompt weakens Z7 | Update only for an item that is a Match; elsewhere at most a save. If the submitted password equals that of a stored item none of whose URIs matches this origin, the prompt is **not opened automatically** (badge only); it names the item and its host, warns that the page is not that site, saving needs an explicit choice | Auto-opened save prompt (SCR-02 as applied): one click makes the phishing origin a match for the real password. Suppressing the prompt entirely: the user could not save a legitimately reused password. Cost: a legitimately reused password on a new site also gets the badge-only prompt (it is a reuse warning, which is wanted) | SCR-02 rule 7; `08` §6; `07` §4.3; protocol §13 |
| m1 | `http` exception unbounded | No prompt only for page `http://H` on the default port, an item URI `https://H` (default port) that would be a Match under its own mode (incl. `www.` stripping), username **and** password equal; `http://H:port` follows the other-port rule | — | SCR-02 rule 7; `08` §6; protocol §13 |
| m2 | Rule 7 on related hosts and other passwords | An update only for a Match; on Related and Unrelated origins at most a save, also with the same username and another password | — | as M7 |
| m3 | Ports treated unevenly | **Related needs the same scheme and the same port (or both default)**; another scheme or port is Unrelated (safer: never an easier fill across ports) | "Related regardless of port": `b.example.com:8443` would be easier to fill into than `a.example.com:8443`, the reverse of ADR 0202's reasoning | `08` §6; protocol §13; SCR-02 rule 1 |
| m4 | `TooLarge` list mixed stages | Body-stage bounds (step 5) listed apart from the chain length (state check, step 8, no vector stage). `sealed_body`: the server checks only the protocol maximum (278 544 bytes ciphertext); the configured key 1 bounds the plaintext, which only clients can check | Configured key 1 on the server: it cannot see the plaintext size | api §1.7; protocol §5.4; errors `TooLarge` |
| m5 | Scope of the per-source limit | Covers every request to an endpoint without Token/Enroll auth (also `auth/*` and restore, in addition to their pair limit) and to unknown paths; Token/Enroll endpoints are limited per device after authentication; a failed authentication counts toward the per-source limit (`429` instead of `401` while over it) | Per-source limit on every request: tailnet devices behind one address would share it | api §1.7 step 1 |
| m6 | Chain append for another account | An entry whose `account_id` is not the token's account → `403 Forbidden` (step 7); the enroll token is spent atomically with the append | — | api §1.7, §2.6; protocol §5.4; errors `Forbidden` |
| m7 | Re-created item revisions | Above every revision the client knows for that item (also purged ones); the server checks against every revision it holds or has in a retained commit (`BadRequest`) | "Any revision ≥ 1": the same `(item_id, revision)` as a retained purged record | protocol §6.4 step 6, §6.7 |
| m8 | Offline over 90 days | A client whose last pull of a vault is over 90 days old loads the snapshot (records are kept 90 days, commits 400) | Page commits and wait for `SnapshotRequired`: works, but the rule makes the path deterministic | protocol §6.7; `07` §4.5 |
| m9 | Vectors and lists | New invalid vectors `ChainAppendRequest/recovery-set`, `…/rotation-begin`, `ServerResponseSigInput/zero-nonce-unauthorized`, `…/zero-nonce-too-large`; clients ignore the unsigned `Content-Range` on `416`; hand-over before hello in the F-05 list | — | api §2.8; vectors; lists below |

## Adjusted vectors
Generator `spec/tools/gen_vectors.py`, check `spec/tools/validate.py`.

| | Structures | Valid | Invalid | Rule-stage invalid |
|---|---|---|---|---|
| Before (main, `a55c8d5`) | 134 | 199 | 1014 | 82 |
| After round 0 | 134 | 204 | 1025 | 93 |
| After fix round 1 | 134 | 204 | 1029 | 97 |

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

## What F-05 / F-04 / C-02 / C-03 / T-01 / T-03b must change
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
   `401`; the enroll token is spent only on a successful append; check order link →
   chain limit → signing rules → `HeadsStale`.
8. Pairing: idempotent repeats (`POST /v1/pairing` by the same device, identical hello,
   identical hand-over → `200 {}`); different content → `AlreadySet`; rate limit before
   lookup.
9. Blobs: chunk index ≥ count or a gap → `400` (not `TooLarge`); chunk on a completed blob
   → `AlreadySet`; `complete` repeat with the same hash → `200`, mismatch discards chunks;
   create repeat returns the resume point, different vault/size → `400`; `Range` parsing
   with `400`/`416 RangeNotSatisfiable` (`Content-Range: bytes */size`); incomplete blob →
   `404`; blob errors signed (already so).
10. `POST /v1/vaults` for an existing vault that is not an identical repeat → `HeadMoved`.
11. Commit push: check `author_chain_seq` (≤ chain head, author active there, cut-offs) →
    `BadSignature`; allow an author other than the uploader; check revisions → `400`; check
    `KdfParams` ranges in envelopes (schema) → `400`.
12. Restore: delete verifiers as in item 11 (already so); unknown account `404` (already so).
13. Replay the regenerated vectors (genesis commit bytes changed) and add contract tests for
    every rule above that the mock can show (ADR 0506).
14. Pairing hand-over before a hello is stored → `400 BadRequest` (not `NotFound`/`AlreadySet`).
15. `GET /v1/events`: every error (`401`, `403`, `429`, …) is a signed `ErrorBody`; only the
    `200` stream is unsigned.
16. Blobs: chunk upload, `complete` and download by a device of another account → `403
    Forbidden`; blob size below 584 → `400`, above the limit → `413`.
17. Chain append: an entry whose `account_id` is not the token's account → `403`; spend the
    enroll token in the same transaction as the append; a repeat with the spent token →
    `401`.
18. `POST /v1/accounts`: keep `H(request body)` with the consumed invitation; byte-identical
    repeat → `200` with the same `account_id`; other request → `InviteUsed`.
19. Per-source limit: unauthenticated endpoints (incl. `auth/*`, restore) and unknown paths;
    failed token authentication counts toward it.
20. Revisions: a re-created item's revision must exceed every revision the server holds or
    has in a retained commit for it (`400`).

**F-04 (client contract and fake)**
1. Error and state types: add `RangeNotSatisfiable` (API error) and `CommitRevision`
   (ServerUntrusted sub-code); keep the unknown-code fallback by status class.
2. Contract semantics the fake should model: a repeated `logout` that gets `401` is success;
   ServerBehind is reported when a listing returns a lower head (also on an empty page).
3. Anything in the contract that names the snapshot cursor uses `after`.
4. Enroll append (fix round 1): the fake spends the enroll token atomically with the append
   and answers a repeat with `401`; the contract documents that a `401` after a lost
   response is resolved by the bootstrap check (`api.md` §1.9), not reported as failure.
5. `POST /v1/accounts` is idempotent for a byte-identical repeat (same `account_id`).
6. `GET /v1/events` errors are signed `ErrorBody`s and verified like any response; blob
   endpoints may return `Forbidden`.
(Transport rules — fresh non-zero nonce, never verifying with the zero nonce, ignoring the
response `Content-Type`, looking for the own entry or commit after `ChainConflict`/
`HeadMoved`, uploading chain entries before commits in ServerBehind — are C-06/C-03 work;
listed here so that the contract does not promise otherwise.)

**C-03 (`pr-account`) and C-06 (`pr-sync`)** (fix round 1)
1. Lost response to an Enroll append: on `401` read `GET /v1/account/bootstrap?after=<seq−1>`,
   verify against the chain verified at kit login; own entry at `seq` → authenticate with
   the new device (`auth/challenge`, `auth/device`); otherwise kit login again and rebuild
   with the same device keys. Never a second device for one enrolment.
2. `POST /v1/accounts`: after a lost response repeat the identical bytes.
3. Empty chain, bootstrap or commits page whose head is above `after` → ServerUntrusted
   (`ChainGap` / `CommitGap`); empty is up to date only when the head equals the own
   position.
4. Vault not pulled for over 90 days → load the snapshot; re-created items take a revision
   above every revision known for them; check the same on pull (`CommitRevision`).
5. Ignore `Content-Range` on `416` (unsigned).

**C-02 (`pr-format`)**
1. `BootstrapResponse` chain page `[0*500]` (empty allowed).
2. Structural rules if C-02 implements the vector `rule` stage: `snapshot-cursor`,
   `audit-ascending`, `chain-append-type`, `response-zero-nonce`, the extended
   `create-account-genesis` and `chain-page-linked` (one account per page).
3. If `ErrorBody` codes are an enum: add `RangeNotSatisfiable`.
4. Run against the regenerated vectors: 204 valid, 1029 invalid (rule stage 97); the
   commit-carrying vectors changed bytes in round 0; fix round 1 adds four invalid vectors
   (`ChainAppendRequest/recovery-set`, `…/rotation-begin`,
   `ServerResponseSigInput/zero-nonce-unauthorized`, `…/zero-nonce-too-large`).

**T-01 (attack server)** — cases
1. Zero-nonce replay (a captured zero-nonce response replayed to a client).
2. Inclusive snapshot cursor (a page repeating the record named by `after`).
3. Lower head on an empty page (ServerBehind detection).
4. Unsigned blob or events error (must be `ServerIdentityMismatch`).
5. **Withheld entries (fix round 1):** an empty chain, bootstrap or commits page whose head is
   above `after` → ServerUntrusted (`ChainGap` / `CommitGap`), not "up to date".
6. Dropped response to an Enroll append: the client must find its entry via bootstrap and
   must not create a second device.

**T-03b (held-back test pages) and T-03 known pages** — fix round 1
1. Lookalike pages where the real credentials are submitted: expectation is a **save** prompt
   that is **not opened automatically** (badge only), names the stored item and its host and
   warns that the page is unrelated; saving needs an explicit choice; never an update. The
   held-back expectations for the lookalike case must be adjusted to this (this SCR does not
   touch `tests/sites`; the known page `xn--dvhub-zwe.test/login` should be checked the same
   way by T-03's owner).
2. `http` page of an `https` item: no prompt only on the default port with username and
   password both equal; `http://H:port` is the other-port case.
3. Another host of the same site on another port or scheme is Unrelated (warning, no
   "remember"), not Related.
