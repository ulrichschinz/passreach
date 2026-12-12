# PassReach HTTP API v1 — draft (suite 0)

Status: **DRAFT** (F-02). Source: `docs/08-protokoll-praezisierung.md` §8 (binding).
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
item) and `GET /v1/events` (hints only; every follow-up request is signed). Snapshot pages
are signed one by one. Signing costs the server 2–4 ms; the unauthenticated rate limit
(30/min per source) bounds it, and a server MAY answer unauthenticated requests above a
global signing budget with an unsigned `503 Unavailable`. **Unsigned 503 rule:** a client
accepts an unsigned response only if it is a `503` to a request without `Authorization`
(an unauthenticated endpoint); it acts on nothing in it (body and `Retry-After` ignored
beyond its own back-off) and only retries later. Every other unsigned response is
`ServerIdentityMismatch`. The client verifies with the pinned `SRV_sig_pub`; for
`GET /v1/server` it first checks `H(srv_sig_pub) == pinned server_id`. A missing or invalid
signature → discard the response, state `ServerIdentityMismatch`.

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
| Pairing mailbox lifetime | 600 s | — |
| Challenge nonce lifetime | 60 s | — |
| Session token lifetime | 900 s | — |
| Enroll token lifetime | 300 s | — |

### 1.6 Rate limits (defaults, configurable)
| Class | Limit | Key |
|---|---|---|
| Unauthenticated (incl. `pairing/{id}/hello`, `GET pairing/{id}`, bootstrap) | 30/min | source |
| `auth/*` | 10/min, then exponential lock-out up to 15 min | (device or account, source) pair |
| Authenticated | 600/min | device |
| `POST /v1/pairing` | 10/hour (ADR 0115) | device |

**Source** = peer address. With `trusted_proxy = "tailscale-serve"` and a connection over
the Unix socket it is taken from `X-Forwarded-For`; otherwise that header is ignored.
Exceeding a limit → `429 RateLimited` with `Retry-After`. Keying `auth/*` by the pair keeps
another tailnet member from locking a device out.

## 2. Endpoints

Notation: `{k: name (type)}`; types refer to `spec/cddl`. “→” separates request and
response. All endpoints may also return `BadRequest`, `RateLimited`, `Unavailable`,
`Internal`; token endpoints also `Unauthorized`, `DeviceRevoked`.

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
Server checks: token valid and unused; genesis signatures (both); the genesis payload's
envelope hashes match fields 3 and 4; `account_id` equal everywhere; vault genesis commits
valid with matching records; account vault id equals the genesis payload. Stores
`HMAC-SHA-512(pepper, k_auth)` only. `08`'s `first_device_entry` is inside the genesis
entry; `auth_verifier` is `k_auth` (ADR 0105).
Errors: `InviteInvalid`, `InviteUsed`, `BadSignature`, `TooLarge`.

### 2.3 Pairing
**`POST /v1/pairing`** — auth: Token (existing device)
`PairingCreateRequest {1: pairing_id (16 B)}` → `{}`. Mailbox lives 600 s, single use.
Errors: `RateLimited`.

**`PUT /v1/pairing/{pairing_id}/hello`** — auth: — (rate-limited)
`PairingHello {1: device_id, 2: dk_sig_pub, 3: dk_kem_pub, 4: name (1–64), 5: platform
(1–32), 6: mac (64 B)}` → `{}`. Accepted once. Errors: `NotFound`, `Expired`, `AlreadySet`.

**`GET /v1/pairing/{pairing_id}`** — auth: —
→ `PairingStatusResponse {1: hello (PairingHello | null), 2: handover (PairingHandover |
null)}`. Errors: `NotFound`, `Expired`. The mailbox is deleted after the handover has been
fetched by the new device or on expiry.

**`PUT /v1/pairing/{pairing_id}/payload`** — auth: Token (the device that created the
mailbox)
`PairingHandover {1: existing_device_id, 2: kem_ct (1665 B), 3: sealed (AeadSealed of
PairingPayload)}` → `{}`. Errors: `Expired`, `NotFound`, `Forbidden`.

### 2.4 Bootstrap (emergency kit)
**`GET /v1/account/bootstrap?account_id=<hex>[&after=<seq>]`** — auth: — (rate-limited)
→ `BootstrapResponse {1: chain page ([SignedChainEntry] 1–500, ascending seq, starting at
`after + 1` or 0), 2: pw_envelope (current), 3: key_envelope (current), 4: head_seq,
5: recovery_envelope (RecoveryEnvelope | null, PROVISIONAL R-01)}`. The client pages until
it reaches `head_seq`. Devices also use this endpoint to fetch the new key envelope when
authenticating a rotation grant (`protocol.md` §8.2). Errors: `NotFound`, `RateLimited`.

### 2.5 Authentication
**`POST /v1/auth/challenge`** — auth: —
`AuthChallengeRequest {1: device_id}` → `AuthChallengeResponse {1: nonce (32 B)}`
(60 s, single use). Errors: `UnknownDevice`, `RateLimited`.

**`POST /v1/auth/device`** — auth: —
`AuthDeviceRequest {1: device_id, 2: nonce, 3: sig (over AuthSigInput, label
passreach/v1/auth)}` → `AuthDeviceResponse {1: token (32 B), 2: expires_in (900)}`.
Errors: `BadSignature`, `DeviceRevoked`, `ChallengeExpired`, `RateLimited`.

**`POST /v1/auth/emergency-kit`** — auth: —
`AuthEmergencyKitRequest {1: account_id, 2: k_auth (32 B)}` →
`AuthEmergencyKitResponse {1: enroll_token (32 B), 2: expires_in (300)}`. The token allows
exactly one `POST /v1/account/chain` with a `device_add_recovery` entry. Errors:
`BadCredentials`, `RateLimited`.

Unknown `account_id` → `BadCredentials` after the same work as a wrong `k_auth` (dummy
verifier, constant-time comparison); no account oracle.

**`POST /v1/auth/identity-challenge`** — auth: — (rate-limited like `auth/*`, keyed by
(account, source)). PROVISIONAL (R-01, ADR 0116).
`AuthIdentityChallengeRequest {1: account_id}` → `AuthChallengeResponse {1: nonce}` (60 s,
single use). An unknown account also receives a random nonce.

**`POST /v1/auth/identity`** — auth: —. PROVISIONAL (R-01, ADR 0116).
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
2: head (ChainHead)}`. Without `after`, from seq 0.

**`POST /v1/account/chain`** — auth: Token or Enroll
`ChainAppendRequest {1: entry (SignedChainEntry)}` → `ChainAppendResponse {1: seq}`.
Also accepts re-uploaded entries that extend the head (`protocol.md` §6.9). With Enroll,
only `device_add_recovery`. Errors: `ChainConflict`, `BadSignature`, `HeadsStale`,
`TooLarge` (chain limit).

**`POST /v1/account/restore`** — auth: **none** (the signed entries authenticate
themselves; rate-limited per (account, source) like `auth/*`). Restore re-upload
(`protocol.md` §6.9, ADR 0120, 0122).
`RestoreUploadRequest {1: entries ([SignedChainEntry] 1–500, consecutive, original
form; a rotation pair never split), 2?: pw_envelope, 3?: key_envelope, 4?: recovery_envelope
(each exactly the one the latest uploaded entry names, and present if one is named)}` →
`ChainAppendResponse {1: head seq}`. No secrets or verifiers in it. Accepted only if the
first entry links to the server head, every entry passes all signing rules and every hash
matches; atomic. Errors: `ChainConflict`, `BadSignature`, `RateLimited`.

**`PUT /v1/account/verifiers`** — auth: Token (a device active after the restore). ADR 0122.
`VerifierUpdateRequest {1?: k_auth (fresh, after a password prompt), 2?: recovery_auth
(only if the user re-entered the recovery code; requires a valid recovery envelope)}`, at
least one → `{}`. The server stores only the HMACs. Errors: `BadRequest`, `Forbidden`.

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

**`PUT /v1/account/recovery`** — auth: Token. PROVISIONAL (R-01, ADR 0116).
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
(time | null), 5: revoked (bool)}] ≤ 1024}`. Informational; the chain is authoritative.

### 2.7 Vaults
**`POST /v1/vaults`** — auth: Token
`CreateVaultRequest {1: kind ("personal" | "shared"), 2: genesis commit (SignedCommit,
counter 0), 3: records ([Record] ≤ 500)}` → `{}`. Errors: `QuotaExceeded`, `BadSignature`,
`TooLarge`.

**`GET /v1/vaults/{vault_id}/commits?after=<counter>&limit=<n>`** — auth: Token
→ `CommitsResponse {1: commits ([SignedCommit] ≤ min(limit, 500), ascending, gap-free from
after + 1), 2: records ([Record] ≤ 500), 3: head (VaultHead)}`. `records` holds exactly,
for every item touched by the delivered commits, the record of its latest op in the page,
unless a later commit of the page purges it; nothing else. The server ends the page early
so that records stay ≤ 500 and the body ≤ 8 MiB (at least one commit). A missing record
puts the client into ServerUntrusted (`RecordMissing`); `head` is `[counter, H(commit
content)]`, and if it names the last delivered commit its hash must match. Errors: `SnapshotRequired` (410), `Forbidden`, `NotFound`.

**`GET /v1/vaults/{vault_id}/snapshot?page=<item_id hex>`** — auth: Token
→ `SnapshotResponse {1: head_commit (SignedCommit), 2: records ([Record] ≤ 500, ascending
item_id, starting at page), 3: next (item_id | null)}`. Each page signed. If the head moves
between pages the client starts again. Errors: `Forbidden`, `NotFound`.

**`POST /v1/vaults/{vault_id}/commits`** — auth: Token
`CommitPushRequest {1: commit (SignedCommit), 2: records ([Record] ≤ 500, exactly the ops)}`
→ `CommitPushResponse {1: head (VaultHead)}`. Also accepts re-uploaded commits
(`protocol.md` §6.9). Errors: `HeadMoved` (409), `BadSignature`, `Forbidden`,
`StateRootMismatch`, `TooLarge`, `QuotaExceeded`.

**`GET /v1/vaults/{vault_id}/records/{item_id}/{revision}`** — auth: Token
→ `RecordResponse {1: record}` (base fetch). Errors: `Gone`, `Forbidden`.

### 2.8 Blobs (attachments)
**`POST /v1/blobs`** — auth: Token
`BlobCreateRequest {1: blob_id, 2: vault_id, 3: size (584 … 104 989 256)}` →
`BlobCreateResponse {1: chunks_stored}` (resume point). Errors: `TooLarge`,
`QuotaExceeded`, `Forbidden`.

**`PUT /v1/blobs/{blob_id}/chunks/{n}`** — auth: Token. Body: raw bytes
(`application/octet-stream`), exactly 4 MiB except the last chunk. → `{}`.
Errors: `TooLarge`, `NotFound`.

**`POST /v1/blobs/{blob_id}/complete`** — auth: Token
`BlobCompleteRequest {1: sha512 (64 B of the whole blob)}` → `{}`.
Errors: `HashMismatch`, `NotFound`.

**`GET /v1/blobs/{blob_id}`** — auth: Token. Supports `Range`. → raw bytes, **not signed**.
Errors: `NotFound`, `Forbidden`.

### 2.9 Events and audit
**`GET /v1/events`** — auth: Token. Server-sent events, not signed:
`event: vault` / `data: <hex of VaultEvent {1: vault_id, 2: counter}>`,
`event: chain` / `data: <hex of ChainEvent {1: seq}>`, `event: ping` every 25 s.
Events are hints; the client fetches and verifies.

**`GET /v1/audit?after=<id>`** — auth: Token
→ `AuditResponse {1: [AuditEvent {1: id (ascending), 2: device_id | null, 3: kind (text),
4: source (text | null), 5: time}] ≤ 500}`. Kinds: `auth.device.ok`, `auth.device.fail`,
`auth.emergency_kit.ok`, `auth.emergency_kit.fail`, `chain.append`, `envelope.update`,
`rekey`, `pairing.create`, `session.logout`, `reanchor` (client-reported), `quota.exceeded`.

### 2.10 Phase 4 (reserved, PROVISIONAL)
`GET/POST /v1/vaults/{id}/members` (member log, `SignedMemberLogEntry`),
`GET/POST /v1/vaults/{id}/grants` (`SignedVaultKeyGrant`),
`GET /v1/contacts/{account_id}` (`SignedContactCard`). Bodies are defined by a spec change
request before Phase 4.

## 3. Endpoint summary
| Method and path | Auth | Request → Response | Error codes |
|---|---|---|---|
| `GET /v1/server` | — | → `ServerInfoResponse` | — |
| `GET /v1/health` | — | → `HealthResponse` | — |
| `POST /v1/accounts` | Invite | `CreateAccountRequest` → `CreateAccountResponse` | `InviteInvalid`, `InviteUsed`, `BadSignature` |
| `POST /v1/pairing` | Token | `PairingCreateRequest` → `{}` | `RateLimited` |
| `PUT /v1/pairing/{id}/hello` | — | `PairingHello` → `{}` | `NotFound`, `Expired`, `AlreadySet` |
| `GET /v1/pairing/{id}` | — | → `PairingStatusResponse` | `NotFound`, `Expired` |
| `PUT /v1/pairing/{id}/payload` | Token | `PairingHandover` → `{}` | `Expired`, `NotFound`, `Forbidden` |
| `GET /v1/account/bootstrap` | — | → `BootstrapResponse` | `NotFound`, `RateLimited` |
| `POST /v1/auth/challenge` | — | `AuthChallengeRequest` → `AuthChallengeResponse` | `UnknownDevice`, `RateLimited` |
| `POST /v1/auth/device` | — | `AuthDeviceRequest` → `AuthDeviceResponse` | `BadSignature`, `DeviceRevoked` |
| `POST /v1/auth/emergency-kit` | — | `AuthEmergencyKitRequest` → `AuthEmergencyKitResponse` | `BadCredentials`, `RateLimited` |
| `POST /v1/auth/identity-challenge` | — | `AuthIdentityChallengeRequest` → `AuthChallengeResponse` | `RateLimited` |
| `POST /v1/auth/identity` | — | `AuthIdentityRequest` → `AuthEmergencyKitResponse` | `BadCredentials`, `ChallengeExpired` |
| `POST /v1/auth/logout` | Token | → `{}` | — |
| `GET /v1/account` | Token | → `AccountResponse` | — |
| `GET /v1/account/chain` | Token | → `ChainListResponse` | — |
| `POST /v1/account/chain` | Token/Enroll | `ChainAppendRequest` → `ChainAppendResponse` | `ChainConflict`, `BadSignature`, `HeadsStale` |
| `PUT /v1/account/envelope` | Token | `EnvelopeUpdateRequest` → `{}` | `ChainConflict` |
| `PUT /v1/account/rekey` | Token | `RekeyRequest` → `{}` | `ChainConflict` |
| `PUT /v1/account/recovery` | Token | `RecoveryUpdateRequest` → `{}` | `ChainConflict`, `BadSignature` |
| `POST /v1/account/restore` | — (rate-limited) | `RestoreUploadRequest` → `ChainAppendResponse` | `ChainConflict`, `BadSignature`, `RateLimited` |
| `PUT /v1/account/verifiers` | Token | `VerifierUpdateRequest` → `{}` | `BadRequest`, `Forbidden` |
| `GET /v1/account/grants` | Token | → `GrantsResponse` | — |
| `GET /v1/devices` | Token | → `DevicesResponse` | — |
| `POST /v1/vaults` | Token | `CreateVaultRequest` → `{}` | `QuotaExceeded` |
| `GET /v1/vaults/{id}/commits` | Token | → `CommitsResponse` | `SnapshotRequired` |
| `GET /v1/vaults/{id}/snapshot` | Token | → `SnapshotResponse` | — |
| `POST /v1/vaults/{id}/commits` | Token | `CommitPushRequest` → `CommitPushResponse` | `HeadMoved`, `BadSignature`, `Forbidden`, `StateRootMismatch`, `TooLarge`, `QuotaExceeded` |
| `GET /v1/vaults/{id}/records/{item}/{rev}` | Token | → `RecordResponse` | `Gone` |
| `POST /v1/blobs` | Token | `BlobCreateRequest` → `BlobCreateResponse` | `TooLarge` |
| `PUT /v1/blobs/{id}/chunks/{n}` | Token | bytes → `{}` | `TooLarge` |
| `POST /v1/blobs/{id}/complete` | Token | `BlobCompleteRequest` → `{}` | `HashMismatch` |
| `GET /v1/blobs/{id}` | Token | → bytes (unsigned) | `NotFound` |
| `GET /v1/events` | Token | SSE (unsigned) | — |
| `GET /v1/audit` | Token | → `AuditResponse` | — |
