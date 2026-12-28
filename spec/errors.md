# PassReach error codes and client states — draft (suite 0)

Status: **frozen** at checkpoint G0 on 2026-12-28 (F-02; edge cases settled by SCR-03). Licence: CC-BY-4.0.

Two kinds of errors exist:
1. **API errors** — returned by the server as HTTP status plus
   `ErrorBody {1: code, 2: detail | null}` (`spec/cddl/70-api.cddl`). Like every response
   they carry the server signature (`spec/protocol.md` §10.2), so a network attacker cannot
   forge them. `detail` is a human-readable English hint and never contains secrets,
   tokens, keys or item content. Clients act on `code` only.
2. **Client verification states** — raised by the client when data from the server fails
   verification. They are never sent by the server.

## 1. API error codes

| Code | HTTP | Meaning | Client action | Endpoints |
|---|---|---|---|---|
| `BadRequest` | 400 | Body is not valid deterministic CBOR or violates the closed schema; missing or invalid `PassReach-Nonce`; wrong or missing `Content-Type`; unknown, repeated or non-canonical query parameter; method not defined for the path; malformed path id or `Range`; a **request rule** (checkable on the request alone: entry type the endpoint takes, hashes, epochs and links between parts of one request, grant set, restore envelopes, entries of one account); state cases a correct client cannot reach (pairing hand-over before hello, blob chunk gap or wrong length, blob complete with chunks missing, non-increasing revision, an op that reuses a purged `item_id` or a held `(item_id, revision)` with another record, `limit=0`); a size or count below its schema minimum (for example a blob size below 584) — `spec/api.md` §1.7 | Bug: report, do not retry | all |
| `Unauthorized` | 401 | Missing, unknown, spent or expired session or enroll token, or a token of the wrong kind (an `enroll_token` on any endpoint but `POST /v1/account/chain` and `POST /v1/account/restore`) | Session token: log in again (`auth/challenge`); after `POST /v1/auth/logout`: treat as success. Enroll token: after a lost response first check bootstrap for the own entry (`api.md` §1.9); if it is not there, log in with the kit again (`auth/emergency-kit`) | all with token auth |
| `Forbidden` | 403 | Authenticated, but not allowed (other account's vault, read-only member, wrong device for pairing payload; a blob chunk, `complete` or download for a blob of a vault the device may not use; on `POST /v1/account/chain`: `device_add_recovery` with a session token, any other entry type with an `enroll_token`, or an entry whose `account_id` is not the token's account; on `POST /v1/account/restore`: `device_add_recovery` without a token, or a token of another account) | Show; do not retry | vaults, pairing, blobs, chain, restore |
| `NotFound` | 404 | Unknown id (account, vault, pairing mailbox, blob; a blob that is not complete yet), or a path that names no endpoint. `POST /v1/account/restore` for an account the server does not hold | Show | pairing, bootstrap, restore, vaults, blobs, any unknown path |
| `HeadMoved` | 409 | Commit CAS failed: `parent_hash`/`counter` are not on the head; also a `POST /v1/vaults` for an existing vault that is not a byte-identical repeat | Pull (look for the own commit first, `api.md` §1.9), merge, rebuild commit; at most 5 attempts with jitter | `POST /v1/vaults/{id}/commits`, `POST /v1/vaults` |
| `ChainConflict` | 409 | The entry (for restore and rekey: the first entry) does not extend the server's chain head: `seq ≠ head seq + 1` or `prev_hash ≠ head hash`. Also a rekey replay that is not byte-identical, and a login verifier that names another envelope than the stored one (SCR-23). Nothing else: links **inside** one request are request rules (`BadRequest`), and whether a signer may sign at that position is `BadSignature` | Load chain (look for the own entry first, `api.md` §1.9; an Enroll append through bootstrap), rebuild entry, retry | chain, envelope, recovery, rekey, restore, verifiers |
| `HeadsStale` | 409 | `POST /v1/account/chain`: `device_revoke.vault_heads` differ from the current vault heads. `POST /v1/account/restore`: the vaults went on without a `device_revoke` or `rotation_begin` in the upload (`protocol.md` §6.9) | Chain: refresh heads, rebuild entry, retry. Restore: the account has forked: offer the re-anchoring | chain, restore |
| `AlreadySet` | 409 | The object exists and the request is not a byte-identical repeat: pairing mailbox id held by another device, another hello, decision (`PairingConfirm`, SCR-08) or hand-over already stored, a chunk for a completed blob | Pairing: abort, start again; blob: the upload is complete, call `complete` | pairing, blob chunks |
| `InviteUsed` | 409 | Invitation already consumed by another request (a byte-identical repeat of the consuming request gets `200` with the same response, also after the invitation's expiry, while the server keeps the request hash: as long as the consumed invitation, at least until the later of its expiry and 7 days after the consumption, `api.md` §2.2) | Ask the admin for a new one | `POST /v1/accounts` |
| `Expired` | 410 | Pairing mailbox expired (10 min) | Start pairing again | pairing |
| `SnapshotRequired` | 410 | The server no longer holds commit `after + 1`, or a record the page must carry (retention, `protocol.md` §6.7); never for `after` at or beyond the head; never needed by a client that reached the head less than 90 days ago | If the client's last pull that reached the server head is less than 89 days old by its own clock: ServerUntrusted (`SnapshotUnexpected`), re-checked at every sync and cleared by itself once that pull is at least 89 days old (no recorded last-pull time counts as at least 89 days; a client clock that runs ahead lets a server join a fork that much earlier, `threat-model.md` §7 item 18). Else load the snapshot; its head counter must be above the known head (equal head: `SnapshotUnexpected`; same counter, other hash: `CommitFork`; lower: ancestor check); at most 5 restarts when the head moves; merge the outbox three-way against the locally kept base, else without base (`protocol.md` §6.7) | `GET /v1/vaults/{id}/commits` |
| `Gone` | 410 | Requested base record no longer retained (at least 90 days after it was superseded or purged) or never stored | Merge without base | `GET /v1/vaults/{id}/records/...` |
| `TooLarge` | 413 | An upper limit was exceeded: body above the configured limit (up to the protocol ceiling; above it the server only closes, `api.md` §1.7), records per commit, commit bytes, sealed body above the protocol maximum, blob size above the blob size of a file of the attachment limit (key 4) or above 104 989 256, chunk length, restore entries — also where the schema bounds the same value; chain length (a state check after the link to the head); more than 1024 vaults per account or more than 100 000 items in a vault (state checks, SCR-08). Never for a value below its minimum (`BadRequest`) | Split (commits, restore) or refuse (attachments) | commits, vaults, accounts, blobs, chain, restore, any body |
| `HashMismatch` | 422 | Blob SHA-512 does not match the uploaded bytes | Upload again | `POST /v1/blobs/{id}/complete` |
| `RangeNotSatisfiable` | 416 | The single `Range` starts at or beyond the blob size; `Content-Range: bytes */<size>` | Fetch without `Range`; a blob shorter than the item says is damaged | `GET /v1/blobs/{id}` |
| `StateRootMismatch` | 422 | `state_root` of the commit does not match the server state | Bug or local corruption: re-sync from snapshot | commits |
| `BadSignature` | 422 | A signature does not verify, the signer is not valid at that chain position, or the signing rules (`protocol.md` §5.3) are violated: inactive, unknown, revoked or excluded signer, IK not current, device id reused, revoke of an inactive device, rotation order or epoch, genesis signer, a `rotation_begin` listing an inactive device or not its signer; for commits the author checks (`protocol.md` §6.7). Checked only after the entry links to the head | Do not retry; report | auth/device, chain, envelope, recovery, rekey, restore, commits, vaults |
| `InviteInvalid` | 403 | Unknown or expired invitation token | Ask the admin for a new one | `POST /v1/accounts` |
| `BadCredentials` | 403 | `k_auth` does not match, **or the `account_id` is unknown** (same response, same work: the server computes the HMAC against a dummy verifier and compares in constant time — no account oracle); identity login: no valid recovery envelope, `recovery_auth` verifier mismatch, signature not by the current `IK_sig`, or account unknown (one response for all) | Re-enter password / kit; counts toward rate limit | `POST /v1/auth/emergency-kit`, `POST /v1/auth/identity` |
| `ChallengeExpired` | 401 | Nonce unknown, already used or older than 60 s | Request a new challenge | `POST /v1/auth/device`, `POST /v1/auth/identity` |
| `UnknownDevice` | 403 | `device_id` not in an account chain | Device must pair again | `POST /v1/auth/challenge` |
| `DeviceRevoked` | 403 | Device revoked in the chain, or excluded by a `rotation_begin` that does not list it | Lock, show “this device was removed”; unless the removal names exactly the device's own vault heads and no change waits, the device stays readable (`protocol.md` §6.9) | `POST /v1/auth/device`, all token endpoints |
| `QuotaExceeded` | 507 | Account quota exhausted | Show quota, let the user delete data | vaults, commits, blobs, restore |
| `RateLimited` | 429 | Rate limit hit; `Retry-After` header in seconds | Wait `Retry-After`. On a Token endpoint while the client is below its own per-device limit: discard the session token and authenticate again (`auth/challenge`, `auth/device`) before retrying (the source's failure bucket, `api.md` §1.6), at most once per episode: if the request with the fresh token gets `429` again, the client waits `Retry-After` with back-off and does not re-authenticate again until a Token request has succeeded; the same back-off applies after transport failures | all |
| `Unavailable` | 503 | Server is standby, in maintenance or degraded (also: it could not store the change; then nothing was changed, SCR-13), or over its global budget for responses signed before a token has authenticated (every request to an unauthenticated endpoint, and every request to a Token or Enroll endpoint answered at `api.md` §1.7 steps 2–4; `api.md` §1.3). Unsigned only in that last case and only for unauthenticated endpoints (every other such request gets no answer then); the client then acts on nothing in it but retries (`protocol.md` §10.2) | Retry with back-off; show status | all |
| `Restoring` | 503 | The server was restored from a backup and the account is in the restore phase (`protocol.md` §6.9, SCR-18, SCR-20): only re-uploads of what the calling device has stated are taken. Also a commit that needs a chain entry the server does not have yet: it is kept aside until `POST /v1/account/restore` brings that entry (SCR-20, ADR 0797). `POST /v1/account/restore`: the server does not have the commits up to the `vault_heads` of an entry yet (ADR 0798). Nothing was changed | Keep the change in the outbox; state the own heads (`POST /v1/account/reconcile`), re-upload what is missing, try again later; the phase ends once a person has confirmed that no device is missing | chain, restore, envelope, recovery, rekey, vaults, commits, `POST /v1/pairing` |
| `Internal` | 500 | Unexpected server error | Retry with back-off | all |

Rules:
- Codes are ASCII, `UpperCamelCase`, at most 64 characters. A client that receives an
  unknown code treats it by HTTP status class (4xx: show, do not retry; 5xx: back off).
- The codes named in `08` §8 are a subset of this table. `BadRequest`, `Unauthorized`,
  `Forbidden` (generic), `ChallengeExpired`, `Unavailable` and `Internal` are added for
  completeness; `RangeNotSatisfiable` by SCR-03.
- **Several violations:** the order of checks in `spec/api.md` §1.7 decides which code a
  request gets; within the chain endpoints `ChainConflict` (link to the head) comes before
  `BadSignature` (signing rules) and that before `HeadsStale`.
- Every error response is signed, also on `GET /v1/blobs/{id}` and `GET /v1/events` (`spec/api.md` §1.3); a
  request without a valid nonce gets its `400` signed over the zero nonce (§1.7).
- Every comparison of a secret-derived value (`k_auth` verifier, token hash, enroll token,
  pairing MAC) is constant-time.
- Authentication failures do not reveal whether an account or device exists beyond what
  the endpoint needs (`UnknownDevice` only on `auth/challenge`, which is rate-limited per
  (device, source)).

## 2. Client verification states

| State | Scope | Trigger | Behaviour |
|---|---|---|---|
| `ServerUntrusted` | vault or account | Commit or chain verification fails (`protocol.md` §5.5, §6.4 steps 1–6); an empty chain, bootstrap or commits page whose head is above the client's `after` (`ChainGap`, `CommitGap`; `api.md` §1.8); fork (different hash at equal counter/seq); record does not match `ops`; snapshot `state_root` mismatch; `device_revoke` limits violated | Take over nothing more; local state stays usable; clear message with the sub-code below |
| `ServerBehind` | vault or account | Server head is an ancestor of the local head (§6.9) | Re-upload missing commits/entries; normal operation continues |
| `Restoring` | vault or account | The server answers `503 Restoring` (restore phase, §6.9); or ServerBehind, but this client lacks records another device has; or a server head inside the gap a snapshot load left (`k < c < H`, `protocol.md` §6.9), which the client cannot check | Wait for another device; local state usable; never ServerUntrusted on that ground alone |
| `ServerIdentityMismatch` | server | Response signature missing or invalid, or `H(srv_sig_pub)` ≠ pinned `server_id` | Discard the response; stop syncing; show |
| `Damaged` | item | A record of a validly signed commit does not open or is not a valid `ItemBody` | Mark item “damaged (by device X)”; previous revision stays usable; chain continues |
| `GrantRejected` | account | A rotation grant fails the checks of `protocol.md` §8.2 (including an epoch that is not the latest or not higher than the device's), the root of its URK does not match the commitment in the chain (§4.3), or the device has neither the URK nor a usable grant of a rotation it missed (§8.1) | Discard; show; keep old keys until a valid grant arrives |
| `AccountFormatOld` | account | The genesis entry the client has pinned, or its local store, was made by a test version before vault roots (`protocol.md` §5.2, SCR-22, ADR 0804) | Change nothing on the server or on the device. Name the way: export with the version that made the account, remove this device's local data, create a new account, import |
| `KdfTooWeak` | account | Envelope KDF parameters below the client lower bound | Refuse to run Argon2id; show |
| `EnvelopeNotAnchored` | account | Envelope hash ≠ latest chain entry | Refuse to use the envelope; treat as ServerUntrusted |
| `Decrypt` | any | `aead_open` / `seal_to` open fails | One error value; mapped to Damaged, GrantRejected or ServerUntrusted by context |

Sub-codes of `ServerUntrusted`, shown to the user and in diagnostics:
`ChainGap`, `ChainFork`, `ChainSignature`, `ChainSigner`, `GenesisMismatch`,
`CommitGap`, `CommitFork`, `CommitSignature`, `CommitAuthor`, `CommitAfterRevoke`,
`DeviceRemoved` (this device was removed and may hold something the others lack: not a
fault of the server, shown as the removal; ADR 0799),
`RecordHashMismatch`, `RecordMissing`, `StateRootMismatch`, `Rollback`, `MinSuite`,
`CommitRevision` (an op does not raise the item's revision, SCR-03),
`ChainCurrentIk` (signed by an IK that is not current), `ChainExcludedDevice` (a device
revoked or left off `rotation_begin.remaining` signs), `ChainDeviceReused`,
`ChainRotationOrder`, `HeadHash` (head hash does not match the last entry/commit),
`SnapshotAuthor` (head commit of a snapshot fails the author checks),
`SnapshotUnexpected` (`SnapshotRequired` to a client whose last pull that reached the
server head is less than 89 days old, or a snapshot head equal to the client's known
head; SCR-03 fix round 3; in the first case re-checked at every sync and cleared by itself
once that pull is at least 89 days old, SCR-03 round 4).
