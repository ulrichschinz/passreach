# PassReach error codes and client states — draft (suite 0)

Status: **DRAFT** (F-02). Licence: CC-BY-4.0.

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
| `BadRequest` | 400 | Body is not valid deterministic CBOR or violates the closed schema | Bug: report, do not retry | all with a body |
| `Unauthorized` | 401 | Missing, unknown or expired session token | Log in again (`auth/challenge`) | all with token auth |
| `Forbidden` | 403 | Authenticated, but not allowed (other account's vault, read-only member, wrong device for pairing payload) | Show; do not retry | vaults, pairing, blobs |
| `NotFound` | 404 | Unknown id (account, pairing mailbox, blob) | Show | pairing, bootstrap, blobs |
| `HeadMoved` | 409 | Commit CAS failed: `parent_hash`/`counter` are not on the head | Pull, merge, rebuild commit; at most 5 attempts with jitter | `POST /v1/vaults/{id}/commits` |
| `ChainConflict` | 409 | Chain entry `seq`/`prev_hash` not on the chain head | Load chain, rebuild entry, retry | chain, envelope, rekey |
| `HeadsStale` | 409 | `device_revoke.vault_heads` differ from the current vault heads | Refresh heads, rebuild entry, retry | `POST /v1/account/chain` |
| `AlreadySet` | 409 | Pairing hello already stored | Abort pairing, start again | `PUT /v1/pairing/{id}/hello` |
| `InviteUsed` | 409 | Invitation already consumed | Ask the admin for a new one | `POST /v1/accounts` |
| `Expired` | 410 | Pairing mailbox expired (10 min) | Start pairing again | pairing |
| `SnapshotRequired` | 410 | The requested `after` counter is older than retained commits | Load the snapshot, re-apply outbox (merge without base) | `GET /v1/vaults/{id}/commits` |
| `Gone` | 410 | Requested base record no longer retained (90 days) | Merge without base | `GET /v1/vaults/{id}/records/...` |
| `TooLarge` | 413 | A limit of `ServerLimits` was exceeded | Split (commits) or refuse (attachments) | commits, blobs, any body > 9 MiB |
| `HashMismatch` | 422 | Blob SHA-512 does not match the uploaded bytes | Upload again | `POST /v1/blobs/{id}/complete` |
| `StateRootMismatch` | 422 | `state_root` of the commit does not match the server state | Bug or local corruption: re-sync from snapshot | commits |
| `BadSignature` | 422 | A signature does not verify, the signer is not valid at that chain position, or the signing rules are violated | Do not retry; report | auth/device, chain, commits, vaults |
| `InviteInvalid` | 403 | Unknown or expired invitation token | Ask the admin for a new one | `POST /v1/accounts` |
| `BadCredentials` | 403 | `k_auth` does not match, **or the `account_id` is unknown** (same response, same work: the server computes the HMAC against a dummy verifier and compares in constant time — no account oracle); identity login: no valid recovery envelope, `recovery_auth` verifier mismatch, signature not by the current `IK_sig`, or account unknown (one response for all) | Re-enter password / kit; counts toward rate limit | `POST /v1/auth/emergency-kit`, `POST /v1/auth/identity` |
| `ChallengeExpired` | 401 | Nonce unknown, already used or older than 60 s | Request a new challenge | `POST /v1/auth/device`, `POST /v1/auth/identity` |
| `UnknownDevice` | 403 | `device_id` not in an account chain | Device must pair again | `POST /v1/auth/challenge` |
| `DeviceRevoked` | 403 | Device revoked in the chain, or excluded by a `rotation_begin` that does not list it | Lock, show “this device was removed” | `POST /v1/auth/device`, all token endpoints |
| `QuotaExceeded` | 507 | Account quota exhausted | Show quota, let the user delete data | vaults, commits, blobs |
| `RateLimited` | 429 | Rate limit hit; `Retry-After` header in seconds | Wait `Retry-After` | all |
| `Unavailable` | 503 | Server is standby, in maintenance or degraded, or over its global budget for signed unauthenticated responses. Unsigned only in that last case and only for unauthenticated endpoints; the client then acts on nothing in it but retries (`protocol.md` §10.2) | Retry with back-off; show status | all |
| `Internal` | 500 | Unexpected server error | Retry with back-off | all |

Rules:
- Codes are ASCII, `UpperCamelCase`, at most 64 characters. A client that receives an
  unknown code treats it by HTTP status class (4xx: show, do not retry; 5xx: back off).
- The codes named in `08` §8 are a subset of this table. `BadRequest`, `Unauthorized`,
  `Forbidden` (generic), `ChallengeExpired`, `Unavailable` and `Internal` are added for
  completeness.
- Every comparison of a secret-derived value (`k_auth` verifier, token hash, enroll token,
  pairing MAC) is constant-time.
- Authentication failures do not reveal whether an account or device exists beyond what
  the endpoint needs (`UnknownDevice` only on `auth/challenge`, which is rate-limited per
  (device, source)).

## 2. Client verification states

| State | Scope | Trigger | Behaviour |
|---|---|---|---|
| `ServerUntrusted` | vault or account | Commit or chain verification fails (`protocol.md` §5.5, §6.4 steps 1–5); fork (different hash at equal counter/seq); record does not match `ops`; snapshot `state_root` mismatch; `device_revoke` limits violated | Take over nothing more; local state stays usable; clear message with the sub-code below |
| `ServerBehind` | vault or account | Server head is an ancestor of the local head (§6.9) | Re-upload missing commits/entries; normal operation continues |
| `Restoring` | vault | ServerBehind, but this client lacks records another device has | Wait for another device; local state usable |
| `ServerIdentityMismatch` | server | Response signature missing or invalid, or `H(srv_sig_pub)` ≠ pinned `server_id` | Discard the response; stop syncing; show |
| `Damaged` | item | A record of a validly signed commit does not open or is not a valid `ItemBody` | Mark item “damaged (by device X)”; previous revision stays usable; chain continues |
| `GrantRejected` | account | A rotation grant fails the checks of `protocol.md` §8.2 (including an epoch that is not the latest or not higher than the device's) | Discard; show; keep old keys until a valid grant arrives |
| `KdfTooWeak` | account | Envelope KDF parameters below the client lower bound | Refuse to run Argon2id; show |
| `EnvelopeNotAnchored` | account | Envelope hash ≠ latest chain entry | Refuse to use the envelope; treat as ServerUntrusted |
| `Decrypt` | any | `aead_open` / `seal_to` open fails | One error value; mapped to Damaged, GrantRejected or ServerUntrusted by context |

Sub-codes of `ServerUntrusted`, shown to the user and in diagnostics:
`ChainGap`, `ChainFork`, `ChainSignature`, `ChainSigner`, `GenesisMismatch`,
`CommitGap`, `CommitFork`, `CommitSignature`, `CommitAuthor`, `CommitAfterRevoke`,
`RecordHashMismatch`, `RecordMissing`, `StateRootMismatch`, `Rollback`, `MinSuite`,
`ChainCurrentIk` (signed by an IK that is not current), `ChainExcludedDevice` (a device
revoked or left off `rotation_begin.remaining` signs), `ChainDeviceReused`,
`ChainRotationOrder`, `HeadHash` (head hash does not match the last entry/commit),
`SnapshotAuthor` (head commit of a snapshot fails the author checks).
