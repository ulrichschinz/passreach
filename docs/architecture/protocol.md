# Protocol summary

A reader's summary of the PassReach protocol, API and data formats. It is
**not normative**. The normative draft is in `spec/` (English); its German
source is [docs/08](../08-protokoll-praezisierung.md), which wins over
[docs/03](../03-sicherheitsarchitektur-krypto.md) and
[docs/04](../04-systemarchitektur.md). Where this page and `spec/` disagree,
`spec/` is right.

| Document | What it defines |
|---|---|
| [spec/protocol.md](../../spec/protocol.md) | encoding, crypto building blocks, envelopes, account chain, vault commit chain, merge, rotation, pairing, emergency kit, sessions, local storage, matching |
| [spec/api.md](../../spec/api.md) | HTTP API v1: headers, response signatures, limits, rate limits, order of checks, paging, retries, every endpoint |
| [spec/errors.md](../../spec/errors.md) | API error codes and client verification states |
| [spec/labels.md](../../spec/labels.md) | register of domain-separation labels |
| [spec/threat-model.md](../../spec/threat-model.md) | threat model (summarised in [security-model.md](security-model.md)) |
| [spec/cddl/](../../spec/cddl/) | CDDL schemas of every structure |
| [spec/vectors/](../../spec/vectors/) | 142 structures, 237 valid and 1149 invalid vectors |
| [docs/adr/](../adr/README.md) 0100–0128 | decisions taken while writing the spec |
| [docs/scr/](../scr/) | spec change packages SCR-01 to SCR-12 |

## Status

The spec is a **draft of suite 0 ("PR1 draft")**. It is not frozen yet:
freezing is checkpoint G0, declared by the owner
([G0-freeze.md](../G0-freeze.md)). [SCR-12](../scr/SCR-12-provisional-items-settled.md)
settled the provisional items. Attachments, the passkey PRF slot and sharing
are marked **RESERVED** (not part of the G0 freeze); the words of the
safety number are settled by SCR-16. `spec/protocol.md` §15 is the register.

Suite 0 is valid until the external audit. Suite 1 ("PR1") starts with
release 1.0. Every change of a draft format must ship with a local migration
tool in the same release.

## Encoding

- **Deterministic CBOR** (RFC 8949 §4.2.1) everywhere on the wire and for
  everything that is signed or used as AAD: shortest integer form, map keys
  are small integers in ascending order, no floats, no indefinite lengths,
  only tag 24 (embedded CBOR), nesting depth at most 32.
- **Closed schemas** for outer structures (unknown keys are rejected);
  **open schema** for the item body (unknown keys and field kinds survive a
  round trip, so an older client never loses a newer client's data).
- Every outer structure starts with `[suite, struct_type]`.
- **Signed objects** are `[#6.24(bstr .cbor content), signature]`. Every hash
  that refers to a signed object is taken over the embedded bytes **without**
  the signature, because composite signatures are malleable (ADR 0101, 0302).
- IDs are 16 random bytes. `H(x)` is SHA-512 truncated to 32 bytes.
- **Labels** are `passreach/v1/<purpose>`; a labelled hash is
  `H(label ‖ 0x00 ‖ data)`. Every new label needs an entry in
  `spec/labels.md`.
- Limits (selection): item plaintext ≤ 256 KiB, commit ≤ 500 records and
  ≤ 8 MiB, attachment ≤ 100 MiB, request body ≤ 9 MiB, account chain
  ≤ 10 000 entries, items per vault ≤ 100 000. Full list:
  `spec/protocol.md` §2.4.

Implementation: `crates/pr-format` (strict codec, one type per CDDL rule).

## Cryptographic building blocks

Suite 0, implemented in `crates/pr-crypto`:

| Building block | Construction | ADR |
|---|---|---|
| `aead_seal` / `aead_open` | XChaCha20-Poly1305 with a 24-byte random nonce; encryption key and a 32-byte commitment derived by HKDF-SHA-512 from key, nonce and `H(aad)`; the commitment is checked in constant time before decryption; one error type | 0305, 0543 |
| `seal_to` | HPKE Base mode, KEM MLKEM1024-P384 (`0x0051`), KDF HKDF-SHA-512, AEAD ChaCha20-Poly1305; `info` binds suite, label, recipient key hash, scope and epoch. HPKE Base does not authenticate the sender, so every grant has its own authentication (chain or signature) | 0303, 0111 |
| `sign` / `verify` | RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512`, context `"passreach/v1"`, message `label ‖ 0x00 ‖ msg`; both parts must verify; low-S and strict DER only | 0302, 0107 |
| Password KDF | Argon2id v1.3, m = 256 MiB, t = 3, p = 1 (p = 1 because extension workers have no threads); client floor m ≥ 64 MiB, t ≥ 3 | 0304 |
| Key derivation | HKDF-SHA-512 with fixed labels | — |
| Padding | item plaintext padded to 512 bytes, then powers of two up to 16 KiB, then multiples of 16 KiB, with a 4-byte length prefix | 0306 |

Key formats: private keys as seeds (signatures: ML-DSA 32 B ‖ P-384 48 B;
KEM: one 32-byte seed). The server fingerprint is
`server_id = H(srv_sig_pub)`.

## Account

**Two secrets.** The master password (NFKC-normalised) and the Account Secret
Key (ASK, 256 random bits, on every device and in the emergency kit, never on
the server) together derive `K_unlock` (opens the password envelope) and
`K_auth` (used only for the emergency-kit login; the server stores only an
HMAC of it). See the key hierarchy in [overview.md](overview.md#key-hierarchy).

**Envelopes.** The password envelope wraps the User Root Key (URK) under
`K_unlock`; its header, including the KDF parameters, is the AAD. The key
envelope holds the identity keys and the ASK under a key derived from the URK.
An optional recovery envelope wraps the URK under a recovery code.
The hash of each envelope is recorded in the account chain; a
client uses an envelope only if its hash matches the latest such entry. That
is how a server is kept from downgrading the KDF (attack BW07).

**Account chain.** An append-only, signed log per account
(`spec/protocol.md` §5). Entry =
`[suite, "chain", account_id, seq, prev_hash, type, payload, time, signer]`
plus signature(s). Types: `genesis`, `device_add`, `device_add_recovery`,
`device_revoke`, `device_rename`, `pw_envelope_hash`, `security_state`, `rotation_begin`,
`identity_rotate`, `rotation_end`, `recovery_set`, `recovery_revoke`.

- `genesis` (seq 0) carries the identity public keys and the first device and
  is signed by `IK_sig` and the first device's `DK_sig`. It is created and
  signed on the client before the server sees it.
- Every later entry is signed by a device key that is in the chain and not
  revoked at that point. The server cannot add devices.
- The genesis hash is the anchor: it is in the emergency kit and the pairing
  link and checked on every verification.
- Rotation (`rotation_begin` + `identity_rotate`, appended atomically) replaces
  identity keys, URK and ASK; the vault keys follow from the URK (SCR-22), and
  the new key envelope carries the vault roots of all earlier epochs. Devices
  not listed count as revoked.

Implementation: `crates/pr-account`; the server checks chains with the same
code (`crates/pr-server/src/verify.rs`).

## Vault as a commit chain

Each vault is a **linear hash chain of signed commits**
(`spec/protocol.md` §6). This replaced per-record signatures: an ML-DSA-87
signature is about 4.7 kB, and one chain check detects rollback, fork,
omission and injection at once.

```
Record = [suite, "record", vault_id, item_id, revision, base_revision, kind, epoch,
          wrapped_item_key, sealed_body]
         wrapped_item_key = aead_seal(VK[epoch], aad = RecordKeyAad,  item_key)
         sealed_body      = aead_seal(item_key,  aad = RecordBodyAad, pad(ItemBody))

Commit = [suite, "commit", vault_id, counter, parent_hash, epoch,
          author_account_id, author_device_id, author_chain_seq,
          ops: [[item_id, revision, H(Record)] …], purged: [item_id …],
          state_root, time] + signature (DK_sig, label passreach/v1/commit)
```

- The server sees only vault id, item id, revision, kind (item or tombstone),
  epoch and the padded size. Name, URLs, tags, fields and timestamps are inside
  the AEAD body.
- `state_root` is the hash over all `[item_id, revision, H(Record)]` of the
  vault after the commit.
- **Writing:** a change goes into the local outbox at once; on sync the client
  pulls to the head, merges, builds one commit on the head and pushes it. The
  server accepts only `parent_hash == head` and `counter == head + 1`
  (compare-and-swap); otherwise `409 HeadMoved`, and the client pulls, merges
  and retries (at most 5 attempts).
- **Verifying on every pull:** gapless `parent_hash`/`counter`, valid
  signature by a device in the author's verified chain, author allowed to
  write, every record matches its hash in `ops`, `state_root` matches. Any
  failure puts the vault into **ServerUntrusted**; nothing more is taken over
  and the local state stays usable.
- **Author errors are not server errors:** a record of a validly signed commit
  that does not open marks only that item as **Damaged**.
- **Retention:** superseded records 90 days, commits 400 days; an older client
  gets `410 SnapshotRequired` and loads a paged snapshot. A snapshot request
  within 89 days of the last full pull is treated as an attack
  (`SnapshotUnexpected`).
- **Server behind:** if the server's head is an ancestor of the client's
  (restore from backup, standby switch), the client re-uploads the missing,
  validly signed commits and chain entries.

Implementation: `crates/pr-vault`.

## Item content and merge

`ItemBody` is an open CBOR map: schema version, type (a template name), name,
`fields[]`, `uris[]`, tags, notes, favourite, re-prompt, timestamps, trash and
archive state, password history, attachments, sigil override, app links,
passkeys, and `conflicts[]`. Types are templates, not fixed structures; new
types need no protocol change.

Merge is per item, three-way against the base revision (`spec/protocol.md`
§7.2): one-sided changes are taken; concurrent scalar changes keep the remote
value and put the local one into `conflicts[]`; fields merge by `field_id`;
tags, URIs and app links merge as sets; a losing password value goes into the
password history. Required properties, checked by property tests in
`pr-vault`: convergence (same `state_root` everywhere), no lost concurrent
value, idempotence and commutativity, unknown keys survive.

## Devices, pairing, emergency kit

- **Device login:** `POST /v1/auth/challenge` gives a nonce; the device signs
  `[suite, "auth", server_id, device_id, nonce]` with `DK_sig`
  (label `passreach/v1/auth`); `POST /v1/auth/device` returns a 32-byte session
  token valid for 900 s. The server stores only its hash. Header:
  `Authorization: PassReach <base64url>`.
- **Pairing** (specified, not in the alpha): the existing device shows a link
  with server URL, fingerprint, account id, genesis hash and a 20-byte pairing
  secret the server never sees; the new device proves its keys with a MAC
  under that secret; both show a six-word security number; the hand-over of
  URK, ASK and known heads is bound to the secret **and** the new device's KEM
  key. Planned, see [ROADMAP.md](../../ROADMAP.md).
- **Emergency-kit login** (in the alpha): the kit carries server URLs,
  fingerprint, account id, genesis hash and the ASK.
  `GET /v1/account/bootstrap` returns chain and envelopes without login (they
  are useless without the ASK); the device verifies the chain from the
  genesis hash, runs Argon2id, opens the envelopes, sends `K_auth` to
  `POST /v1/auth/emergency-kit` and appends `device_add_recovery`.
- **Text formats** (ADR 0104): `passreach:invite?…`, `passreach:kit?…`,
  `passreach:pair?…`; the ASK as 13 groups of four Base32 characters with a
  checksum.

## Signed responses

The client sends a 16-byte `PassReach-Nonce`. The server signs
`[suite, "server-response", method, path+query, H(request body), status,
H(response body), nonce]` with `SRV_sig` (label
`passreach/v1/server-response`) and sends it as `PassReach-Server-Sig`. Error
responses and `GET /v1/server` are signed too. Only blob downloads and the
event stream are exempt. A client that fails the check discards the response
(state ServerIdentityMismatch). The only unsigned response a client accepts is
a `503` to an unauthenticated request (signing budget exhausted).

**Alpha:** `passreachd` signs every response with a real composite key, but
the alpha client does **not** verify response signatures yet; it only checks
`server_id` against `GET /v1/server`. Planned, see
[ROADMAP.md](../../ROADMAP.md).

## HTTP API v1

Bodies are CBOR (`application/cbor`). Errors are an HTTP status plus
`ErrorBody {code, detail}`; clients act on `code` only. Endpoint groups
(complete list with fields: `spec/api.md` §2 and §3):

| Group | Endpoints | In the alpha server |
|---|---|---|
| Server | `GET /v1/server`, `GET /v1/health` | yes |
| Account creation | `POST /v1/accounts` (invitation) | yes |
| Pairing | `POST /v1/pairing`, `PUT …/hello`, `PUT …/confirm`, `GET /v1/pairing/{id}`, `PUT …/payload` | served from memory, not persisted; no client uses it |
| Bootstrap | `GET /v1/account/bootstrap` | yes |
| Authentication | `auth/challenge`, `auth/device`, `auth/emergency-kit`, `auth/identity-challenge`, `auth/identity`, `auth/logout` | yes |
| Account | `GET /v1/account`, `GET/POST /v1/account/chain`, `PUT …/envelope`, `PUT …/rekey`, `POST …/restore`, `PUT …/verifiers`, `PUT …/recovery`, `GET …/grants`, `GET /v1/devices` | yes (clients use chain and account only) |
| Vaults | `POST /v1/vaults`, `GET …/commits`, `GET …/snapshot`, `POST …/commits`, `GET …/records/{item_id}/{revision}` | yes |
| Blobs | `POST /v1/blobs`, `PUT …/chunks/{n}`, `POST …/complete`, `GET /v1/blobs/{id}` | served from memory, not persisted, not advertised |
| Events, audit | `GET /v1/events` (SSE), `GET /v1/audit` | yes |
| Phase 4 | members, grants, contacts | reserved, not part of the G0 freeze |

Rate limits (defaults, `spec/api.md` §1.6): unauthenticated 30/min per
source; the unauthenticated `auth/*` endpoints and `restore` only per
(device or account, source) pair, 10/min with exponential lock-out up to
15 minutes; authenticated 600/min per device. `passreachd --no-rate-limits`
turns them off for local testing (the alpha CLI logs in on every one-shot
command).

## Client states

Vault and account states: **Ok**, **ServerUntrusted**, **ServerBehind**,
**Restoring**, **ServerIdentityMismatch**; item state **Damaged**. Definitions
and codes: `spec/errors.md` §2.

## URL matching (for autofill)

Specified in `spec/protocol.md` §13 and [docs/08 §6](../08-protokoll-praezisierung.md)
(German): **Match** (same host without leading `www.`, same scheme, same or
both default ports) fills at once; **Related** (same registrable domain under
the Public Suffix List including private entries, same scheme and port) needs
a confirmation naming both hosts; **Unrelated** is reachable only through
search with a warning. `http` never matches an `https` item. A save or update
prompt never opens by itself (rule `prompt-no-oracle`, option B "badge only",
owner default). The alpha implements only exact-host matching in the
extension; `pr-match` is planned.

## Local storage and platform interfaces

`pr-client` is platform-neutral and gets three interfaces at start
(`spec/protocol.md` §11, ADR 0578): `Store` (async key-value with
transactions; SQLite natively, IndexedDB in the browser), `Transport` (HTTP
and events) and `Platform` (randomness, clock, secure slot, session storage,
key-holding hooks). Key holding in the extension (ADR 0310, SCR-06) is
specified as a split between session storage and an offscreen document on
Chromium and memory-only with a keep-alive on Firefox; the alpha uses the
memory-only variant on both.

## How the spec is checked

- `spec/tools/validate.py` validates every vector against the CDDL;
  `spec/tools/strict_cbor.py` is the reference strict decoder.
- `just vectors` runs every registered vector suite through `pr-vectors`
  natively and as wasm32-wasip1 in Node, Chromium and Firefox and requires
  byte-identical reports; it also runs `pr-format` against the reference
  decoder and checks that every rule part `pr-format` hands off is covered by
  `pr-account` or `pr-vault`.
- `tests/api-contract` checks the HTTP behaviour against the mock (and, with a
  URL, against any server).

See [building-and-testing.md](building-and-testing.md).
