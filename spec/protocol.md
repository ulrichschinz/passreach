# PassReach protocol v1 — draft (suite 0)

Status: **frozen** at checkpoint G0 on 2026-12-28, work package F-02; a change needs a spec
change request. “Draft” is the name of suite 0 (§1.3). Sources: `docs/03-sicherheitsarchitektur-krypto.md` and
`docs/08-protokoll-praezisierung.md`; where they disagree, `08` wins. Decisions taken
while writing this draft are recorded as ADRs 0100–0128 in `docs/adr/` (spec change
packages SCR-01 to SCR-12 in `docs/scr/`; SCR-08: ADRs 0124–0128; SCR-05 is not applied).

Companion documents: `spec/api.md` (HTTP API), `spec/errors.md` (error codes and client
states), `spec/labels.md` (label register), `spec/threat-model.md` (threat model),
`spec/cddl/*.cddl` (schemas), `spec/vectors/` (test vectors).

Licence: CC-BY-4.0.

---

## 1. Introduction

### 1.1 Status of this document
This draft is normative for implementations of suite 0 (“PR1 draft”). SCR-12
settled the items that were marked provisional; the register is §15. What this version does
not freeze is marked **RESERVED**: *reserved, not part of the G0 freeze*. A reserved
structure keeps its labels and struct types, may still change by a spec change request, and
is not a promise of compatibility between implementations.

### 1.2 Notation
- MUST, MUST NOT, SHOULD, MAY as in RFC 2119 / RFC 8174.
- `‖` is byte concatenation. `x[a..b]` is the byte range from `a` (inclusive) to `b`
  (exclusive).
- `enc(S)` is the deterministic CBOR encoding of structure `S` (§2.1).
- `H(x) = SHA-512(x)[0..32]`. It is **not** SHA-512/256.
- `HKDF(ikm, salt, info, L)` is HKDF-SHA-512 (RFC 5869). Where no salt is given it is
  empty (64 zero bytes as HMAC key). `HKDF-Expand(prk, info, L)` is the expand step only.
- Labels are written in full: `passreach/v1/<purpose>` (§3.1).
- Structure names in `CamelCase` are rules in `spec/cddl/`; each has vectors.

### 1.3 Suites
| `suite` | Name | Status |
|---|---|---|
| 0 | PR1 draft | Valid until the external audit is complete |
| 1 | PR1 | From release 1.0. Not valid in this draft |

Every outer structure starts with `[suite, struct_type]`. A receiver MUST reject a
structure whose suite it does not implement. Until release 1.0, only suite 0 exists. Every
change of a draft format ships, in the same release, a migration tool that decrypts with
the old format and re-creates the data with the new one, locally on the client (`08` §1).
The draft decryptors are removed with 1.0.

Suite 0 consists of:
| Purpose | Construction |
|---|---|
| Password KDF | Argon2id v1.3, p = 1 |
| Key derivation | HKDF-SHA-512 |
| Symmetric AEAD | XChaCha20-Poly1305 with context commitment (§3.2, ADR 0305) |
| Key encapsulation | HPKE Base, KEM MLKEM1024-P384 (`0x0051`), KDF HKDF-SHA-512 (`0x0003`), AEAD ChaCha20-Poly1305 (`0x0003`) (§3.3, ADR 0303) |
| Signature | RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512`, ctx `"passreach/v1"` (§3.4, ADR 0302) |
| Hash | SHA-512 truncated to 32 bytes |

### 1.4 Roles and keys
| Key | Holder | Purpose |
|---|---|---|
| Master password | user | with the ASK: opens the password envelope |
| ASK (Account Secret Key, 32 B) | every device of the account, emergency kit | second factor of the password KDF; never on the server |
| URK (User Root Key, 32 B) | every device of the account (unlocked) | wraps account-level keys; origin of the vault root of its epoch |
| `VR[epoch]` (vault root, 32 B) | every device of the account | origin of the keys of the account vault and the personal vault in that epoch (§6.6) |
| `IK_sig`, `IK_kem` (identity keys) | in the key envelope, under the URK | anchor of the account chain; sharing |
| `DK_sig`, `DK_kem` (device keys) | one device | signs chain entries, commits and logins; receives grants |
| `VK[vault, epoch]` (vault key, 32 B) | members of a vault | wraps item keys |
| item key (32 B) | — | one per record revision, seals the item body |
| `SRV_sig` | server | signs API responses; pinned by clients |

---

## 2. Encoding

### 2.1 Deterministic CBOR
All structures are CBOR (RFC 8949) in the deterministic profile of RFC 8949 §4.2.1 with
these additional rules (ADR 0100). A decoder MUST reject any input that violates them:
1. Integers, lengths and tags use the shortest form.
2. No indefinite-length items.
3. No floating-point values, no `undefined`, no simple values other than `false`, `true`,
   `null`.
4. No tags except tag 24 (embedded CBOR, §2.6).
5. Map keys are unsigned integers in ascending order, without duplicates. The only other
   allowed keys are 16-byte byte strings (ids), sorted bytewise on their encoding; a map
   never mixes the two kinds. This is a profile rule and applies **everywhere, including
   inside unknown values** of open schemas (the reference decoder and this text agree); the
   schemas decide where id-keyed maps are meaningful (`vault_heads`). A map keyed by ids has
   at most 1024 entries. This count is a **rule-stage** check (rule `id-map-limit`, ADR 0528
   item 2, SCR-08): it applies everywhere, also inside unknown values, but the reference
   decoder `strict_cbor.py` does not apply it and the vectors classify a violation as stage
   `rule`. An implementation may refuse such a map while decoding, before allocating.
6. No bytes after the top-level item.
7. Text strings are valid UTF-8.
8. **Nesting depth ≤ 32.** The top-level item has depth 1. Every element of an array and
   every key and every value of a map has the depth of its container plus 1. A tag-24 item
   and the byte string it encloses have the depth of the tag; the item embedded in that byte
   string has that depth plus 1, so tag 24 counts as exactly one level. Any item at depth 33
   or more is rejected. Scalars count: a 0 inside 32 nested arrays is at depth 33. Vectors:
   `ItemBody/depth-32-*` (valid) and `ItemBody/depth-33-*` (invalid).

The vector validator (`spec/tools/strict_cbor.py`) is the reference decoder for these
rules.

### 2.2 Closed and open schemas
- **Outer structures** (everything that is signed, hashed, used as AAD, used as the
  plaintext of a seal, or sent as an API body) have a **closed** schema: unknown keys,
  extra array elements or wrong types MUST be rejected.
- **Inner item content** (`ItemBody` and the elements it contains, account-vault item
  bodies) has an **open** schema: unknown integer keys and unknown values of `kind`,
  `match` etc. MUST be preserved byte for byte and written back on save. Known keys MUST
  still have their declared type; a body with a known key of the wrong type is invalid.
  An older client MUST NOT lose data written by a newer one.

### 2.3 Identifiers
`account_id`, `device_id`, `vault_id`, `item_id`, `blob_id`, `invite_id` are 16 random
bytes from the OS CSPRNG, with no time component. `pairing_id` is derived (§9.1).
`key_id = H(pub)[0..16]` names a public key in user interfaces and logs; where a key is
bound cryptographically (§3.3), the full `H(pub)` is used. `server_id = H(srv_sig_pub)`
(ADR 0104).

### 2.4 Limits
| Item | Limit |
|---|---|
| Item plaintext (before padding) | ≤ 256 KiB: the limit applies to `enc(ItemBody)` before `pad()`; the padded size is then at most 272 KiB, so `sealed_body.ct` ≤ 278 544 bytes |
| `Record` (encoded) | ≤ 279 KiB (follows from the sealed-body bound) |
| Vault heads (`vault_heads` maps) | ≤ 1024 entries (one per vault; an account has at most 1024 vaults) |
| Commit | ≤ 500 records (ops) and ≤ 8 MiB including records |
| Attachment (file) | ≤ 100 MiB |
| Request body | ≤ 9 MiB (blob chunks 4 MiB) |
| Account chain | ≤ 10 000 entries |
| Page size (chain, commits, snapshot, audit) | ≤ 500 entries |
| Devices per rotation | ≤ 64 |
| Vault roots in a key envelope | ≤ 4999, one per earlier epoch: a chain of 10 000 entries holds no more rotations, so no rotation is ever refused for this (SCR-22) |
| Password history per item | ≤ 20 entries |
| Records in one `CommitsResponse` | ≤ 500 (the server ends the page early) |
| `CommitsResponse`, `SnapshotResponse` (encoded page) | ≤ 16 MiB; the server ends a page early before it would exceed this (one signed commit and one record of 279 KiB always fit) (ADR 0528 item 1, SCR-08) |
| Items per vault (entries of the state, tombstones included; bounds `StateList`) | ≤ 100 000; a commit that would exceed it gets `413 TooLarge` (`spec/api.md` §1.7) (SCR-08) |
| Persisted local index (plaintext, if persisted at all) | ≤ 64 MiB |
| `LocalSealed` (encoded) | ≤ 64 MiB + 128 bytes (SCR-08) |
| `RekeyPending` (encoded) | ≤ 9 MiB + 236 bytes: the request plus the fixed fields (SCR-08) |

**Bounds of sealed values (SCR-07 items 3 and 4).** Every `aead_seal` and `seal_to` output
that a structure carries has the bound of its use; decoders enforce it (CDDL size), and
receivers open with it (`pr-crypto` `aead_open_bounded` / `open_from_bounded` with the
`limits::` constant of the structure):
| Sealed value | Plaintext | Ciphertext (`ct` / `sealed`) | CDDL |
|---|---|---|---|
| `wrapped_item_key`, every `sealed_urk` | 32-byte key | 48 | `sealed-key` |
| `sealed_body` | `pad(enc(ItemBody))`, ≤ 272 KiB | 528 … 278 544 | `sealed-body` |
| `KeyEnvelope.sealed_identity` | `enc(IdentityKeys)`, 167 … 170 135 B (34 B more per earlier epoch) | 183 … 170 151 | `KeyEnvelope` |
| Pairing hand-over (`PairingHandover` key 3) | `enc(PairingPayload)`, 157 … 62 625 B | 173 … 62 641 | `sealed-pairing-payload` |
| `LocalSealed.sealed` | ≤ 64 MiB (local index) | 16 … 67 108 880 | `LocalSealed` |
| Attachment chunk (§6.8) | 64 KiB chunk of `pad(file)` | 16 … 65 552 | — (blob bytes) |
| Rotation grant (`DeviceGrant`, `StoredGrant`) | `enc(RekeyGrant)`, 100 … 104 B | 116 … 120 | `sealed-rekey-grant` |
| Vault-key grant (`VaultKeyGrant`) | `VK`, 32 B | 48 | `sealed-vault-key` |
`AeadSealed` (ct ≤ 278 544) and `SealedTo` (sealed ≤ 65 536) remain the generic shapes of
the two primitives; no structure carries them unbounded.

The server advertises its limits in `ServerLimits` (`GET /v1/server`); clients MUST NOT
exceed them and MUST NOT rely on larger values than the ones above.

### 2.5 Time
Time is `uint` seconds since 1970-01-01 UTC and informational only. No security decision
depends on clocks, except session and invitation expiry on the server and the 180-day
tombstone rule (§6.1), which uses the time inside the signed commit.

### 2.6 Struct types, signed objects and hashes
- Each outer structure is a CBOR array `[suite, struct_type, ...]` (ADR 0100). A
  `struct_type` names one kind of object. It is **not** unique per CDDL rule: an envelope
  and its AAD header share it (`PwEnvelope`/`PwEnvelopeHeader`, `KeyEnvelope`/
  `KeyEnvelopeHeader`, `RecoveryEnvelope`/`RecoveryEnvelopeHeader`, `LocalSealed`/
  `LocalSealedHeader`, `PinSlot`/`PinSlotHeader`, `PrfSlot`/`PrfSlotHeader`); the header
  is the container without its last element (`PinSlotHeader`: without its last two,
  `failures` and `sealed_urk`, SCR-06), so the two differ in length and are never
  accepted in each other's place by a closed schema. All other struct types are unique.
- A **signed object** is `[#6.24(bstr .cbor Content), signature …]`. The signature is
  computed over exactly the embedded bytes. Receivers MUST keep the embedded bytes as
  received and MUST NOT re-encode them before hashing or verifying.
- **Every hash that refers to a signed object is `H(embedded content bytes)`** and never
  covers a signature (ADR 0101, required by ADR 0302 because composite signatures are not
  strongly unforgeable). This applies to: account-chain `prev_hash` and head hash; the
  Genesis hash; commit `parent_hash` and `commit_hash`; the `vault_heads` of
  `device_revoke`; the ancestor comparison of §6.9; `chain_head` and `head` in the API.
- Signature bytes MUST NOT be used as identifiers, deduplication keys or hash inputs.

### 2.7 What the server never controls (BW06, BW10)
- `version`, `min_client` and `capabilities` of `ServerInfoResponse` are informational.
  They MUST NOT change cryptographic behaviour: not the suite, not KDF parameters, not which
  checks run. A client may refuse to talk to a server below its own minimum; it never
  lowers its own requirements because of a server value. The only signed security level is
  `security_state` in the account chain.
- No network request is ever made from a decrypted field (URLs, notes, names, custom
  fields): no icon or favicon fetch from third parties, no link previews, no DNS lookups.
  Sigils are computed locally (`09` §5).

### 2.8 Server identity continuity
`SRV_sig` is created once at installation. A standby node and a server restored from backup
use the **same** `SRV_sig` (`04` §9.2; the wrapped key is part of the backup). A server with
a new `SRV_sig` is a different server to clients (`ServerIdentityMismatch`); re-pinning
requires a new invitation link, pairing link or kit and a user confirmation.

---

## 3. Cryptographic building blocks

### 3.1 Labels and domain separation
Every derived key, signature, MAC and labelled hash uses exactly one label from
`spec/labels.md`: an ASCII string `passreach/v1/<purpose>` of printable characters
`0x21…0x7E`. No label is a prefix of another. A **labelled hash** is
`H(label ‖ 0x00 ‖ data)` (ADR 0102); where several values are hashed, `data` is the
encoding of a closed structure.

### 3.2 `aead_seal` / `aead_open` (F-03e, ADR 0305)
```
aead_seal(key, aad, plaintext) -> AeadSealed = [commit (32), nonce (24), ct]
  key    32 bytes, uniformly random or a KDF output (never a password)
  nonce  24 bytes from the OS CSPRNG, generated inside aead_seal for every call
  h_aad  = SHA-512(aad)[0..32]
  prk    = HMAC-SHA-512(key = 64 zero bytes, msg = key)               # HKDF-Extract, empty salt
  ctx    = 0x00 ‖ nonce ‖ h_aad                                       # 57 bytes
  k_enc  = HMAC-SHA-512(prk, "passreach/v1/aead/enc"    ‖ ctx ‖ 0x01)[0..32]
  commit = HMAC-SHA-512(prk, "passreach/v1/aead/commit" ‖ ctx ‖ 0x01)[0..32]
  ct     = XChaCha20-Poly1305-Encrypt(k_enc, nonce, plaintext, aad' = h_aad ‖ commit)

aead_open(key, aad, [commit, nonce, ct]) -> plaintext | Decrypt
  1. len(commit) = 32, len(nonce) = 24, 16 ≤ len(ct) ≤ 64 MiB + 16, len(aad) ≤ 64 KiB,
     else Decrypt (checked before any hashing; SCR-07 item 2, ADR 0543)
  2. recompute h_aad, prk, k_enc, commit'
  3. constant-time compare commit' with commit, before any use of k_enc; mismatch: Decrypt
  4. XChaCha20-Poly1305-Decrypt(k_enc, nonce, ct, h_aad ‖ commit'); tag failure: Decrypt
```
Equivalently, both HKDF infos are `label ‖ 0x00 ‖ nonce ‖ SHA-512(aad)[0..32]`.
Rules:
- One error value (`Decrypt`) for every failure; no partial plaintext.
- No API outside tests accepts a caller-supplied nonce.
- **AAD rules:** the AAD is always the encoding of a closed structure that begins with
  `[suite, struct_type]`, and never contains `commit`, `nonce` or `ct` of the seal it
  protects (ADR 0103). The AAD structures of suite 0 are: `RecordKeyAad`,
  `RecordBodyAad`, `PwEnvelopeHeader`, `KeyEnvelopeHeader`, `RecoveryEnvelopeHeader`,
  `PairingTranscript`, `LocalSealedHeader`, `PinSlotHeader`, `PrfSlotHeader`,
  `AttachmentChunkAad`, `ExportHeader` (§11.6) and, only inside the server's own files,
  `ServerSealHeader` and `ServerBackupChunkHeader` (§11.7).
- **Who checks the AAD prefix (SCR-07 item 5, ADR 0543).** `aead_seal` MUST refuse an AAD
  that does not begin with `[suite, struct_type]` of a registered AAD structure (the list
  above). `aead_open` does not check the prefix: an AAD other than the one sealed fails the
  commitment, so the check would add no security and a second error path. A new AAD
  structure is registered in this list and in the implementation in the same change.
- No other HKDF call on a key that is also used with `aead_seal` may use an `info` that
  begins with either AEAD label.
- Limits: ≤ 2^64 seals per key; AAD ≤ 64 KiB, checked before hashing (`aead_seal` refuses a
  longer AAD, `aead_open` returns `Decrypt`); plaintext ≤ 64 MiB is the bound of the
  **primitive**, needed by `LocalSealed` (§11.1). Each structure that carries an
  `aead_seal` output has its own, smaller bound in `spec/cddl/` (table in §2.4); a receiver
  enforces that bound when it decodes the structure and opens with it, so a hostile server
  cannot make a client hash and decrypt more than the structure can hold (SCR-07 item 4).
- Implementations zeroize `prk`, `k_enc` and HMAC state and return plaintext in a
  zeroizing buffer.

Overhead: 72 bytes (`sealed-key` for a 32-byte key is `[32, 24, 48]` bytes).

### 3.3 `seal_to` (F-03c, ADR 0303; authentication ADR 0111)
`seal_to(recipient_kem_pub, info, plaintext) -> SealedTo = [kem_ct (1665), sealed]` is
HPKE (RFC 9180) Base mode with KEM MLKEM1024-P384 (`0x0051`, draft-irtf-cfrg-hybrid-kems-12,
draft-irtf-cfrg-concrete-hybrid-kems-04, draft-ietf-hpke-pq-05), KDF HKDF-SHA-512, AEAD
ChaCha20-Poly1305, one message per encapsulation, empty AAD:
```
(ss, enc) = Encaps(recipient_kem_pub)
(key, base_nonce) = KeySchedule(mode_base, ss, info, psk = "", psk_id = "")
sealed = ChaCha20-Poly1305(key, base_nonce, aad = "", plaintext)
kem_ct = enc
```
`info` is `enc(SealInfo)`:
```
SealInfo = [suite, "seal-info", label, recipient_key_hash = H(recipient kem_pub), scope, epoch]
```
with `label` ∈ {`passreach/v1/seal/rekey`, `passreach/v1/seal/vault-key`}. Because HPKE
Base does not authenticate the sender, the KEM combiner does not bind the full public key,
and ChaCha20-Poly1305 is not key-committing:
- `info` names the recipient by the **full** hash of its 1665-byte KEM public key, and
  contains **only fields that the grant's signature or authentication covers**;
- **a `seal_to` output is never trusted on its own.** Each use names its authentication:
  the rotation grant in §8.2, the vault-key grant in §12.
- `SealInfo` has no `device_id`: the full `H(kem_pub)` already binds the recipient key, and
  a device id would add a field the grant's authentication does not cover.

**Plaintext bound (SCR-07 item 3).** The plaintext is at most 65 520 bytes (so `sealed` stays
within the 65 536 bytes of `SealedTo`); each use states its exact size (§8.2: `enc(RekeyGrant)`,
100–104 bytes; §12: `VK`, 32 bytes; CDDL `sealed-rekey-grant`, `sealed-vault-key`), and the
receiver checks it before opening.

KEM public key validation (on import and before use): exactly 1665 bytes; ML-KEM part passes
the FIPS 203 modulus check; P-384 part `0x04 ‖ X ‖ Y` on the curve. Opening returns one
error value. Detailed byte-level construction: ADR 0303.

### 3.4 Signatures (F-03b, ADR 0302)
`sign(sig_priv, label, msg)` and `verify(sig_pub, label, msg, sig)` are RFC 10073
`id-MLDSA87-ECDSA-P384-SHA512` (OID 1.3.6.1.5.5.7.6.49), unmodified, with:
- message `M = label ‖ 0x00 ‖ msg`; `msg` is the embedded bytes of the signed object;
- RFC application context `ctx = "passreach/v1"` (12 bytes);
- `M' = "CompositeAlgorithmSignatures2025" ‖ "COMPSIG-MLDSA87-ECDSA-P384-SHA512" ‖ 0x0C ‖
  ctx ‖ SHA-512(M)`; ML-DSA-87 (pure, hedged, context = the RFC label) over `M'`;
  ECDSA-P-384 over `SHA-384(M')`;
- `sig = mldsaSig (4627) ‖ DER(r, s)`.

Signers MUST sign hedged (fresh randomness for ML-DSA; RFC 6979 with additional random
input for ECDSA), MUST emit low-S canonical DER, and MUST verify each signature before
releasing it. Verifiers MUST reject: wrong lengths; public keys that are not 2689 bytes or
whose P-384 point is not uncompressed and on the curve; trailing bytes; non-canonical DER;
`r` or `s` out of range; `s > (n−1)/2`; any signature where either component fails. One
error value. Signature length is 4635 … 4730 bytes (ADR 0107). Signatures are not strongly
unforgeable; see §2.6.

### 3.5 Bare hybrid KEM (pairing)
The pairing hand-over (§9.1) uses the MLKEM1024-P384 KEM of §3.3 directly:
`(ss, kem_ct) = Encaps(DK_kem_pub)`, `ss = Decaps(DK_kem_priv, kem_ct)`. A tampered
ML-KEM part yields a different `ss` rather than an error; the following `aead_open`
detects it.

### 3.6 Key formats
| Key | Private (stored) | Public |
|---|---|---|
| Signature (`IK_sig`, `DK_sig`, `SRV_sig`) | 80 bytes: ML-DSA seed ξ (32) ‖ P-384 scalar (48) | 2689 bytes: ML-DSA-87 pk (2592) ‖ `0x04 ‖ X ‖ Y` (97) |
| KEM (`IK_kem`, `DK_kem`) | **one 32-byte seed** (ADR 0303; replaces the separate seeds of `08` §2) | 1665 bytes: ML-KEM-1024 ek (1568) ‖ P-384 point (97) |
| Symmetric | 32 bytes | — |

Private keys are generated as fresh random seeds; component keys are never used outside
their composite.

### 3.7 Padding of item plaintext
`pad(p)`: prefix `len(p)` as 4-byte big-endian, append `0x00` bytes up to the total length
`T`:
- `len(p) + 4 ≤ 512` → `T = 512`;
- else, up to 16 KiB: the next power of two;
- above 16 KiB: the next multiple of 16 KiB.

`unpad` MUST check that `T` is the step for the prefix value, that the prefix does not
exceed the buffer, and that every padding byte is `0x00`. Vectors: `text/PaddedPlaintext`.

---

## 4. Account keys and envelopes

### 4.1 Password, ASK and derived keys
```
password_n = UTF-8(NFKC(password))                 # no trimming
argon_out  = Argon2id-v1.3(password_n, salt (32 B), m_kib, t, p = 1, output 32 B)
root_pw    = HKDF(ikm = argon_out, salt = ASK, info = "passreach/v1/pw-root" ‖ account_id, L = 64)
K_unlock   = HKDF-Expand(root_pw, "passreach/v1/unlock", 32)
K_auth     = HKDF-Expand(root_pw, "passreach/v1/server-auth", 32)
```
The normalisation happens in one place for all clients (ADR 0743). Vectors:
`text/MasterPasswordNfkc`.
- **One fixed parameter set** for all accounts and devices, fixed by spike F-03d (ADR 0304,
  SCR-07 item 1): **m = 256 MiB (262 144 KiB), t = 3, p = 1**; PIN slots (§11.2) use
  m = 64 MiB, t = 3, p = 1. If the Android gate of ADR 0304 fails, new accounts use
  m = 128 MiB. Hard client lower bound: m ≥ 64 MiB, t ≥ 3; the schema range is 64–256 MiB,
  t 3–16, p = 1 (`KdfParams`).
- `K_auth` is used only for the emergency-kit login (§9.2). The server stores
  `HMAC-SHA-512(server_pepper, K_auth)`.

### 4.2 Password envelope
`PwEnvelope = [suite, "pw-envelope", account_id, kdf, salt, created_at, envelope_version,
sealed_urk]` with `sealed_urk = aead_seal(K_unlock, aad = enc(PwEnvelopeHeader), URK)`;
the header is the envelope without `sealed_urk`.

A client uses an envelope only if `H(enc(PwEnvelope))` equals the payload of the **latest**
`pw_envelope_hash` entry of the verified account chain (the genesis payload counts as the
first one), and only if `kdf` satisfies the lower bound. There is no locally remembered
“highest value” (ADR 0112). Parameter changes, also downwards, therefore require an
unlocked device of the account. Before an emergency-kit login the device verifies the chain
from the Genesis hash in the kit, then the envelope hash, and only then runs Argon2id.
The URK in it **MUST** open the anchored key envelope (§4.3). If it does not, the client
treats the password as one that does not open the envelope (ADR 0816): every active device
can anchor an envelope that the user's password opens but that holds something else.
The one exception is local: a device also opens itself with the last envelope that it had
verified against its chain and that was opened there, until the anchored one was (§5.6).

### 4.3 Key envelope
`KeyEnvelope = [suite, "key-envelope", account_id, epoch, sealed_identity]` with
```
K_identity      = HKDF(ikm = URK, info = "passreach/v1/identity", L = 32)
sealed_identity = aead_seal(K_identity, aad = enc(KeyEnvelopeHeader), enc(IdentityKeys))
IdentityKeys    = [suite, "identity-keys", ik_sig_priv (80), ik_kem_priv (32), ask (32),
                   vault_roots: [VR[0], …, VR[epoch − 1]]]
```
Its hash is in the genesis entry and in every `identity_rotate` entry. A device that has
only the kit and the password obtains the identity keys from it without loading a vault.
The ASK inside lets a device authenticate a rotation grant (§8.2, ADR 0111).
(Key sizes: ADR 0302/0303; ASK field: ADR 0111.)

**Vault roots (SCR-22, ADR 0800, ADR 0801).** Every account epoch `e` has one root, and the
chain carries a commitment to it:
```
VR[e] = HKDF(ikm = URK of epoch e, info = "passreach/v1/vault-root" ‖ account_id ‖ u32be(e), L = 32)
VC[e] = H("passreach/v1/vault-commitment" ‖ 0x00 ‖ enc(VaultRootInput))
VaultRootInput = [suite, "vault-root", account_id, e, VR[e]]
```
`VC[0]` is in the genesis entry, `VC[e]` in the `identity_rotate` entry of epoch `e` (§5.2).
The envelope of epoch `e` carries the roots of all earlier epochs, so whoever opens the
newest envelope can read everything, however many rotations it missed. `VR[e]` itself is not
in it: it follows from the URK that opens the envelope.
- **Writing:** exactly one element per earlier epoch, in order. A device that has no root
  for an epoch writes 32 zero bytes there.
- **A root counts only if it matches `VC` of its epoch** in the verified chain the device
  uses at that moment, wherever it comes from (envelope, local storage, own derivation).
  Clients check it whenever they load or use one. A root that does not match is a missing
  root: it is never used, stored or written on. If the anchored envelope held it, the client
  names the signer of that `identity_rotate` to the user, except for the zero bytes of a root
  this device lacks as well.
- **Opening:** a wrong number of elements does not make the envelope invalid, because the
  user would then be locked out of keys that work. Elements count by position; surplus ones
  are ignored, absent ones are missing roots.
- If `VR[e]` derived from the URK of the current epoch does not match `VC[e]`, the client
  does not take that URK over (§8.2).
- A missing root is filled from any later envelope that has a matching one.

### 4.4 Recovery envelope (R-01, ADR 0111, ADR 0116)
Optional (D-05). The recovery code is 32 random bytes, shown to the user once.
```
K_recovery = HKDF(ikm = recovery_code, info = "passreach/v1/seal/recovery", L = 32)
RecoveryEnvelope = [suite, "recovery-envelope", account_id, created_at,
                    aead_seal(K_recovery, aad = enc(RecoveryEnvelopeHeader), URK)]
```
`08` registers the label `seal/recovery` but does not define its use; this draft uses it
symmetrically (no `seal_to`).
- **Validity:** an envelope is valid only if its hash is in the latest `recovery_set`
  entry, that entry follows the latest `identity_rotate` (or genesis), and no later
  `recovery_revoke` exists. **A rotation invalidates the recovery code** (the URK changes
  and devices do not keep the code). The server drops the envelope when it accepts an
  `identity_rotate`. The rotation assistant offers a new code and warns that without one a
  forgotten password means loss of the account. It also tells the user to **destroy the old
  recovery code and the old kit**: against a malicious server that serves a chain prefix
  ending before the rotation, the old code still opens the old envelope (and so the old
  URK); that state is exactly what the revoked device already knows, but a holder of the
  old code could be tricked into writing new data under it.
- **Store and fetch:** `PUT /v1/account/recovery {RecoveryEnvelope, recovery_set entry,
  recovery_auth}` with `recovery_auth = HKDF(ikm = recovery_code, info =
  "passreach/v1/recovery-auth", L = 32)`; the server stores only
  `HMAC-SHA-512(pepper, recovery_auth)`. `GET /v1/account/bootstrap` returns the envelope in
  key 5 (`spec/api.md`).
- **On a device that is already in the account (ADR 0125, SCR-08).** A locked device whose
  user forgot the password keeps its `device_id` if it is still active in the verified
  chain and its local `DeviceKeys` open under the URK that the recovery envelope yields:
  it logs in with its own `DK_sig` (§10.1) and sets the new password envelope with
  `PUT /v1/account/envelope`, like any password change. It needs no enroll token and writes
  only the `pw_envelope_hash` entry of that password change, signed with its own `DK_sig`
  (`EnvelopeUpdateRequest` key 3). Otherwise it enrols as a new device: a new `device_id`
  through the identity login and `device_add_recovery` below. If its old id is **still
  active** at the chain head (its device keys do not open, for example after a rotation
  it missed that still listed it in `remaining`), the new device then revokes the old id
  with a `device_revoke` it signs itself. An old id that is already revoked or excluded is
  left as it is: `device_revoke` names only an active device (§5.3 rule 4), and a device
  id is never re-added. Its local data stays usable throughout (data preservation); its
  unsynced outbox is re-sealed under the keys it ends up with.
- **Recovery login** (password forgotten; kit optional): fetch bootstrap, verify the chain
  from the Genesis hash (from the kit or pinned server state), check the envelope as
  above, open it with the code → URK; open the key envelope (anchored in the chain) →
  `IK_sig`, `IK_kem`, ASK. Obtain an enroll token without `k_auth` through
  `POST /v1/auth/identity-challenge` and `POST /v1/auth/identity`, sending `recovery_auth`
  and a signature over `IdentityAuthSigInput [suite, "auth-identity", server_id,
  account_id, nonce]` by the **current** `IK_sig` (label `passreach/v1/recovery-login`).
- **Gate (ADR 0118):** the server issues the enroll token only if a valid recovery
  envelope exists **and** `HMAC(pepper, recovery_auth)` equals the stored verifier
  (constant-time comparison) **and** the signature verifies. The `IK_sig` alone is not
  enough: every device of the current URK generation holds it, including a revoked device
  that has not been rotated out. Without a recovery code the identity path is closed; only
  the kit login (§9.2) and pairing (§9.1) remain. Write `device_add_recovery`, log in,
  then set a new password with a new password envelope (same URK and ASK) via
  `PUT /v1/account/envelope`.
- **Text form (SCR-11).** The code is shown, printed and saved as `RC-` followed by the
  canonical Base32 (§9.3) of the 32 bytes: 52 characters, the 4 unused trailing bits zero,
  in 13 groups of 4 separated by `-`. The prefix keeps it apart from the ASK, which has the
  same length. A reader of typed input ignores spaces and `-` anywhere, accepts lower case
  and an absent `RC` prefix, and requires exactly 52 characters in canonical form. The text
  has no check value: a mistyped character fails when the envelope does not open
  (`BadCredentials` in the client), before anything is sent to the server. Vectors:
  `spec/vectors/text/RecoveryCodeText.json`.

### 4.5 Account Secret Key
32 random bytes created on the first device. Stored on every paired device and in the
emergency kit; never sent to the server. On a device it cannot be sealed under the URK
(it is needed to obtain the URK); it is kept in the platform's secure slot
(`Platform.secure_slot_put`): the OS keychain where available (native); in the extension
`storage.local`, **without platform protection** (F-03g, SCR-06, applied by SCR-08): it is
readable from the profile on disk. No WebExtension API reaches the OS keychain, and every
persistent extension store is a file in the profile. Text form: §9.3.

---

## 5. Account chain

### 5.1 Entry
```
ChainEntry = [suite, "chain", account_id, seq, prev_hash, type, payload, time, signer]
SignedChainEntry = [#6.24(enc(ChainEntry)), [signature, …]]
```
- `seq` starts at 0 and increases by 1. `prev_hash = H(embedded bytes of entry seq−1)`;
  32 zero bytes iff `seq = 0`.
- `signer` is the `device_id` of the signing device, or `null` where only the identity key
  signs (`device_add_recovery`).
- **Genesis hash** = `H(embedded bytes of the seq 0 entry)`. It is the account's anchor:
  printed in the kit, contained in the pairing link and the SAS, pinned by contacts.
- Head = `(seq, H(embedded bytes))` of the last entry (`ChainHead`).
- At most 10 000 entries.

### 5.2 Types and payloads
| `type` | Payload | Meaning |
|---|---|---|
| `genesis` | `GenesisPayload {1: IK_sig_pub, 2: IK_kem_pub, 3: DeviceCert, 4: pw_envelope_hash, 5: key_envelope_hash, 6: account_vault_id, 7: personal_vault_id, 8: VC[0]}` | Account creation, first device |
| `device_add` | `DeviceCert {1: device_id, 2: DK_sig_pub, 3: DK_kem_pub, 4: name, 5: platform}` | Device paired |
| `device_add_recovery` | `DeviceCert` | Device enrolled via emergency kit |
| `device_revoke` | `{1: device_id, 2: vault_heads {vault_id: [counter, commit_hash]}}` | Device revoked |
| `device_rename` | `DeviceRenamePayload {1: device_id, 2: name (1–64 bytes)}` | The signing device's new display name (SCR-10) |
| `pw_envelope_hash` | `{1: H(PwEnvelope)}` | Password or KDF change |
| `security_state` | `{1: min_suite, 2: flags}` | Signed security level; no flags in suite 0 |
| `identity_rotate` | `{1: IK_sig_pub new, 2: IK_kem_pub new, 3: H(PwEnvelope new), 4: H(KeyEnvelope new), 5: epoch, 6: VC[epoch]}` | Key rotation step 2 |
| `recovery_set` | `{1: H(RecoveryEnvelope)}` | Recovery code set |
| `recovery_revoke` | `{}` | Recovery code revoked |
| `rotation_begin` | `{1: new epoch, 2: [remaining device_id …] (sorted, unique, 1–64), 3: vault_heads}` | Rotation started; devices not in `remaining` are revoked from here on |
| `rotation_end` | `{1: epoch}` | Rotation finished |

**Device names (SCR-10).** The name of a device is that of its latest `device_rename`, else
that of the `DeviceCert` that added it. `device_rename` changes no key, epoch or vault head
and is not a security event (no rotation, no new kit). Clients show the current name; the
certificate's name stays part of the record of how the device joined. A name is chosen by
its device: treat it as untrusted text, and identify a device in a decision about access
(revoke, rotation) by `device_id`.

**Characters of a device name (rule `device-name-text`, SCR-10).** Wherever a structure
carries a device name (`DeviceCert`, `DeviceRenamePayload`, `PairingHello`,
`PairingMacInput`, `PairingTranscript`, `DeviceInfo`), it is 1 to 64 bytes of UTF-8 and
contains none of these: the C0 controls U+0000–U+001F, U+007F–U+009F (DEL and the C1
controls), U+2028 and U+2029 (line and paragraph separator), and the bidirectional
formatting characters U+061C, U+200E, U+200F, U+202A–U+202E and U+2066–U+2069. With them a
device could forge a line of the device list or reorder what the owner reads before a
revocation. The list is fixed and does not follow later Unicode versions. A structure that
breaks the rule is refused: by the server as a request rule (`BadRequest`), by clients like
any other rule violation. Everything else is allowed, so two names can still look alike;
that is why `device_id` decides. Clients trim surrounding white space and refuse an empty
rest before they sign a name; a client that prints names to a terminal also escapes these
characters itself.

**Vault ids and root commitments (SCR-22, ADR 0800).** `personal_vault_id` differs from
`account_vault_id` (rule `genesis-vault-ids`). The genesis entry is the only source for which
vault is which; no vault record and no server answer says it. `VC` is defined in §4.3.

**Accounts of older test versions (SCR-22, ADR 0804).** A genesis payload with exactly the
keys 1 to 6 was made before vault roots existed. Such an account cannot be used any more, and
nothing converts it. A client that pinned the hash of exactly these genesis bytes reports
`AccountFormatOld` (`spec/errors.md`) and changes nothing, neither on the server nor locally.
With any other hash it is `GenesisMismatch` as always, so that a server cannot make a client
say it of a current account. `passreachd` refuses to start on a database that holds such an
account and leaves the file as it is.

An entry type outside this table is a schema violation, never ignored. A client that does
not know `device_rename` therefore refuses the chain that contains one: update every device
of an account before renaming one.

### 5.3 Signing rules (label `passreach/v1/chain`)
| Type | Signatures, in this order | `signer` |
|---|---|---|
| `genesis` | `IK_sig`, then `DK_sig` of the first device | first device |
| `identity_rotate` | `DK_sig` of the signer, old `IK_sig`, new `IK_sig` | device |
| `device_add_recovery` | `IK_sig` | `null` |
| every other type | `DK_sig` of the signer | device |

Rules (ADR 0113):
1. **Active devices.** The signing device MUST be in the chain (added by `genesis`,
   `device_add` or `device_add_recovery`) and active at this point. A device stops being
   active at the `device_revoke` naming it, or at the first `rotation_begin` whose
   `remaining` does not list it. An inactive device's `DK_sig` signs nothing any more: no
   chain entry of any type (including `device_add`, `device_revoke`, `security_state`,
   `recovery_revoke`) and no commit.
2. **Current IK_sig** at a position is the `IK_sig_pub` of the latest earlier
   `identity_rotate`, or of genesis if there is none. It makes the signature of
   `device_add_recovery` and the "old IK" signature of `identity_rotate`.
3. **Genesis:** `signer` equals the `device_id` of the first `DeviceCert`; the two vault ids
   differ.
4. **Device ids** are unique in a chain; a revoked or excluded id is never added again.
   `device_revoke` names an active device.
5. **Rotation order (ADR 0118, ADR 0803).** `rotation_begin(e)` requires
   `e = account epoch + 1`; its signer is in `remaining`; every listed device is active.
   **`identity_rotate` with epoch `e` and the same signer is the very next entry**: both are
   appended together by `PUT /v1/account/rekey`, or neither. A chain whose head is a
   `rotation_begin` is invalid. `rotation_end(e)` follows later, after re-encryption, and
   names the open rotation; devices may be added in between. A `rotation_begin` while a
   rotation is open **replaces** it: the older one is never ended. So a device that does not
   finish its rotation cannot keep itself from being removed (SCR-22). The **account epoch** is the epoch of the latest `identity_rotate` (0 before
   the first); it numbers URK/IK generations. For the account vault and the personal vault
   `Record.epoch` and `Commit.epoch` are account epochs (§6.6). The epochs of shared vaults
   (§12) count per vault, independently.
6. **A device renames only itself (SCR-10).** The `device_id` in `device_rename` equals
   `signer`, so no other device can relabel a device, for example to mislead the owner
   before a revocation. One entry decides this rule, so it is a request rule
   (`BadRequest`). Like every entry it needs an active signer (rule 1), also while a
   rotation is open after its `identity_rotate`.

**The pairing is a page rule (ADR 0528 item 7, SCR-08).** Rule 5 has a part that every list
of consecutive entries (a page, a restore upload) decides on its own: inside it a
`rotation_begin` is directly followed by `identity_rotate` with its epoch and signer, an
`identity_rotate` that is not the first entry directly follows a `rotation_begin`, and the
chain head is never a `rotation_begin`. Receivers check it on every
page; the rest of rule 5 (epochs, remaining devices, `rotation_end`, an `identity_rotate`
first in a page pairing with the previous page) needs the verified chain.

A revoked or excluded device can therefore not extend the chain, not even with the server's
help. The validator checks rules 1–6 on full chains and the page rule on every page
(`spec/tools/validate.py`, ADR 0117); every rule vector breaks exactly one rule, or also
the rules it lists in `also_breaks` when its defect cannot avoid them (ADR 0128 item 4);
`validate.py` runs every rule check on a rule vector to enforce this (a check run that cannot
finish fails the vector). An implementation passes such a vector if it rejects it and reports
`rule_id` or any rule of `also_breaks`: this document does not fix the order of rule checks.

### 5.4 Server checks
The server accepts an entry (`POST /v1/account/chain`) only if: the schema is valid; `seq`
is the next number; `prev_hash` matches its head; the signatures verify under the signing
rules of §5.3; for `device_revoke` and `rotation_begin`, `vault_heads` equals exactly the
current heads of all vaults of the account (else `HeadsStale`); for
`device_add_recovery`, the request carries a valid `enroll_token`, which is spent
atomically with the append (spent if and only if the entry is appended); the entry's
`account_id` is the account of the token (else `403 Forbidden`, an authorization check
before the link check, `spec/api.md` §1.7 step 7). On `identity_rotate`
it drops the recovery envelope (§4.4). It also accepts re-uploaded entries that extend its head (§6.9).
**Endpoints and error mapping (SCR-03).** `POST /v1/account/chain` takes only
`device_add`, `device_add_recovery`, `device_revoke`, `device_rename`, `security_state`,
`recovery_revoke` and `rotation_end`; `genesis`, `pw_envelope_hash`, `recovery_set`,
`rotation_begin` and `identity_rotate` travel with their envelopes on their own endpoints, and a restore
re-upload of any type uses `POST /v1/account/restore`. The server checks in this order:
request rules (`BadRequest`, `spec/api.md` §1.7); the entry, or the first entry of a
multi-entry request, links to its head (`ChainConflict`, retryable after reloading);
the chain limit (`TooLarge`, a state check, not a schema bound); signatures and rules 1–5 of §5.3 (`BadSignature`; rule 6 is a request rule);
`vault_heads` currency (`HeadsStale`, retryable after refreshing the heads). Links between entries of the same request are
request rules, not `ChainConflict`.

### 5.5 Client verification
Clients verify the whole chain from genesis on first use, afterwards only new entries,
and remember `(seq, hash)` of the head. Verification checks everything in §5.4 except the
`vault_heads` currency, and additionally: the Genesis hash equals the pinned one; the
signer's keys at that position; `security_state.min_suite` is not above the client's
suite; the chain head is not older than the head the device remembers or received in
pairing. A chain that does not verify, or a head older than the remembered head that is not
its ancestor, puts the account into **ServerUntrusted** (`spec/errors.md`).

### 5.6 Limit of revocation (stated honestly)
A revoked device still knows the URK, the ASK and `IK_sig`. Together with a malicious server
it could forge `device_add_recovery` (until `identity_rotate` replaces `IK_sig`) or read new
data. Only key rotation (§8) closes this: devices it adds or that it controls are left off
`remaining` and lose all signing power at `rotation_begin` (§5.3 rule 1), and the new ASK
locks out old envelopes (§8.1).

**When a rotation follows a revocation, `rotation_begin` is the revocation** (ADR 0118):
the assistant writes no separate `device_revoke` first, because the window between the two
entries would let the revoked device (which holds the URK and the current `IK_sig`) enrol a
helper that could then be listed in `remaining`.

**The user confirms the devices that stay** (SCR-15, ADR 0741). Before a revocation and
before a rotation the client shows every active device with the time it was added and the
device that added it (its `signer`; for `device_add_recovery`: a kit or recovery login). Only
the confirmed devices stay. *Suspect* devices are the one being removed and every device
revoked by `device_revoke` since the latest `identity_rotate`. The signing device is in the
user's hand and is not suspect, however it joined. By default the list leaves out
- every device whose `device_add` was signed by a suspect device or by a device that is
  itself left out by this list (transitively), and
- every device enrolled by `device_add_recovery` after the first suspect device was added:
  only `IK_sig` signs that entry, and the suspect device holds it.

The signing device always stays. The list of an open rotation is fixed: a client resumes it
for a new choice only if it keeps exactly the confirmed devices **and no device has left the
chain after its `rotation_begin`** (one that did has the keys of that rotation, ADR 0809), and
otherwise begins a new rotation, which replaces the open one (§5.3 rule 5). It
never reports success while a device the user removed holds the new keys. The choice is valid
only while the set of active devices is the one the user saw; otherwise nothing is written and
the client shows the new list.

**“Revoke only”** (`device_revoke` without rotation) stays possible as `08` allows, for
devices that were securely locked; every device the user did not confirm gets its own
`device_revoke`, before the named device, so that an interrupted revocation can be repeated.
Without an answer from the user (scripts) a client rotates. It does **not** stop a revoked device that knows the
URK: with a malicious server it can still read new data, and with the password it ever saw
it can log in with the kit, and if it knows `recovery_auth` (because the user entered the
recovery code on it) it can enrol a helper through the identity login even of an honest
server. The UI says so before it offers “revoke only”, and offers `recovery_revoke` plus a
new recovery code together with it.

**A password envelope nobody here has opened (ADR 0805, 0808).** Every active device can
anchor a password envelope under a password only it knows, with a `pw_envelope_hash` entry or
with a rotation. The envelope hash in the chain does not show that, and the others cannot
check it. So the anchored envelope counts for the account, but **on a device that has a store
it counts only once it was opened there** with a typed password, or made there. Opened
means that its URK opens the anchored key envelope as well (§4.2, ADR 0816): an envelope that
fails this **MUST NOT** replace anything the device has kept. Until then:
- The device MUST keep the password envelope that counted there before, its ASK and what opens
  the current keys with it. That password still unlocks the device, also after a restart and
  without a server, and is proof enough to read, to export, to set the master password again
  and to remove the device that anchored the new envelope. It is not enough for the kit, for a
  recovery code, for the removal of another device, for a rotation that keeps that device, or
  for approving a pairing (§9.1): the new device opens only with the anchored envelope, so
  the client says that the newer password is needed.
- The device MUST name the device that anchored the envelope, and the time.
- After an honest change the old password therefore still opens each device that knew it, until
  the new one was typed there once. At the server and for a new device only the anchored
  envelope counts from the start.

**What no revocation cures (ADR 0801).** An active device can rotate the keys itself. Two such
rotations leave the other devices without a way back into the account:
1. It lists only itself as remaining. Then it is the only active device, and nobody can
   revoke it.
2. It lists the others but anchors a key envelope or deposits grants they cannot open. A
   `device_revoke` is still possible but no cure: that device chose the `k_auth`, ASK and
   `IK_sig` in force and comes back with a kit login.
In both cases the others keep, read and export everything they have. The way out is export, a
new account and import, and the client **MUST** say so. This also holds if the rotation
anchors a foreign password envelope as well: the known password keeps opening the device. A
foreign password envelope alone is cured by a removal with new keys. False old roots in the envelope are not
such a case: they are noticed and left out (§4.3).

---

## 6. Vault as a commit chain

### 6.1 Record
```
Record = [suite, "record", vault_id, item_id, revision, base_revision | null, kind, epoch,
          wrapped_item_key, sealed_body]
RecordKeyAad  = [suite, "record-key",  vault_id, item_id, revision, kind, epoch]
RecordBodyAad = [suite, "record-body", vault_id, item_id, revision, kind, epoch]
wrapped_item_key = aead_seal(VK[epoch], aad = enc(RecordKeyAad),  item_key)
sealed_body      = aead_seal(item_key,  aad = enc(RecordBodyAad), pad(enc(ItemBody)))
```
- The two seals have distinct AAD struct types (ADR 0103/0305).
- `item_key` is fresh for every revision. `VK` wraps only keys; item keys seal only content.
- `kind`: 0 = item, 1 = tombstone. A tombstone's body is `pad("")` (512 bytes).
- `revision ≥ 1` increases by at least 1 with every commit that changes the item;
  `base_revision < revision` names the revision the change was based on (`null` for a new
  item).
- The server sees only vault, item, revision, kind, epoch and padded size.
- Tombstones stay in the state until a client purges them, at the earliest 180 days after
  the commit that created them (commit time). **Re-creation (SCR-03 fix round 2):** if an
  offline change later meets a purged item (the change has a base revision, but the item is
  no longer in the state), the client re-creates the item as a **new item under a fresh
  random `item_id`** with its local content (change wins over the deletion; `revision ≥ 1`,
  `base_revision` null). A purged `item_id` is never written again, so an
  `(item_id, revision)` pair never names two records. Details (SCR-03 fix round 3):
  - An outbox **tombstone** (a local deletion) of a purged item is dropped, not re-created.
  - All outbox changes to one purged `item_id` go to **one** new `item_id`; the client
    keeps the mapping until those changes are committed.
  - Attachments keep their `blob_id`s: the re-created item references the same blobs
    (§6.8: a purge never deletes a blob).
  - **Singletons of the account vault** never get a second copy: the
    `AccountSettingsBody` (one per account vault) and a `ContactBody` (one per
    `account_id`, key 40). Clients never delete a
    singleton (except the second copy below), so a purged singleton and two copies of one
    only follow a faulty author (SCR-03 round 4). An outbox change to such
    an item that was purged is merged (§7.2; three-way if the base is kept, else without
    base) into the item of the same kind and key in the state; only if the state holds
    none is it re-created under a new id. If the state still holds two, clients merge them
    into the one with the smaller `item_id` (bytewise unsigned comparison) and delete the
    other.
  - The server rejects with `BadRequest` a commit with an op whose `item_id` a commit it
    still holds has purged, or whose `(item_id, revision)` names a record it still holds
    (current, superseded or purged) with another hash (§6.7). It checks only what it still
    holds and keeps no state for this beyond its retention.

### 6.2 Commit (signature label `passreach/v1/commit`)
```
Commit = [suite, "commit", vault_id, counter, parent_hash, epoch,
          author_account_id, author_device_id, author_chain_seq,
          ops: [[item_id, revision, H(enc(Record))] …],      # sorted by item_id, unique, ≤ 500
          purged: [item_id …],                                # sorted, unique, disjoint from ops
          state_root, time]
SignedCommit = [#6.24(enc(Commit)), signature by DK_sig of the author]
state_root = H(enc(StateList)),  StateList = all [item_id, revision, H(Record)] of the vault
             after the commit, sorted by item_id
commit_hash = H(embedded bytes of the Commit)
```
- `counter = 0` is the genesis commit with `parent_hash` = 32 zero bytes; otherwise
  `parent_hash` is the `commit_hash` of `counter − 1`.
- `Commit` carries `suite` (0), not a literal 1 (ADR 0103).
- `author_chain_seq` is the author's chain head seq when signing. The two vault genesis
  commits of `POST /v1/accounts` are made when the chain is only the genesis entry: they
  name `author_chain_seq = 0`, the account's `account_id` and the first device of the
  genesis entry as author (validator rule `create-account-genesis`, SCR-03).
- The server assigns nothing: no sequence numbers or times inside the signed part.

### 6.3 Writing (client)
1. A local change creates a new record locally and an outbox entry; it is visible at once.
2. Sync: pull to the server head. If foreign commits touch outbox items, merge each item
   three-way (§7) against the locally kept base revision.
3. Build **one** commit on the head (several in sequence above 500 records) and upload
   records and commit.
4. The server accepts only if `parent_hash` equals its head and `counter = head + 1`
   (compare-and-swap); otherwise `409 HeadMoved` → back to 2. At most 5 attempts with
   jitter, then show “try again later”.

### 6.4 Verifying (client, on every pull)
For each new commit, in order:
1. `parent_hash` and `counter` connect without gap to the local head.
2. The signature is valid; the author device is in the author's verified account chain;
   the author may write (personal vaults: same account; shared vaults: member log, §12).
3. The locally verified chain of the author reaches at least `author_chain_seq` (else load
   the chain first). The device is active at that seq (§5.3 rule 1). After it became
   inactive, its commits are valid only up to the `[counter, commit_hash]` recorded for
   this vault in the `device_revoke` or `rotation_begin` that ended it; **if that entry has
   no head for this vault, no commit of the device is accepted in this vault** from then on.
4. Every delivered record matches its `H(Record)` in `ops`. A `CommitsResponse` carries
   the record of the latest op of every item touched by its commits (unless purged later
   in the page); if one is missing the vault goes to ServerUntrusted (`RecordMissing`).
   Records of earlier ops in the page are checked only by the `state_root` of the commit
   that superseded them.
5. After applying, the locally computed `state_root` matches.
6. Every op of an item that is in the state before the commit has a higher `revision` than
   that item's current one (SCR-03; sub-code `CommitRevision`). An item that is not in the
   state before the commit starts at any revision ≥ 1 (a re-created item has a new
   `item_id`, §6.1).

Failures in 1–6 put the vault into **ServerUntrusted**: take over nothing more, keep the
local state usable, show the error code. **Author errors are not server errors:** if a
record of a validly signed commit does not open or is not a valid `ItemBody`, only that item
is marked “damaged (by device X)”; the previous revision remains usable locally and can be
written back as a new revision; the chain continues.

**A record that does not open (SCR-22, ADR 0802),** in the account vault and the personal
vault:
1. Its epoch is above the epoch the author's account had at `author_chain_seq` (in a snapshot:
   at the verified chain head): the record is **damaged**, for good. No honest device could
   have sealed it, and it stays damaged when the account reaches that epoch later.
2. Otherwise, if the device has no root for that epoch (§4.3), the record **waits**. It is
   shown as not readable, with the device that wrote it. No client repairs, replaces or
   re-encrypts it by itself; it opens once a later envelope brings the root.
3. Any other record that does not open is **damaged**.
What other devices wrote or hold plays no part in this.

### 6.5 New device (snapshot)
A new device loads the head commit and all current records page by page (≤ 500 records per
page, every page signed by the server) and checks the signature, the **author checks of
§6.4 steps 2–3 on the head commit** (author device in the verified chain, active at
`author_chain_seq`, commit within any revoke or rotation cut-off, author allowed to write),
and the `state_root`. It does not
need the earlier chain. The minimum heads come from pairing (§9.1); after an
emergency-kit login the device trusts the server on first use and says so.

### 6.6 Vault kinds
| Kind | Content | Key |
|---|---|---|
| Account vault (exactly one, invisible) | `ContactBody`, `AccountSettingsBody` (equivalent domains, match confirmations, account-wide settings) | `VK[vault, e]` as below |
| Personal vault (one in v1) | items | `VK[vault, e]` as below |
| Shared vault (Phase 4) | items | `VK_shared` per epoch, via `seal_to` to members (§12) |

```
VK[vault, e] = HKDF(ikm = VR[e], info = "passreach/v1/vault-key" ‖ vault_id, L = 32)
```
The epochs of both vaults are the account's epochs (SCR-22, ADR 0800). No vault record holds
a key of either, so no record a device writes can add, exchange or take away one. The two
genesis commits of `POST /v1/accounts` have no records.

Device-specific settings (timeout, theme) are local only.

### 6.7 Server duties and retention
- On accept, the server checks signature, device validity, permission, CAS, record hashes,
  `state_root` (it knows all hashes), limits and quota. **Precisely (SCR-03):** the author
  checks of §6.4 steps 2–3 against its own chain — `author_account_id` is the vault's
  account (personal vaults; shared vaults: member log, §12), the author device is in the chain, `author_chain_seq` is at most the server's
  chain head seq (a commit beyond it is kept aside, §6.9), the device is active at `author_chain_seq`, and a device inactive since
  then writes only up to the cut-off of the entry that ended it (`BadSignature`); the
  author need not be the uploading device (re-uploads, §6.9); and step 6 (an op of an item
  in the current state raises its revision, else `BadRequest`); an op that reuses a purged
  `item_id` or a held `(item_id, revision)` with another hash → `BadRequest` (§6.1, SCR-03
  fix round 3). KDF floors of envelopes
  are part of the closed schema (`KdfParams`), so the server rejects envelopes below them
  (`BadRequest`); the client checks the same floors itself and never relies on the server
  (§4.2, `KdfTooWeak`).
- Records superseded by a newer record of the same item, or purged, are kept at least 90
  days after the server accepted the superseding or purging commit (for base fetches),
  then deleted; current records are never deleted. A base fetch of a record the server
  does not hold — deleted or never stored — is `Gone`, and the client merges without base
  (SCR-03). The 90-day retention of superseded records is a floor; a configured value
  below it is refused at start-up (SCR-03 round 4). Commits without records are kept 400
  days. A client whose known
  head is older than what is retained gets `410 SnapshotRequired` and loads the snapshot as
  in the next rule.
- **Snapshot after `SnapshotRequired` (SCR-03 fix rounds 2 and 3).** A client pages commits
  as usual however long it was offline (also after more than 90 days) and loads a vault's
  snapshot **only** when the server answers `SnapshotRequired`. An honest server never
  needs a snapshot within 90 days: it keeps commits 400 days and every superseded record
  at least 90 days after the commit that superseded it. The client therefore records per
  vault, by its own clock, the time of its **last pull that reached the server head** (a
  commits page that ended at the head it carried, or an empty page at it), and with its
  known head `[k, h]`:
  1. If that pull is **less than 89 days** old (one day of margin for clocks),
     `SnapshotRequired` is a violation: ServerUntrusted (`SnapshotUnexpected`); the client
     loads no snapshot. This sub-code is re-checked at every sync and clears by itself once
     the last pull that reached the head is at least 89 days old; the vault then proceeds
     with item 2. A client clock that runs behind, or ran ahead at the last pull, delays an
     honest snapshot by the error; one that runs ahead lets a server join a fork that much
     earlier (residual risk 18, `spec/threat-model.md` §7). A client without a recorded
     last-pull time treats it as at least 89 days old (SCR-03 round 4).
  2. Otherwise it loads the snapshot and checks it as in §6.5 and its head commit against
     `[k, h]`: the head counter must be **above `k`**. A head equal to `[k, h]` is a
     violation (the server said it no longer holds what follows `k`, yet its head is `k`):
     ServerUntrusted (`SnapshotUnexpected`). Counter `k` with another hash →
     ServerUntrusted (`CommitFork`). A counter below `k` → the ancestor check of §6.9
     (ServerBehind if the hash equals the commit the client holds at that counter, else
     ServerUntrusted).
  3. Whether a head above `k` descends from `[k, h]` cannot be checked without the missing
     commits, so the client accepts it **on trust**. This is not the first-use trust of
     §6.5 — the client has a known head that a fork would contradict — but a residual risk
     (`spec/threat-model.md` §7): a server that has hidden a fork from this client for at
     least 89 days by the client's clock (earlier if that clock runs ahead, item 1) can
     join it to the other branch here.
  4. If the head moves while the client pages the snapshot (`spec/api.md` §1.8), it starts
     again, **at most 5 times in a row** with jitter (as §6.3); then it stops, keeps its
     local state usable, shows "try again later" and tries again at the next sync.

  The outbox is then merged item by item (§7.2) into the snapshot state: **three-way
  against the locally kept base revision** if the client still has it (it keeps the last
  10 revisions per item, below), **else without base**; an outbox change to an item that
  is no longer in the state is a re-creation (§6.1).
- The client keeps the last 10 revisions per item locally (configurable) for history and
  restore; the server guarantees 90 days only. Password history is part of the item.

### 6.8 Attachments — RESERVED (C-12, ADR 0110)
*Reserved, not part of the G0 freeze (SCR-12).* The format below is implemented and tested,
but may still change. Data already stored in it must stay readable: a change ships with a
migration (§1.3).
- Each attachment has its own 32-byte random key, stored in the item's `Attachment`.
- The plaintext stream is `pad(file)` (§3.7) cut into 64 KiB chunks; chunk `i` (from 0) is
  `aead_seal(attachment_key, aad = enc([suite, "attachment-chunk", blob_id, i, final]),
  chunk)`, `final = true` only for the last chunk. The blob is the concatenation of
  `commit ‖ nonce ‖ ct` of all chunks. Each chunk's `ct` is 16 … 65 552 bytes; a receiver
  opens chunks with that bound (SCR-07 item 4).
- The item stores `H(blob)`; the server checks the full SHA-512 at upload completion.
  Blob downloads are not signed by the server; `H(blob)` in the item is the integrity anchor.
- Blob sizes: 584 … 104 989 256 bytes.
- **Blobs and purge (SCR-03 fix round 3; rule for C-12).** A purge never deletes a blob: an
  item re-created under a new id (§6.1) keeps the `blob_id`s of its attachments. The server
  cannot see which items reference a blob, so blob deletion is C-12's client rule, and it
  must keep every blob that a re-created item can still reference: at least 400 days (the
  commit retention, §6.7) after the purge of the last item that referenced it.

### 6.9 Server behind (restore from backup, standby switch)
Clients keep their verified commits (without old records) and chain entries for 400 days.
- If the server head is an **ancestor** of the local head (smaller counter; the hash equals
  the locally stored commit of that counter), the state is **ServerBehind**, not an attack.
  The client re-uploads the missing commits with their current records and the missing
  chain entries in original form; the server accepts them because they are validly signed
  and connect. It uploads the chain entries **first** (the server checks commit authors
  against its chain, §6.7) and then the commits, except before an entry that ends a device
  (below). If the client lacks older records that another device still has, the vault
  waits in **Restoring** until a device supplies them.
- **Chain and envelopes (ADR 0120).** Clients also keep the **current** password envelope,
  key envelope and recovery envelope locally (ciphertext, anchored by their chain hashes).
  If the account chain is behind, the client re-uploads the missing entries with
  `POST /v1/account/restore` (`RestoreUploadRequest`): consecutive entries in original
  form, a `rotation_begin`/`identity_rotate` pair always together, and the envelopes that
  the latest uploaded entries name. The server accepts the upload only if the first entry
  links to its head, all signing rules of §5.3 hold for every entry, and every envelope
  hash matches; otherwise `ChainConflict` or `BadSignature`.
- **A lost entry that ends a device (SCR-20, ADR 0777).** A `device_revoke` or
  `rotation_begin` cuts the ended devices off at its `vault_heads` (§6.4). If the vaults
  went on differently since, putting that entry back would make every client refuse them
  for good. So the server takes it back only if each head it names is a commit of its own
  history and none of the ended devices has a commit after it; otherwise `HeadsStale`,
  and nothing changes. This holds for every caller, in and outside the restore phase: the
  device that has the commits up to a head may never come back. A client **MUST** compare
  its vaults with the server's before it re-uploads chain entries, and upload none if one
  of them forked. If the vaults have only not reached a head yet, the answer is
  `503 Restoring` instead (ADR 0798): the commits up to it can still follow.
- **Commits before such an entry (SCR-20, ADR 0797).** Before it uploads a `device_revoke`
  or `rotation_begin`, a client **MUST** upload the commits up to the `vault_heads` it
  names. If it does not have them all, it does not upload the entry. A commit whose
  `author_chain_seq` is beyond the server's chain head cannot be checked yet. If it follows
  the head of the vault, or the last commit kept for it, the server keeps it aside and
  answers `503 Restoring`. A kept commit is not part of the vault: it is in no answer, and
  the client **MUST NOT** treat it as accepted. When `POST /v1/account/restore` brings the
  entry, the server first adds the kept commits up to its `vault_heads`, each with all
  checks of §6.7 against the chain before that entry; entries and commits take effect
  together or not at all. The server may drop kept commits at any time; the client then
  gets `Restoring`, uploads commits and entries once more, and with a token treats a second
  such answer as a fork. `HeadsStale` is a fork at once.
- **A device only the lost entries know (SCR-20, ADR 0798).** Its `device_add` may be among
  entries that cannot go alone (they need commits first), and without a login it cannot send
  commits. So when the server refuses a `/restore` without a token because commits are
  missing or because a `device_add_recovery` is among the entries, it keeps the valid entries
  up to the first `device_add_recovery` aside, next to the kept commits and as long. The
  client then asks for a nonce with `POST /v1/auth/identity-challenge` and signs it like a
  login (§9.1). If the device is active at the end of the kept entries and the signature
  holds, it gets an `enroll_token`, which lets it have commits kept and upload the entries.
  It gives no session. Each kept entry is signed by a device active at its position, so an
  active device vouches for whoever is let in; the `IK_sig` alone still lets nobody in. The
  server **MUST** drop the kept entries and end these tokens as soon as the account's chain
  changes, so that a device removed meanwhile cannot go on.
- **Authentication of `/restore` (ADR 0122).** The device's own `device_add` may have been
  lost with the backup, so it may be unknown to the restored server and unable to log in.
  `POST /v1/account/restore` therefore needs **no session token** as long as every entry is
  signed by the `DK_sig` of a device active at that position. It is rate-limited per
  (account, source) like `auth/*`. **Exception (SCR-14, ADR 0740):** `device_add_recovery`
  is signed by `IK_sig` alone, which a revoked device keeps (§5.6). An upload that contains
  one needs a session of a device that is active at the server's head, or an `enroll_token`
  from the kit or identity login (§9.2, §4.4), which the accepted upload spends; otherwise
  `Forbidden`. So a client that can log in uploads with its session. A client the server
  does not know (`UnknownDevice`) uploads without a token if no entry is a
  `device_add_recovery`, and otherwise does the kit login **before** the upload (which may
  delete the verifier, below) with the master password of the time of the backup. The upload carries
  **no secrets and no verifiers**. After it, the uploading device is active on the server
  (its `device_add`/`device_add_recovery` is either already there or part of the upload),
  logs in normally, and only then sets the verifiers the restored server lacks with
  `PUT /v1/account/verifiers` (session token): a fresh `k_auth` after asking for the
  master password, and `recovery_auth` only if the user re-enters the recovery code.
  Each names the envelope it belongs to, and the server **MUST** refuse it if it holds
  another one (SCR-23). A client sends one only for the envelope the server holds and only from
  opening that very envelope, also if its own chain has forked: perhaps nobody else is left.
  The server cannot check the value itself. Any active device can store a wrong one, so a
  client **MUST** set it again whenever it shows the emergency kit and after it has removed a
  device without new keys, whatever it remembers of an earlier time (SCR-23, ADR 0836).
  Until then kit login (old verifier) and identity login stay closed: on accepting an
  upload with a `pw_envelope_hash` or `identity_rotate` the server deletes the `k_auth`
  verifier, and with a `recovery_set`, `recovery_revoke` or `identity_rotate` the
  `recovery_auth` verifier (SCR-03, `spec/api.md` §2.6). A restore for an account the
  server does not hold is `NotFound`: a restore never creates an account. Without this step, kit and recovery login stay broken after a restore
  that predates a rotation or a password change.
- If the server head is **not** an ancestor (different hash at equal counter), the state is
  ServerUntrusted.
- **Gap after a snapshot (SCR-03 fix round 3).** After loading a snapshot with head `H`
  over its known head `k` (§6.7), the client holds its own commits up to `k` and the
  snapshot head, but not the commits `k + 1 … H − 1`. If the server later reports a head
  whose counter `c` lies in that gap (`k < c < H`), the client cannot run the ancestor
  check: the vault is **Restoring** — it waits until a device that holds commit `c` and
  the commits after it re-uploads them — never ServerUntrusted on that ground alone. A
  head at or below `k`, or at `H`, is checked as above.
- **Deliberate re-anchoring** (“bring the changes of this device over”, SCR-20, ADR 0776)
  requires the master password of the server's branch and is never automatic. The client
  verifies the server's branch from genesis like a new device, with its own pinned
  `server_id` and the account keys it holds, and merges its own vault state onto it by the
  rules of §7, so that no local change is lost: what differs on both sides becomes a
  conflict. A device whose `device_add` the server lost joins again under its own id and
  keys with the kit login (§9.2). The old branch is replaced in one storage transaction,
  which also stores a new random **branch id**: another process of the same device that
  finds another id than the one it loaded drops its chain and vaults, loads the new ones
  and merges what it had not stored yet onto them. An item that is not
  readable on the server's branch but was on the old one is written again (ADR 0795). The
  vault roots stay as they are: both branches have the same account keys, so the same roots.
  If the server is only behind and the device signed in with the kit after the backup, that
  password is the one **of the time of the backup**; the client **MUST** say so. The lost
  entries then come back, and the newest password stays the valid one.
  It refuses if the account keys of the two branches differ, or if either chain has
  revoked the device itself. It **MUST refuse** a server branch that
  contains a chain entry or a commit signed by a device that the local verified chain has
  revoked or excluded (`device_revoke`, `rotation_begin`), and names that device in the UI
  (ADR 0122): re-anchoring must never re-admit a removed device. It names the devices that
  one let in as well. Removing them again does not lift this refusal; the user removes
  them, rotates the keys (§8) and takes this device's items over by export and import.
- **A device that holds more than the server's chain leaves it (SCR-20, ADR 0777).** If a
  fetched chain ends a device and thereby cuts off commits the client has verified and
  stored, the client keeps its own chain and state, stays readable and exportable, and
  reports ServerUntrusted: `CommitAfterRevoke`, or `DeviceRemoved` if the chain ends the
  device itself (ADR 0799). It cannot re-anchor after its own removal.
- **A device closes after its own removal only with proof (SCR-20, ADR 0796).** The entry
  that ends the device must name exactly the device's own head (same counter and hash) for
  every vault it holds, and no local change may wait. Then the others have everything it
  holds. In every other case it stays readable and exportable, takes nothing over, sends
  nothing and reports `DeviceRemoved`. That also happens to a device that was merely behind,
  so a client **MUST** show it as its removal, not as a fault of the server. A client **MUST NOT** conclude from a higher counter that the server has
  its commits: after a restore the vaults may have gone on without them.
- **Restore phase (SCR-18, SCR-20, ADR 0765, ADR 0775).** After `passreachd restore` every account of the
  server is in the restore phase: it takes only what brings back lost data. Otherwise a
  device that never saw the lost commits could write first, and the devices that hold them
  would find a fork. When the phase begins the server ends every session and enrolment
  token that came with the backup, so that each device logs in again.
  - **What the client does.** After every device login, before it writes anything, the
    client sends `POST /v1/account/reconcile` (`api.md` §2.6) with the chain head and the
    vault heads it has verified itself. The answer `restoring: false` means there is no
    phase (also `NotFound`, from a server without this endpoint). With `restoring: true` it
    pulls, re-uploads as above whatever the server lacks, and sends the request again. It
    keeps its outbox and treats `503 Restoring` as “wait and try again later”, never as
    `ServerUntrusted`. During the phase it repairs no record and calls none damaged
    (SCR-21): a better revision may still come back. An `event: chain` announces the end.
  - **What the server takes.** `POST /v1/account/restore`; commits and vaults of a device
    up to the head this device has stated for that vault, with exactly the stated hash at
    that counter. Every other commit, new vault, new chain entry and new pairing gets
    `503 Restoring`. Reading, logins, verifiers and blobs work as always.
  - **The end: a person confirms (SCR-20).** The phase never ends by itself. A device added
    after the backup, whose `device_add` was lost, is unknown to the server and to every
    device that has not seen it, so nobody but the user can say that no device is missing.
    `ReconcileResponse.phase` names the active devices of the server's chain that are still
    missing (they have not stated their heads, or the server does not hold all of what they
    stated; a revoked device does not count) and the time of the backup. A client **MUST**
    show both to the user, together with all devices the server knows and the question
    whether a device was added after the backup, with the advice to unlock such a device
    first. Only after the user has confirmed it sends `finish_without` with the ids of the
    devices the user has given up. The server ends the phase only if the chain head in the
    same request is its own, it holds everything the calling device has stated, and
    `finish_without` names every other device that is still missing; otherwise the phase
    goes on and the answer names who is missing. The administrator can end it with
    `passreach-admin accounts reopen`. A device given up this way that is gone for good
    should be removed next. A client **MUST** say that a removed device can no longer
    bring its changes over, only export them.
  - **A device that comes too late** finds a fork. It stays readable, takes nothing over and
    offers the re-anchoring below.

---

## 7. Item content and merge

### 7.1 `ItemBody` (open schema)
```
ItemBody = { 1: schema_version, 2: type, 3: name, 4: fields[], 5: uris[], 6: tags[], 7: notes,
             8: favorite, 9: reprompt, 10: created_at, 11: modified_at, 12: trashed_at|null,
             13: archived, 14: password_history[≤20], 15: attachments[], 16: sigil_override|null,
             17: app_links[], 18: passkeys[], 99: conflicts[], * unknown keys preserved }
Field = { 1: field_id (8 random bytes), 2: kind, 3: label, 4: value, 5: sensitive, 6: section|null }
Uri   = { 1: uri, 2: match }    match ∈ host (default) | domain | exact | prefix | regex | never
```
- **`linked` with a bad value:** a `linked` field whose value is not an 8-byte `field_id`
  of the same item does not make the body invalid; it is preserved unchanged and shown as
  a broken link (data preservation, §2.2).
- **Defaults: writers omit them (ADR 0528 item 6, SCR-08).** An optional known key whose
  value equals its documented default is omitted by every writer: `ItemBody` keys 4, 5, 6,
  14, 15, 17, 18 and 99 when the list is empty, 7 (`notes`) when empty, 8, 9 and 13 when
  `false`, 12 and 16 when `null`; `Field` key 6 when `null`; `Uri` key 2 when the mode is
  `host`. Readers accept an explicit default and treat an absent key and its default as
  the same value: merge (§7.2) compares values, so writing or dropping an explicit
  default is never a change and never a conflict. A body that is not rewritten keeps its
  bytes; a writer that encodes a new revision applies this rule to the known keys (no
  information is lost) and preserves unknown keys byte for byte (§2.2).
- `kind` ∈ text, secret, username, password, totp, url, email, phone, date, month_year,
  boolean, multiline, card_number, cvv, iban, ssh_private, ssh_public, pin, linked
  (value = target `field_id`); unknown kinds are preserved and shown as text. Unknown match
  modes never match.
- `field_id`s are unique within an item.
- **Types are templates** (login, card, identity, note, SSH key, Wi-Fi, software licence,
  bank account, ID document, API access, custom) that suggest fields; data is always
  `fields[]`. New types need no protocol change.
- Other elements: `PasswordHistoryEntry`, `Attachment`, `SigilOverride`, `AppLink
  {package, cert_sha256, verified_by: assetlinks|user}`, `Passkey` (key 7: the 32-byte P-256
  scalar for ES256, the 32-byte seed for EdDSA),
  `Conflict {ref, value, device_id, time}`.
- **A second passkey warns before it replaces the first (owner decision 2026-12-22,
  SCR-12).** Two passkeys are for the same account if key 2 (`rp_id`) and key 3
  (`user_handle`) are equal; an item holds at most one of them, so storing the second
  removes the first. Before a client does that, it MUST say that a passkey for this website
  and account exists and will be replaced, and get the user's confirmation. If the user
  declines, nothing is stored and the old passkey stays. A passkey for the same website but
  another `user_handle` replaces nothing and needs no warning: both are kept. The rule
  concerns clients only; the format does not change.

### 7.2 Merge per item (base B, local L, remote R)
| Key | Rule |
|---|---|
| `name`, `notes`, `type`, `favorite`, `reprompt`, `archived`, `sigil_override` | Only one side changed → take it; both equal → take it; both differ → R wins, the L value goes to `conflicts[]` |
| `created_at` | minimum |
| `modified_at` | maximum (never a conflict) |
| `trashed_at` | Delete vs content change: change wins, value becomes `null`, with a notice; otherwise like a scalar without conflict entry (R wins) |
| `fields[]` | By `field_id`: new on one side → take; deleted on one side and unchanged on the other → delete; deleted vs changed → changed stays; both changed → per sub-value like a scalar. A losing `password` value also goes to `password_history`. Order: that of R, new L fields appended |
| `tags`, `uris`, `app_links` | Sets (key: value, `uri`, `package+cert`): union of additions; a deletion applies if the other side did not change the element |
| `password_history` | Union by `(H(value), time)`, at most the 20 newest |
| `attachments` | Set by attachment id; a deletion applies unless the other side added it anew |
| `passkeys` | Set by credential id. The signature counter is always 0 and never incremented |
| `conflicts[]` (key 99) | Union by `(ref, H(value))`; the user resolves them |
| unknown keys | Raw CBOR values treated as scalars |
| no base (the base revision is neither kept locally nor returned by the server: `Gone`) | B = empty: everything counts as added on both sides, i.e. union and conflict entries |

Properties that property tests must establish: convergence (equal `state_root` on all
devices after full sync); no concurrently written value is lost (it ends up in the item,
in `conflicts[]` or in password history); idempotence and commutativity; unknown keys
survive.

---

## 8. Key rotation

### 8.1 Flow (resumable)
1. `PUT /v1/account/rekey`, **one atomic step** (ADR 0118): the `rotation_begin` entry
   (new epoch, remaining devices, current vault heads; every device not listed is revoked
   from here on, §5.3), directly followed by the `identity_rotate` entry, the new password
   envelope (new URK and **new ASK**), the new key envelope (new identity keys, containing
   the new ASK), the new `k_auth`, and one grant per remaining device except the signer
   (§8.2). The server appends both entries together or nothing, so no rotation can be left
   half-open with all listed devices lost.
   The new key envelope carries the roots of all earlier epochs, the `identity_rotate` entry
   the commitment to the new one (§4.3).
2. In both vaults, in any order: all items re-encrypted under the key of the new epoch, with
   new item keys, as their next revision, in commits of at most 500 records. Records of
   several epochs may coexist at any time; clients keep the roots of all epochs.
3. Chain entry `rotation_end`, once one full pass of step 2 was accepted. Devices may be added
   between steps 1 and 3, by pairing as well: the new device gets the current URK and with the
   envelope every older root.
Other devices fetch their grant on next sync. If the flow stops, any unlocked device of the
account resumes it: the state is in the chain, and there is no key left to make.

**During and after a rotation (SCR-22, ADR 0802, ADR 0803).**
- A client that knows an `identity_rotate` with a newer epoch seals nothing new under an older
  vault key; its changes wait until it has the new URK.
- `rotation_end` waits for no particular record. A record that arrives later under an older
  key stays readable for every device, and any device re-encrypts it at a later sync. The
  same goes for the last readable revision of a damaged item, also if the damaged record
  claims an epoch its author's account did not have (§6.4 no. 1).
- An item whose revision cannot grow any more stays under its old key; the client names it to
  the user and goes on with all others.
- A record that waits for a root (§6.4) is not re-encrypted.
- Roots are never deleted, also not after `rotation_end`.
- An item that does not open is shown as such, never left out, also in a search.
- A device that has neither the URK nor a usable grant of the newest epoch takes over no
  record it has no key for, and reports that it cannot follow (state `GrantRejected`). It
  still verifies the commits up to the server's head and may name that head in `vault_heads`.
- A client stores the chain that contains an `identity_rotate`, its own grant for it and the
  new roots in **one** storage transaction, so that a server that later loses the grant cannot
  lock the device out. A client that has neither the keys nor its grant for a rotation does
  not re-upload it (§6.9).

**Write-ahead and idempotent retry (ADR 0121).** Before sending `PUT /v1/account/rekey` the
client durably stores `URK_new`, `ASK_new`, the new identity keys and the exact request
bytes as `RekeyPending` in a `LocalSealed` with purpose `rekey-pending`, sealed under
`HKDF(ikm = OLD URK, info = "passreach/v1/rekey-pending", L = 32)` so that a device
restarting after a crash opens it with the keys it unlocks with, and keeps the old keys
too. After a crash it loads the chain: if the `identity_rotate` with the hash of its
pending entry is there, the rekey was applied and it continues with step 2; otherwise it
re-sends the identical request, or begins a new rotation with a record of its own if the user
asks for one. **Replay rule:** the server compares the **whole** request
byte for byte with the applied one, including `k_auth` and the grants; identical → `200 {}`
and no state change; any difference → `ChainConflict`, also no state change. The old ASK and the pending record are discarded only after
the user has confirmed that the **new kit is printed**; until then the device can still
unlock with either generation. The UI flow comes from R-02. This matters most when the
signer is the only remaining device: without the write-ahead record a crash after the
server applied the request would lose the only copy of the new keys. **One record per request
(SCR-22, ADR 0803):** a record is never overwritten, because a request that seemed lost may
still arrive; a client that looks for its keys tries all of them. **Lifetime:** a record is
deleted only when the verified chain shows that its rotation is finished (`rotation_end` after
the kit confirmation, or a later epoch), or that its request can no longer be accepted because
another entry follows the one it links to; and only when the device holds the keys of the
chain's current epoch. If it still exists 7 days
after `identity_rotate`, the client reminds the user at every unlock until the rotation is
finished.

**A new ASK is mandatory on every rotation** (ADR 0113), and the rotating client checks
`ASK_new ≠ ASK_old`. Reason: a server could serve an emergency-kit device a chain prefix that
ends before `identity_rotate`; with an unchanged ASK the old envelopes would still open and
new data would be written under keys the revoked device knows. With a new ASK, the new kit
opens only envelopes anchored after `identity_rotate`. The UI requires printing the new kit
and tells the user to destroy the old one. A rotation also invalidates the recovery code
(§4.4).

### 8.2 Rotation grant (ADR 0303, ADR 0111)
```
RekeyGrant = [suite, "rekey-grant", account_id, epoch, urk, ask]
grant      = seal_to(DK_kem_pub of the device, info = enc(SealInfo[suite, "seal-info",
             "passreach/v1/seal/rekey", H(DK_kem_pub), account_id, epoch]), enc(RekeyGrant))
```
`DK_kem_pub` is taken from the verified chain. Because `seal_to` is unauthenticated, a
device MUST accept a grant only if:
1. the `identity_rotate` entry for `epoch` is in its verified chain (signed by a valid
   `DK_sig` and by the old and new `IK_sig`), **`epoch` is the epoch of the latest
   `identity_rotate` of that chain, and it is higher than the device's current account
   epoch** (replay protection);
2. `urk` opens the key envelope whose hash that entry carries;
3. `ask` equals the ASK inside that key envelope, and `account_id` matches; and
4. the vault root derived from `urk` matches the commitment in that entry (§4.3, SCR-22):
   otherwise nobody could read what this device writes.

The device fetches the grant with `GET /v1/account/grants` and the new key envelope (and
password envelope) with `GET /v1/account/bootstrap?account_id=…`; both are checked against
the chain, so the unauthenticated bootstrap endpoint is sufficient.
Otherwise the grant is discarded and the event is shown. (Alternative rejected: an extra
`DK_sig` signature over each grant; the chain already authenticates the envelope.)

---

## 9. Devices, pairing, emergency kit

### 9.1 Pairing (the existing device starts)
1. **Existing, unlocked device:** creates the pairing secret `ps` (20 random bytes; never
   sent to the server) and shows the pairing link (§9.3) as text and QR. It creates the
   mailbox `pairing_id = H("passreach/v1/pairing-id" ‖ 0x00 ‖ ps)[0..16]` with
   `POST /v1/pairing` (10 minutes, single use) and waits.
2. **New device:** pins server and Genesis hash from the link, creates `DK_sig`/`DK_kem`
   and a `device_id`, and puts `PairingHello {device_id, dk_sig_pub, dk_kem_pub, name,
   platform, mac}` into the mailbox, with
   `mac = HMAC-SHA-512(key = HKDF(ikm = ps, info = "passreach/v1/pairing/mac", L = 64),
   enc(PairingMacInput))`.
3. **Existing device** checks the MAC in constant time. Both devices show the safety
   number: 6 words from `H("passreach/v1/sas" ‖ 0x00 ‖ enc(SasInput))`,
   `SasInput = [suite, "sas", ps, dk_sig_pub, dk_kem_pub, genesis_hash, account_id]`. The
   user confirms on **both** devices, and both confirmations take effect (ADR 0124, SCR-08):
   - **New device:** after the user's decision it deposits
     `PairingConfirm {1: accept, 2: mac}` with `PUT /v1/pairing/{id}/confirm`, where
     `mac = HMAC-SHA-512(key = HKDF(ikm = ps, info = "passreach/v1/pairing/mac", L = 64),
     enc(PairingConfirmMacInput [suite, "pairing-confirm", pairing_id, hello_mac, accept]))`
     and `hello_mac` is the `mac` of the hello it deposited. `accept = false` rejects. A new
     device whose own hello was refused (`AlreadySet`: someone else used the link first)
     tells the user to cancel on the existing device and deposits nothing. The same holds
     when its own `PUT /v1/pairing/{id}/confirm` gets `AlreadySet` (someone holding `ps`
     stored a different decision first; an identical repeat is accepted): it aborts, waits for no hand-over, and tells the user to
     cancel on the existing device. It never assumes that the stored decision is its own.
   - **Existing device:** the approval needs the master password (§9.4). After it, the
     device **waits** for the new device's decision (polling `GET /v1/pairing/{id}`) and
     verifies its MAC in constant time against the hello it confirmed. Only
     `accept = true` with a valid MAC leads to the hand-over; `accept = false`, a MAC that
     does not verify, or the mailbox's expiry abort the pairing, and nothing is handed
     over. So a "no" on the new device can never come after the keys have left.
   **Words (SCR-16, ADR 0744):** the first 66 bits of the hash, most significant bit first,
   are six 11-bit numbers `n₁ … n₆`; word `i` is line `nᵢ + 1` of `spec/sas-words.txt`
   (2048 words). They are shown in this order, separated by spaces, and are the same in
   every language of the user interface. Vectors: `text/SafetyNumber`.
   **Limit, stated honestly:** whoever holds `ps` can also compute a confirmation, so the
   decision protects against a mistaken or tricked approval on the existing device only
   when the honest new device's hello is the one in the mailbox (the mailbox takes one
   hello). If an attacker with the link deposits first, the honest device sees
   `AlreadySet`; the user must then cancel on the existing device. The existing device's
   comparison of the safety number remains the decisive check.
4. **Hand-over** (only after step 3 on both devices):
   ```
   (ss, kem_ct) = Encaps(dk_kem_pub)                                  # §3.5
   k            = HKDF(ikm = ss ‖ ps, info = "passreach/v1/seal/pairing", L = 32)
   sealed       = aead_seal(k, aad = enc(PairingTranscript), enc(PairingPayload))
   PairingTranscript = [suite, "pairing-transcript", account_id, genesis_hash, pairing_id,
                        new device_id, dk_sig_pub, dk_kem_pub, name, platform, mac,
                        existing device_id, kem_ct]
   PairingPayload    = [suite, "pairing-payload", account_id, URK, ASK, chain_head,
                        vault_heads {vault_id: [counter, commit_hash]}, existing device_id]
   ```
   uploaded as `PairingHandover {existing device_id, kem_ct, sealed}`. Only a holder of
   `ps` **and** `DK_kem_priv` can open it; only a holder of `ps` can make a package the
   new device accepts. The transcript is the AAD itself (ADR 0103).
5. The existing device writes `device_add`. The new device verifies the chain from the
   Genesis hash in the link, finds itself in it, and requires chain and vault heads at
   least as new as in the payload: for every vault in `vault_heads` it holds the vault, its
   head counter is not lower, and its commit at that counter, if it knows it, has the same
   hash. It stores the account only after these checks (ADR 0742). The URK of the payload
   belongs to the epoch the chain had at `payload.chain_head`; the new device checks its root
   against the commitment of that epoch (§4.3). If a rotation has landed since, that URK does
   not open the newest envelope, and the device takes its grant (§8.2).
The link is a secret for 10 minutes; the UI says so and hides it after copying.

### 9.2 Emergency-kit login (no other device)
1. The device reads from the kit: server URLs, server fingerprint, `account_id`, Genesis
   hash, ASK.
2. `GET /v1/account/bootstrap` (no authentication, rate-limited) returns chain, password
   envelope and key envelope. The device verifies the chain from the Genesis hash and the
   envelope hashes (§4.2), runs Argon2id, opens both envelopes.
3. `POST /v1/auth/emergency-kit {account_id, k_auth}` → `enroll_token` (5 minutes),
   allowing exactly one `POST /v1/account/chain` with `device_add_recovery` signed by the
   **current** `IK_sig` (§5.3). The server compares `HMAC-SHA-512(pepper, k_auth)` with the
   stored verifier in constant time. An unknown `account_id` gives the same
   `BadCredentials` after the same work as a wrong `k_auth` (no account oracle).
4. Then normal device login and snapshot. The UI says that the vault state of the server
   is taken over without comparison.
Step 2 data is worthless without the ASK (256 bits), so it may be fetched without login.

**Rollback limit:** a kit-only device has no local state, so it cannot detect a chain
prefix that ends before a newer entry. Because every rotation changes the ASK (§8.1), a
current kit only opens envelopes anchored after the latest `identity_rotate`; an old kit
must be destroyed. Within one ASK generation a server can still withhold newer entries
(residual risk 8 in `spec/threat-model.md`).

### 9.3 Text formats (ADR 0104)
- Base32: RFC 4648 alphabet, upper case, unpadded, canonical (unused trailing bits zero).
- Server URLs: 1–8 values `https://host[:port]`, no path, query or user info, joined with
  `,`, canonically percent-encoded.
- Pairing link: `passreach:pair?u=<urls>&f=<server_id>&a=<account_id>&g=<genesis_hash>&s=<ps>`.
- Invitation link: `passreach:invite?u=<urls>&f=<server_id>&t=<invite_token (32 B)>`.
- Kit link (QR in the kit): `passreach:kit?u=<urls>&f=<server_id>&a=<account_id>&g=<genesis_hash>&k=<ASK, 52 chars>`.
- Recovery code text: `RC-` and 13 groups of 4 (§4.4, SCR-11).
- ASK text: 256 bits ‖ 4 check bits `H("passreach/v1/kit-check" ‖ 0x00 ‖ ASK)[0] >> 4`,
  52 Base32 characters, printed as 13 groups of 4 separated by `-`.
- Parameters appear exactly in the order shown.
- Emergency kit (`08` §11): printable HTML page with server addresses, fingerprint,
  account id, ASK (QR and text), Genesis hash, lines for the handwritten master password,
  short instructions. Never saved automatically; the user confirms “printed/stored safely”.

### 9.4 Proof for actions that hand out lasting access (ADR 0126, SCR-08)
A PIN or a passkey unlock guards access at the running device only (§11.2, §11.3). The
following actions hand out the account's keys, G3 secrets of `docs/02`, or a lasting unlock,
and therefore require the **master password** in the same user action, checked before
anything leaves the device; a PIN or passkey proof is refused before it is checked (so the
refusal counts toward neither the PIN slot nor the password pause):
- approving a pairing (§9.1 step 3; stricter than `08` §7.1 before SCR-08, which asked only
  for an unlocked device; rejecting needs no proof);
- setting or changing a PIN (§11.2) and registering a platform key or passkey for unlock
  (§11.3); removing either needs no proof, it only takes access away;
- showing or exporting the emergency kit (it contains the ASK); creating or removing a
  recovery code; key rotation; revoking a device.
A wrong master password given as such a proof counts toward the same pause as a wrong
unlock. **Showing the kit is logged:** every time the client shows, prints or exports the
emergency kit, it writes an entry `EmergencyKitShown` to the user's security log, like
the entries for revealing a secret or opening an attachment (`docs/04` §3.1 "explicit,
audited"; the kit is the most valuable secret a device can show).

---

## 10. Sessions

### 10.1 Device login (signature label `passreach/v1/auth`)
- `POST /v1/auth/challenge {device_id}` → `{nonce (32 B)}`, valid 60 s, single use.
- `POST /v1/auth/device {device_id, nonce, sig}` with `sig` over
  `AuthSigInput = [suite, "auth", server_id, device_id, nonce]`; no time in the signed part.
  Response `{token (32 B), expires_in = 900}`.
- Header `Authorization: PassReach <base64url(token)>`. The server stores only `H(token)`.
- A revoked or excluded device gets `DeviceRevoked`; its sessions end at once.
- An unknown, used or expired (older than 60 s) nonce gives `ChallengeExpired`; the client
  requests a new challenge.

### 10.2 Signed responses (signature label `passreach/v1/server-response`, ADR 0106)
- The client sends `PassReach-Nonce: <base64url(16 random bytes)>` with every request,
  fresh from the CSPRNG and never all zero. A missing or invalid nonce (also the zero one)
  gets `400 BadRequest`, signed with 16 zero bytes in place of the nonce; such a response
  never verifies for a client (SCR-03, `spec/api.md` §1.7). Requests that no conforming
  client sends and that `ServerResponseSigInput` cannot describe (method other than
  `GET`/`POST`/`PUT`/`DELETE`, target over 2048 bytes, body over the 9 MiB ceiling) get an
  unsigned status and the connection is closed.
- The server signs `ServerResponseSigInput = [suite, "server-response", method, target,
  H(request body), status, H(response body), nonce]` with `SRV_sig` and returns
  `PassReach-Server-Sig: <base64url(signature)>`. `target` is path and query exactly as
  sent; an empty body hashes as `H("")`.
- Signed: every response including errors and `GET /v1/server`. Not signed: blob downloads
  (`200`/`206` only; their errors are signed; protected by AEAD and `H(blob)` in the item) and the `200` event stream of
  `GET /v1/events` (hints only); every error of `GET /v1/events` is a signed `ErrorBody`
  (SCR-03 fix round 1). Snapshot
  pages are signed individually.
- The client verifies against the pinned `SRV_sig_pub` (pinned via `server_id` from the
  invitation, pairing link or kit). On failure it discards the response:
  **ServerIdentityMismatch**.
- **Cost:** a signature costs the server about 2–4 ms (ADR 0302 measurements). The rate
  limits (§10.3) do not bound this load, because every `429` is signed as well; only a
  global signing budget does (SCR-03 fix round 3). Servers SHOULD cap the rate of signed
  responses. The budget covers every response signed before a token has authenticated:
  every request to an unauthenticated endpoint, and every request to a Token or Enroll
  endpoint answered at `spec/api.md` §1.7 steps 2–4. Above it the server answers
  unauthenticated endpoints with an unsigned `503` and closes the connection of every
  other such request without an answer (`spec/api.md` §1.3; SCR-03 round 4). While the cap is reached every login gets `503`
  (residual risk, `spec/threat-model.md` §7, G5).
- **Unsigned 503 rule:** a client accepts an unsigned response **only** if its status is
  `503` **and** the request went to an unauthenticated endpoint (no `Authorization`
  header). It acts on nothing in it — not the body, not `Retry-After` beyond its own
  back-off cap — and only retries later. Any other unsigned or badly signed response is
  `ServerIdentityMismatch`.
- **Limit:** the session token is not bound to the TLS channel. Whoever breaks TLS with a
  valid certificate can read a token and fetch ciphertext or replay validly signed commits
  of the victim, but cannot decrypt or forge anything.

### 10.3 Rate limits
Defaults (configurable): unauthenticated 30/min per source, except the unauthenticated
`auth/*` endpoints and `POST /v1/account/restore`, which are limited **only** per
**(device or account, source)** pair, 10/min with exponential lock-out up to 15 min, so
that sharing a source (subnet router, same host, reverse proxy) alone does not let anyone
lock a device out — whoever shares it and knows the `device_id` or `account_id` (the chain
is readable through bootstrap) can (residual risk, `spec/threat-model.md` §7); the
limiter state is bounded and eviction never resets a lock-out; authenticated 600/min per
device; `POST /v1/pairing` 10/hour per device (ADR 0115). A request whose token fails
authentication counts toward a separate per-source failure bucket (30/min); while a
source is over it, only such requests get `429` instead of `401`; a request with a valid
token is never refused by a per-source limit. A client that gets `429` on a Token
endpoint while it is below its own per-device limit discards its session token and
authenticates again (`auth/challenge`, `auth/device`; limited only per pair) before it
retries, at most once per episode: if the request with the fresh token gets `429` again,
the client waits `Retry-After` with back-off and does not re-authenticate again until a
Token request has succeeded; the same back-off applies after transport failures (SCR-03
fix rounds 2 to 4, `spec/api.md` §1.6). The source is the peer address; behind a trusted proxy on
loopback, such as `tailscale serve`, it is read from the last entry of `X-Forwarded-For`
(SCR-13), otherwise that header is ignored.

---

## 11. Local storage and unlock (F-03g, ADR 0310)
**Decided by the owner on 2026-12-22 (SCR-12): in this version only the master password
unlocks.** No client offers PIN unlock (§11.2) or passkey (PRF) unlock (§11.3).

### 11.1 Device keys and local index
- Local stores are keyed by `account_id` (multi-account later without migration). Tables:
  `meta`, `records`, `commits`, `outbox`, `bases`, `blobs`.
- Device private keys are stored as
  `LocalSealed [suite, "local-sealed", account_id, "device-keys", aead_seal(K, aad =
  enc(LocalSealedHeader), enc(DeviceKeys))]` with
  `K = HKDF(ikm = URK, info = "passreach/v1/device-keys", L = 32)`. The ASK is stored
  separately (§4.5).
- The search index is built in memory on unlock and not persisted. Only if the 300 ms
  target for 10 000 items is missed is it persisted (plaintext ≤ 64 MiB; larger indexes
  are rebuilt instead) as `LocalSealed` with purpose `local-index` and `K = HKDF(ikm = URK, info = "passreach/v1/local-index", L = 32)`.

### 11.2 PIN slot (extension) — SCR-06, applied by SCR-08
**Not offered in this version (owner decision, SCR-12).** The
extension does **not** offer PIN unlock: a memory image of a device that is locked with a
PIN slot allows offline guessing (below), and no browser extension has hardware-limited
PIN attempts, so the extension PIN would be a deviation from goal Z8 (`docs/02`; SCR-06
open point 2). Unlock in the extension is then by master password only. **If a later version
offers it**, the PIN is **at least 8 digits or a passphrase of at least 4 words**; the
earlier "6 digits or one word" is not allowed (one word from a 10⁵-word list is weaker
than 6 digits). The format below is fixed, so that a later version needs no new one.
```
PinSlot   = [suite, "pin-slot", account_id, kdf, salt, holder, pepper_id, failures, sealed_urk]
holder    = 0 (none: Firefox, Chrome keepalive fallback) / 1 (Chrome offscreen document)
pepper_id = bstr (16) if holder = 1, else null
pepper    = 32 random bytes, created in and never leaving the holder (holder = 1 only)
K_pin     = HKDF(ikm = Argon2id(UTF-8(NFKC(PIN)), salt, kdf),
                 salt = pepper if holder = 1, else empty,
                 info = "passreach/v1/pin-unlock", L = 32)
sealed_urk = aead_seal(K_pin, aad = enc(PinSlotHeader), URK)
             # header = slot without failures and sealed_urk
```
Because the header is the associated data, a rewritten `holder`, `pepper_id`, `salt` or
`kdf` makes the right PIN fail like a wrong one, so no behaviour is chosen by a field the
decryption did not authenticate.

`kdf` is Argon2id with m = 64 MiB, t ≥ 3, p = 1. Setting or changing a PIN needs the
master password (§9.4). The slot lives **only** in `storage.session` (memory of the browser
process; never on disk). With `holder = 1` the HKDF step runs inside the holder: the core
sends the Argon2id output and receives `K_pin`; the holder counts derivations not
confirmed as successful and wipes the pepper after 5.

`failures` is written and awaited **before** each attempt; the attempt that reaches 5
deletes the slot (and wipes the pepper). Only one PIN attempt may be in flight per
background; a second one is rejected, not queued. `failures` is not integrity-protected:
any extension page can rewrite `storage.session` (§11.5).

Valid until browser restart, extension update, a full lock, "forget PIN", or 5 failures;
an idle, sleep or system lock keeps it. It protects against access at the running browser.
It does not protect against reading the memory of the running, unlocked device (non-goal
N1), against script in an extension page, or against a memory image of the device while
the vault is locked with a PIN slot (for example a screen-locked machine; attacker A7,
goal Z8): the image holds the slot and, in Chrome, also the pepper, which stays in the
offscreen document's memory after an idle lock. Without a pepper (Firefox, the Chrome
fallback), or with the pepper taken from such an image, a copy of the slot can be guessed
offline at Argon2id cost: at 0.1–0.2 s per Argon2id(64 MiB, t = 3) evaluation on one core,
8 digits take 115–230 core-days for the whole space, a 4-word passphrase from a 7 776-word
list (3.7 × 10¹⁵ guesses) is out of reach; a rented cluster divides the times by its core
count.

### 11.3 Passkey PRF slot — RESERVED (ADR 0109)
*Reserved, not part of the G0 freeze (SCR-12).* No client writes or reads this slot.
```
PrfSlot = [suite, "prf-slot", account_id, rp_id, credential_id, prf_input (32), sealed_urk]
K_prf   = HKDF(ikm = PRF output for eval.first = prf_input, info = "passreach/v1/prf-unlock", L = 32)
sealed_urk = aead_seal(K_prf, aad = enc(PrfSlotHeader), URK)
```
`rp_id` is the server host name. Stored in `storage.local` until the passkey is removed;
every 14 days the master password is required additionally (local policy).

### 11.4 Lock (SCR-06)
Automatic lock after idle (**default 15 min**, user setting), on system lock (where the
platform reports it), on sleep/resume, and at browser start.
- **Idle.** The extension passes the lock time to `idle.setDetectionInterval` and also
  polls `idle.queryState(lock time)` on every guard tick, because an idle event can be
  missed. The API's minimum is 15 s in both browsers; the lock time is the setting, the
  20 s guard tick only the detection granularity.
- **Sleep/resume.** A guard tick runs every 20 s while the vault is unlocked (Firefox: the
  keepalive tick; Chrome: a timer in the worker without API calls, and one in the
  offscreen holder). The vault locks if the gap since the previous tick exceeds
  3 × 20 s = 60 s on the wall clock or the monotonic clock, or if the two clocks diverge by
  more than 10 s (a wall-clock jump also locks, which is the safe direction). The same
  check runs before every message that uses the key, together with "now − last activity >
  lock time". In Chrome the holder wipes its share on such a gap, so the next restore fails
  closed.
- **Lock events that start the background.** An idle or system-lock event is often the
  event that starts a stopped background. The background applies such an event only after
  its restore has finished and serves no message before a pending event is applied, so a
  restore never outlives the lock it was woken for.
- **Firefox: no screen-lock signal.** Firefox's `idle` API never reports `locked`; between
  screen lock and the idle threshold the vault stays unlocked. Accepted by the owner; the
  Firefox settings text names it.
- An idle, sleep or system lock keeps the PIN slot; browser start, update, "forget PIN" and
  5 PIN failures remove it.

### 11.5 Session key holding in the extension (SCR-06, ADR 0310)
The URK lives in the core's (WASM) memory in the background. Both backgrounds stop after
30 s without events.
- **Chrome (service worker).** At every unlock: `B = random(32)`, `hold_id = random(16)`,
  `A = URK ⊕ B`, `check = HKDF(ikm = URK, info = "passreach/v1/hold-check", L = 32)`.
  `A ‖ hold_id ‖ check` (and the offscreen document's id) go to `storage.session`;
  `B ‖ hold_id` go to the offscreen document's memory, over a `Client.postMessage` +
  `MessagePort` channel only. The worker accepts a holder only if it is the single
  top-level window client with the offscreen URL and `runtime.getContexts` lists exactly
  one `OFFSCREEN_DOCUMENT`; anything else fails closed. A restore is accepted only with
  matching `hold_id`, offscreen document id and `check` (constant-time); a missing document
  id counts as a mismatch; otherwise A and B are deleted and the vault is locked. Store
  fallback: the Firefox design.
- **Firefox (event page).** The URK exists only in the event page's memory; while the vault
  is unlocked the background makes one extension API call every 20 s (keepalive), stopped
  by every lock. If the page dies anyway, the vault is locked.
- **Nothing key-related is written to the profile** by this design in either browser. Not
  covered: OS swap and hibernation files and crash dumps; in Firefox the extension process
  holds the whole URK while unlocked, in Chrome each of two processes holds one share.
- **Script in an extension page** is outside this protection: it shares the origin, can
  read and write `storage.session` (share A, the PIN slot and its counter), reaches the
  event page (Firefox) and the offscreen document (Chrome) as same-origin windows, and can
  read the PIN as the user types it. Hardening the holder or background realm does not
  help (such script can make a fresh holder or background start and change its realm
  before any PassReach code runs there). Extension pages therefore never run
  page-influenced script (E-01).

---

### 11.6 Encrypted export PRX1 (SCR-09, ADR 0685)
An export file is never sent to the server. `ExportFile [suite, "export", kdf, salt,
aead_seal(K_export, aad = enc(ExportHeader), payload)]` with
`ExportHeader = [suite, "export", kdf, salt]` (`spec/cddl/50-local.cddl`), `kdf` a
`KdfParams` (default m = 256 MiB, t = 3, p = 1; the schema bounds are checked before
Argon2id runs), `salt` 32 random bytes, and
`K_export = HKDF(ikm = Argon2id(UTF-8(NFKC(export password)), salt, kdf), salt = "",
info = "passreach/v1/export" ‖ enc(ExportHeader), L = 32)`. The payload is UTF-8 JSON
`{"format": "passreach-export", "version": 1, "items": [...]}` padded with spaces
(0x20) to a multiple of 4096 bytes; it holds secret values in clear and exists only
inside the seal. Wrong password and every change to the file are one error.

### 11.7 Server-local seals (SCR-12, SCR-13, ADR 0694, 0736, 0739)
`passreachd` seals files of its own; none is ever sent to a client.

A **backup** consists of chunks, each sealed with the AAD `ServerBackupChunkHeader =
[suite, "server-backup", server_id, backup_id, index, final]`, so that chunks cannot be
moved, left out, mixed between backups or cut off at the end.

Everything else has the AAD `ServerSealHeader = [suite, "local-sealed", scope (32),
purpose]`:
| `purpose` | `scope` | Content |
|---|---|---|
| `server-seed` | `H("passreachd/server-seed")` | the wrapped seed of the server's signing key |
| `device-keys` | the same | a seed wrapped before SCR-13; only opened, then sealed again |
| `server-backup` | the `server_id` | a backup of version 1 (one seal); only opened |

The struct type is shared with `LocalSealedHeader` (§11.1). The two never coincide: the
third element is 32 bytes here and a 16-byte `account_id` there. The keys are random
32-byte keys used for nothing else.

## 12. Sharing — RESERVED (Phase 4: SH-01, SH-02, SH-03)
*Reserved, not part of the G0 freeze (SCR-12).*
Shapes are reserved so that labels and struct types are stable; they are finalised by a
spec change request before Phase 4.
- **Contacts:** `ContactCard [suite, "contact-card", account_id, genesis_hash, ik_sig_pub,
  ik_kem_pub, chain_seq, display_name]`, signed with the owner's `IK_sig`, label
  `passreach/v1/contact-card`. Pinned as `ContactBody` in the account vault after a QR or
  safety-number comparison. Identity changes (`identity_rotate`) must be confirmed.
- **Member log:** `MemberLogEntry [suite, "member", vault_id, seq, prev_hash, type, payload,
  time, signer_account_id]`, types `member_add`, `member_remove`, `role_change`, signed by an
  admin member's `IK_sig`, label `passreach/v1/member-log`; hash links as in §2.6.
- **Vault-key grant:** `VaultKeyGrant [suite, "vault-grant", vault_id, epoch, recipient,
  sender, seal_to(recipient IK_kem_pub, info = SealInfo[…, "passreach/v1/seal/vault-key",
  H(recipient IK_kem_pub), vault_id, epoch], VK)]`, signed by the sender's `IK_sig`, label
  `passreach/v1/vault-grant`. Recipients accept grants only from pinned contacts whose
  signature verifies; the signature covers every field of `info`.
- Removing a member: new epoch, new `VK_shared`, re-encryption as in §8.
- **Where a member keeps `VK_shared` is open** and decided in Phase 4 (SCR-22): a grant that
  carries a signature, or a further field of the key envelope. Never an item of the account
  vault, because every device of the account can write one.

---

## 13. URL and app matching
Input: the frame origin `(scheme, host, port)` from the browser, or the verified app
identity.
| Level | Condition | UI |
|---|---|---|
| Match | Item URI matches by its mode. Default `host`: same host (ignoring a leading `www.`), same scheme, same port or both default | Top under “Here”, fill at once |
| Related | Same registrable domain per Public Suffix List including private entries, other host, **same scheme and same port (or both default)** | Own section; filling requires a confirmation naming both hosts; “remember for this site” adds the host |
| Unrelated | otherwise | Only via search; filling requires a warning naming both hosts in full; no quick “remember” |
- Same host on another port is **Unrelated**, not Related; because the hosts are equal, the
  warning shows `host:port` on both sides. A save there is a new login, never an update
  (SCR-02, ADR 0202). Likewise another host of the same registrable domain with another
  scheme or port (item `https://a.example.com`, page `https://b.example.com:8443`) is
  Unrelated: Related needs the same scheme and the same port, or both default (SCR-03 fix
  round 1).
- `http://` never matches an `https` item; filling on `http` only with a warning. An
  `http://` page on the host of an `https` item is **Unrelated**: search only, no Related
  entry, no "remember"; filling only after the `insecure-scheme` warning naming both
  origins with scheme. A submission there is treated like one on any other page (rule "no
  stored-password oracle" below): the badge only, whatever was submitted; in the popup a
  save for the `http` origin (with the reuse warning when the password equals the `https`
  item's), never an update of the `https` item, and an `http` URI is never added by a
  quick click (SCR-02 rule 2, ADR 0206, amended by SCR-03 fix rounds 2 and 3). The warning
  also applies when only the form's submission target is plain `http` (`docs/04` §6.2
  rule 3a, ADR 0205).
- **Update only on a Match** (SCR-02 rule 7, amended by SCR-03 fix rounds 1–3; goal Z7).
  An **update** is offered only for an item that is a Match for the submitting origin. On
  every Related or Unrelated origin (lookalike, other host of the site, other port or
  scheme) a submission gives at most a **save** for that origin, never an update of
  another item — also when the username equals a stored item's and the password differs.
- **No stored-password oracle** (rule `prompt-no-oracle`, SCR-02 rule 8; rewritten by SCR-03
  fix round 3 as option B, "badge only"; decided by the owner on 2026-12-22, SCR-12;
  goal Z7). A page can observe focus (blur, `document.hasFocus()`),
  timing, its DOM and its own network traffic, and can fill and submit forms by script; a
  network attacker controls every plain-`http` page. The save and update prompts therefore
  reveal nothing about stored passwords:
  1. **Never opens by itself.** A save or update prompt never opens automatically, in any
     browser, on any page. After a login submission (item 5) that no exception of item 2
     covers, the extension only sets its toolbar badge. The rule needs no in-page element,
     and **there is no in-page hint** (SCR-04 rule 6; decided, SCR-12). The
     sentences below about an in-page hint apply only if a later version adds one: it is then constant in text and size, appears exactly when the badge is
     set, and its content never depends on vault content. Apart from the exceptions of item 2, badge and hint are the same whatever
     was submitted, whatever the vault
     holds, and whether or not the vault is locked (one exception: 2 (b) before the first
     unlock after a browser start).
  2. **Exceptions (no badge).**
     (a) **Filled values:** the submitted password is unchanged from the password
     PassReach filled for an item X into this frame within the same login flow (the fill
     was in this step or in the previous step of a multi-step login, `docs/07` §4.2), and
     the username — submitted in this step or carried from the previous step — was filled
     by PassReach for X or equals X's username; a submission without any username (item 5)
     needs only the password condition. This checks the fill record and usernames, never
     stored passwords. The fill record (tab, frame, origin, X, and digests of the filled
     password and of X's username under a random key that never leaves memory) lives only
     in the background's memory, ends with the login flow and at most 5 minutes after the
     fill, and applies also when the vault has locked since the fill. With an in-page hint
     this tells the page whether a submitted username equals X's (accepted: the page
     already holds X's password). A fill record is used up by the first login submission
     it covers (SCR-03 round 4).
     (b) **"Never for this site":** the origin is on the account's "never for this site"
     list. The check always uses a locked-readable copy of that list, the hashed origins
     (the labelled hash with `passreach/v1/never-origin`, §3.1, of the serialized origin
     `scheme://A-label-host:port`, port always explicit), kept in `storage.session` (memory
     only, never on disk, so a stolen locked device does not reveal the list, Z8) and
     written at every unlock and every change of the list; so the exception applies the
     same way while the vault is locked. The hash adds nothing against someone who can read
     the running browser's memory; the protection is that `storage.session` never touches
     disk. `storage.session` keeps its default trusted-contexts-only access, so content
     scripts cannot read it (SCR-03 round 4). After a browser start and before the first unlock the copy does not
     exist yet: then a "never" origin gets the badge like any other origin (no oracle for
     stored passwords; with an in-page hint such an origin could tell that the vault has
     not been unlocked since the browser started — accepted).
  3. **No side effects of comparisons.** Nothing a page can observe — badge, in-page hint,
     focus, timing, DOM, network — and nothing else the extension does — storage writes,
     sync, audit events, last-used or health counters — depends on a comparison of a
     submitted password with stored passwords. Such a comparison runs only when the user
     opens the popup (toolbar button, shortcut, or a click on an in-page hint, if any); its
     result is only shown there, and nothing is written until the user chooses an action.
  4. **What the popup shows** for a pending submission (the captured values are held in
     memory for at most 5 minutes, then the badge is cleared). "The submitted password" is
     the new password in a change-password form, else the password.
     - **Locked vault:** the popup asks to unlock first, then shows what applies below.
     - **Already saved:** the submitted username and password equal those of an item that
       is a Match for this origin (without a username: the password equals a Match item's)
       → it says the login is already saved and offers no save or update.
     - **Update:** only for an item that is a Match for this origin, identified by the
       submitted username or, in a change-password form, by the submitted current password,
       when the submitted password differs from the stored one; never for a Related or
       Unrelated item.
     - **Save:** otherwise, for this origin.
     - **Reuse warning:** if the submitted password equals the password of a stored item
       none of whose URIs is a Match for this origin, the popup names that item and its
       host and says that this page is not that site and may be a copy, before anything
       can be written; the save or update offer then has **no default action** (`Enter`
       does not save; it needs an explicit choice).
  5. **Login submission** (`docs/07` §4.3, SCR-02 rule 3): a submission that carries a
     password or new-password value together with a username (from this step or the
     previous one); and also, with or without a username, a submission of a form with
     exactly one field classified as current password (any number of new-password fields;
     never a field classified `card-cvv` or a one-time code), carrying a value there —
     a re-authentication ("sudo") form that asks only for the current password, a profile
     form that asks for the current password, or a change-password form (then with
     new-password values). Without a username the popup identifies items by the password
     only: the submitted password equal to a Match item's → "already saved"; equal to an
     item that is no Match → reuse warning; an update only in a change-password form, for
     the Match item whose password equals the submitted current password; otherwise a save
     whose username the user fills in.
  6. **Tests.** E-06, T-03/T-03b and T-04 test this rule: on a given page, candidates set
     and submitted by script (the stored password of another item, the stored password of
     a Match item, a random password) and the same values typed with trusted input give the
     same badge, the same in-page hint (if any) and the same focus, timing, DOM, network
     and storage behaviour; only the popup's content, after the user opens it, may differ
     (observables and tolerance: SCR-03, T-04).
- **Field mark and the popup it opens** (SCR-04 rules 1–5 and 8, ADR 0311; the 500 ms lock,
  "nothing pre-selected" and the vault-blind mark are decided, SCR-12). The mark is page DOM and the page controls whether a click on it was the user's
  intent, so: (1) a popup opened by the mark ignores all input for at least 500 ms from the
  first paint of its content, and an input counts only if it began after that lock;
  (2) nothing in such a popup is pre-selected, and every fill, row action and main action
  needs an explicit choice made after the lock (a double click is never two choices);
  (3) whether a popup is locked is decided only by the background (a per-window record made
  before `openPopup()`), never by the page; (4) the mark is vault-blind: the content script
  never receives match counts or lock state, and the reply to a mark click is constant and
  does not wait for the popup; (5) the mark is pointer-only, and the shortcut and toolbar
  serve the frame of the focused login field (a cross-origin frame only after the
  confirmation naming its host); (8) a page can switch the marks off, which is denial of
  service only. Details: `docs/07` §4.2, `docs/04` §6.2.
- IP addresses and `localhost`: `exact` only. Punycode: compare A-labels; show the A-label
  form for non-ASCII hosts.
- User-defined equivalent domains live in the account vault; no built-in list in v1.
- Android (wave B): `app_links`.

---

## 14. Client states
Vault/account states: **Ok**, **ServerUntrusted**, **ServerBehind**, **Restoring**,
**ServerIdentityMismatch**, item state **Damaged**. Definitions and error codes:
`spec/errors.md`.

---

## 15. Settled, reserved and open items
Reasons for each row: `docs/scr/SCR-12-provisional-items-settled.md`.

**Settled (part of the G0 freeze):** signatures and every signed structure (§3.4, ADR 0302);
`seal_to`, key sizes and grant authentication (§3.3, §8.2, ADR 0303, 0111); `aead_seal` and
all AAD structures (§3.2, ADR 0305, 0103); deterministic CBOR (§2.1, F-03f); recovery
envelope, login, endpoints and text form (§4.4, R-01, SCR-11); passkey storage (§7.1, C-11);
the format of the PIN slot (§11.2, SCR-06); device rename (§5, SCR-10).

**Decided by the owner on 2026-12-22:**
| Decision | Section |
|---|---|
| Only the master password unlocks: no PIN and no passkey (PRF) unlock in this version | §11 |
| The save and update prompt never opens automatically (option B, badge only), and there is no in-page hint | §13 |
| The field-mark defaults of SCR-04 stay: 500 ms input lock, nothing pre-selected, vault-blind mark | §13 |
| A second passkey for the same website warns before it replaces the first (it replaces only one with the same user handle, §7.1). Implemented (SCR-17) | §7.1, last rule |

**Reserved, not part of the G0 freeze:**
| Item | Section |
|---|---|
| Attachments (`Attachment`, `AttachmentChunkAad`, blob format) | §6.8 |
| Passkey PRF slot (`PrfSlot`, `PrfSlotHeader`) | §11.3 |
| Sharing (contacts, member log, vault-key grants, `ContactBody`) | §12, `spec/api.md` §2.10 |

The words of the safety number (§9.1) are settled by SCR-16, not here.

### Checks the vector validator cannot make
`spec/tools/validate.py` checks single structures, self-contained pages and full chains that
start at genesis. It cannot check, and these packages own instead:
| Check | Owner |
|---|---|
| Incremental chain pages (`after > 0`) against a locally verified prefix; head not older than the remembered head; ancestor test of §6.9 | C-03 (`pr-account`), T-01 |
| Commit author checks (§6.4 steps 2–3): author device active at `author_chain_seq`, revoke and rotation cut-offs per vault, vault without head accepts no commits, write permission | C-04 (`pr-vault`), T-01 |
| Snapshot head-commit author checks (§6.5) | C-04, T-01 |
| Grant acceptance (§8.2), envelope anchoring (§4.2), recovery gate (§4.4) | C-03, S-01 (server), T-01 |
| Real signature, AEAD and KEM verification (vectors carry placeholders, ADR 0117) | C-01 with the F-03b/c/e vectors |

Outside this document: release manifests (label `release`, SEC-05); sigils (`09` §5).
