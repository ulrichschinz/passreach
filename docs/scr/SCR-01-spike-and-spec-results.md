# SCR-01 — Spike results and specification draft F-02

- Status: proposed (to be merged before the packages that depend on `08`)
- Date: 2026-12-12
- Author package: F-02 (spec draft, including the security-critique fix round)
- Kind: spec change request per `docs/05-implementierungsplan.md` §2.1

## Reason
`docs/08-protokoll-praezisierung.md` is the binding source for `spec/`. Writing the draft
spec (F-02) and the crypto spikes F-03b, F-03c and F-03e showed places where `08` is
ambiguous, insecure or not implementable as written. The spec in `spec/` already follows
the decisions below; this SCR brings `08`, `02` §6 and the C-03 card of `05` in line, so
that no document contradicts the spec.

## Affected packages
| Package | Effect |
|---|---|
| C-01 `pr-crypto` | AEAD info (ADR 0305), composite signature with ctx and low-S (ADR 0302), HPKE `seal_to` with 32-byte KEM seed and `SealInfo` (ADR 0303, 0111) |
| C-02 `pr-format` | New/changed structures: `RecordKeyAad`/`RecordBodyAad`, `KeyEnvelopeHeader`, `IdentityKeys` (+ASK), `PairingMacInput` (+device_id), `SasInput`, `PairingTranscript` (as AAD), `PairingHandover` (+existing_device_id), `RotationBeginPayload` (+vault_heads), `PrfSlot`, `AttachmentChunkAad`, `IdentityAuthSigInput`, API bodies |
| C-03 `pr-account` | Chain rules (current IK, exclusion by `rotation_begin`, order and epochs, unique device ids), envelope anchor instead of "highest seen value", mandatory new ASK on rotation, grant authentication, recovery flow (provisional) |
| C-04/C-06 vault and sync | Hashes without signatures, head checks, snapshot author checks, `CommitsResponse` record completeness |
| C-05 pairing | `pairing_id` with `0x00`, MAC and SAS inputs, transcript as AAD |
| S-01 ff. server | API changes (bootstrap field 5, recovery and identity endpoints, `ChallengeExpired`, pairing rate limit, `rotation_begin` head check, no account oracle) |
| T-01 attack server | New scenarios: excluded device signs, old IK after rotation, kit rollback across rotation, signature-in-hash-link |

## Adjusted vectors
All in `spec/vectors/` (generator `spec/tools/gen_vectors.py`, check `spec/tools/validate.py`):
134 structures, 199 valid and 1014 invalid examples at the time of writing. New or changed:
`ChainListResponse` and `BootstrapResponse` full-chain vectors with attributable
placeholder signatures (ADR 0117), `SignedChainEntry` genesis-signer and key vectors,
`CommitsResponse` head and record-completeness vectors, `RotationBeginPayload`,
`IdentityKeys`, `KeyEnvelope`, `SealInfo`, `PrfSlot*`, `AttachmentChunkAad`,
`BlobCreateRequest`, recovery-flow structures, CBOR depth boundary vectors
(`ItemBody/depth-32-*`, `depth-33-*`; convention in `spec/protocol.md` §2.1 rule 8), and
encoding-rule vectors that replace an element instead of adding one; round 2: atomic
`RekeyRequest` (adjacency, epochs, grants), `ChainListResponse` rotation-order vectors
(`begin-is-head`, `entry-between-begin-and-rotate`, `revoke-by-rotation`), and
`recovery_auth` in `AuthIdentityRequest`/`RecoveryUpdateRequest`.

## Deviations from `08`, each with its decision
| # | `08` says | Now | ADR |
|---|---|---|---|
| 1 | Labelled hashes `H(label ‖ data)` (§7.1) | `H(label ‖ 0x00 ‖ data)`; multi-value data as closed CBOR structure | 0102 |
| 2 | MAC over `keys ‖ name ‖ platform`; SAS over concatenation (§7.1) | `PairingMacInput` includes `device_id`; `SasInput` is a closed CBOR structure | 0114, 0102 |
| 3 | Hand-over `{kem_ct, sealed_payload}` (§8) | `PairingHandover {existing_device_id, kem_ct, sealed}` | 0114 |
| 4 | AAD of the hand-over = transcript hash (§7.1) | AAD = encoding of `PairingTranscript` (aead_seal hashes it) | 0103 |
| 5 | One `RecordHeader` AAD for both seals (§4.1) | `RecordKeyAad` (`"record-key"`) and `RecordBodyAad` (`"record-body"`) | 0103, 0305 |
| 6 | `Commit = [1, "commit", …]` (§4.1) | `Commit = [suite, "commit", …]`, suite 0 in the draft | 0103 |
| 7 | Key-envelope AAD `[account_id, epoch]` (§3.2) | `KeyEnvelopeHeader [suite, "key-envelope", account_id, epoch]` | 0103 |
| 8 | Key envelope holds `{IK_sig_priv, IK_kem_priv}` (§3.2) | `IdentityKeys` also holds the ASK (grant authentication) | 0111 |
| 9 | KEM private key as seeds ML-KEM 64 B + P-384 48 B (§2) | One 32-byte seed (MLKEM1024-P384, HPKE `Nsk`) | 0303 (branch `worktree-agent-a6845a67d220ef681`) |
| 10 | `seal_to` variant A or B (§2) | Variant A (HPKE Base, `0x0051`/`0x0003`/`0x0003`); `info = SealInfo` with full `H(kem_pub)`, only authenticated fields; every grant authenticated | 0303, 0111 |
| 11 | `aead_seal` with fixed HKDF infos (§2) | infos `label ‖ 0x00 ‖ nonce ‖ SHA-512(aad)[0..32]` (context commitment) | 0305 (on `main`) |
| 12 | `sign` = composite, message `label ‖ 0x00 ‖ msg` (§2) | RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512`, ctx `"passreach/v1"`, low-S strict DER, hedged | 0302 (on `main`) |
| 13 | Signature length not stated | 4635–4730 bytes. **Narrows ADR 0302 rule 6** (limit 4731): with low-S the DER part is at most 103 bytes | 0107 |
| 14 | `prev_hash = H(entry)`, Genesis hash, commit hashes undefined w.r.t. signatures (§3.3, §4.1) | Every hash link is over the embedded content **without** signatures (signatures are not strongly unforgeable) | 0101, 0302 |
| 15 | "Server-Fingerprint" undefined (§7.1) | `server_id = H(srv_sig_pub)` is the fingerprint | 0104, 0302 |
| 16 | `POST /v1/accounts {…, first_device_entry, auth_verifier, …}` (§8) | No `first_device_entry` (first device is in the genesis payload); `k_auth` instead of `auth_verifier` (server stores the HMAC); key envelope added | 0105 |
| 17 | Label `server-response` (§7.3) | `passreach/v1/server-response`; errors and `GET /v1/server` are signed too | 0106 |
| 18 | `device_add_recovery` with `signer = identity` (§3.3) | `signer = null`, signed by the **current** `IK_sig` (genesis or latest `identity_rotate`) | 0113 |
| 19 | `seal/recovery` registered, use undefined (§9) | Symmetric key from the recovery code (no `seal_to`); recovery flow drafted, provisional | 0111, 0116 |
| 20 | Rotation: "optional new ASK" (§4.8) | New ASK mandatory on every rotation; devices left off `rotation_begin` are revoked from there; `rotation_begin` pins vault heads; grant epoch must be the latest | 0113 |
| 21 | No rate limit for `POST /v1/pairing` (§8) | 10/hour per device | 0115 |
| 22 | — | New endpoints `POST /v1/auth/identity-challenge`, `POST /v1/auth/identity`, `PUT /v1/account/recovery`; bootstrap returns the recovery envelope (all provisional) | 0116 |
| 23 | Passkey PRF wrap "PRF output wraps the URK" (§10.1) | `PrfSlot` with `prf_input` and HKDF `prf-unlock` | 0109 |
| 24 | Labels (§9) | Added `device-keys`, `prf-unlock`, `kit-check`, `member-log`, `vault-grant`, `contact-card`; round 2: `recovery-login` (requested as `auth-identity`, renamed because `auth` would be its prefix) and `recovery-auth` | 0108, 0118 |
| 25 | `AuthSigInput = [server_id, device_id, nonce]` (§7.3) | `[suite, "auth", server_id, device_id, nonce]` | 0100 |
| 26 | Every response signed, no exception for load (§7.3) | Unsigned `503` allowed only for unauthenticated endpoints above a signing budget; the client acts on nothing in it and only retries | 0119 |
| 27 | Deterministic CBOR without depth limit (§1) | Depth ≤ 32, top-level 1, tag 24 one level | 0119 |
| 28 | `GET …/commits → {commits[], records[], head}` (§8) | ≤ 500 records: exactly the latest record per touched item | 0119 |
| 29 | Local index persisted "if needed" (§10) | ≤ 64 MiB plaintext | 0119 |
| 30 | `POST /v1/vaults {genesis_commit, records[]}` (§8) | adds `kind` (`personal` \| `shared`) | 0119 |
| 31 | Bootstrap returns `{chain[], …}` (§8) | Chain paged (≤ 500, `after`), `head_seq`, recovery envelope or null | 0105, 0116 |
| 32 | Revoked device's commits valid up to the pinned head (§3.3, §4.3) | Also for devices excluded by `rotation_begin`; a vault without a head in that entry accepts no further commits of the device | 0113 |
| 33 | Rotation steps 1 and 2 separate (§4.8) | `rotation_begin` and `identity_rotate` appended atomically by `PUT /v1/account/rekey`; a chain head `rotation_begin` is invalid; devices may be added during re-encryption | 0118 |
| 34 | Revoke, then rotate (§3.3) | When a rotation follows a revocation, `rotation_begin` is the revocation; "revoke only" stays, stated as not stopping a URK holder | 0118 |
| 35 | — | Identity login gated by `recovery_auth` (HMAC verifier) and a valid recovery envelope; the `IK_sig` alone never enrols | 0118 |
| 36 | `PUT /v1/account/envelope {pw_envelope, auth_verifier, …}` (§8) | carries `k_auth`; the server stores the HMAC | 0105 |
| 37 | §4.7 re-uploads commits and single chain entries only | `POST /v1/account/restore`: entries with the envelopes they name, rotation pair together, fresh `k_auth` after a password prompt; clients keep current envelopes locally | 0120 |
| 38 | Rekey is one request without crash handling (§4.8) | Write-ahead record of the new keys before sending; idempotent replay; old ASK discarded only after the new kit is printed (UI: R-02) | 0121 |
| 39 | "Revoke only" (§3.3) | Also offers `recovery_revoke` and a new code; the next rotation leaves out devices added after that revocation unless confirmed | 0118 |
| 40 | §4.7 restore; rekey replay | `/restore` without token (signed entries authenticate themselves; rate-limited), verifiers via `PUT /v1/account/verifiers`; re-anchoring refuses branches signed by revoked/excluded devices; replay compares the whole request; `RekeyPending` sealed under the old URK (`rekey-pending`), deleted at `rotation_end` | 0122 |
| 41 | Encoding details not stated | Bad `linked` value preserved as broken link; `Uri` default omitted by writers; id-keyed maps allowed everywhere (profile rule); `vault_heads` keys 16 bytes, ≤ 1024; 256 KiB item limit before padding, Record ≤ 279 KiB | 0122 |

Also applied (no deviation from `08`, but from `02`/`03`/`05`): the "highest seen value"
for KDF parameters is replaced by the chain anchor that `08` §3.1 already prescribes
(ADR 0112).

Other spike ADRs cited by number only: 0301 (F-03a, ML-KEM implementation) and 0306 are on
their own branches and do not change `08` text here; see ADR 0303 (branch
`worktree-agent-a6845a67d220ef681`) for the `seal_to` byte construction.

## Edits made by this SCR
- `docs/08-protokoll-praezisierung.md`: note "Änderungen durch SCR-01" at the top; §1, §2,
  §3.2, §3.3, §4.1, §4.3, §4.8, §7.1, §7.2, §7.3, §8, §9, §10.1 adjusted to the table above.
- `docs/02-bedrohungsmodell.md`: note that `spec/threat-model.md` is the detailed English
  version and leads where they differ; §6 rows BW07 (chain anchor replaces "höchster
  gesehener Wert") and BW02 (atomic rotation, revocation by rotation, recovery gate);
  residual risks 8 and 9.
- `docs/05-implementierungsplan.md`, card C-03: no "highest seen value"; envelope anchored
  in the chain.

## Remaining items owned by later packages
Decided at the closing step of F-02 (plan `05` §2.2 step 4); not part of this SCR's spec text.

| Item | Owner |
|---|---|
| B1 — rotation grants are not restored by `/restore`; a device that missed its grant before the restore needs a new grant from a device holding the new keys | C-03, S-xx |
| B4 — server-side checks on `/restore` (signing rules per entry, head link, hash match, rate limit, atomicity) are specified but not implemented or tested | S-xx, T-01 |
| B5 — the "server behind" prompts (re-upload, verifier prompt) may run only after the client's own ancestor check (§6.9) | C-03, R-02 |
| F-03f ambiguities | All settled in `spec/protocol.md` (§2.1 rule 5, §2.4, §7.1) and row 41; none left open |
| Replacement of placeholder signatures by real F-03b vectors; import of F-03c/F-03e vectors | C-01 |
