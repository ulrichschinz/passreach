# SCR-08 — Second spec job before G0

- Status: **proposed** 2026-12-14 (branch `scr08-spec-job-2`); to be merged before batch 2. The owner has since decided the points listed (SCR-12). Owner decisions listed under "Pending owner decisions" are applied as defaults and can each be reverted on its own.
- Date: 2026-12-14
- Origin: plan `05` §2.1 (change packages) and STATUS "Batch 1 finished": SCR-04 (F-03h), SCR-06 (F-03g), SCR-07 (C-01), ADR 0528 (C-02), F-04's protocol questions (ADR 0570, 0572, `crates/pr-client/pending-messages.md`), F-05's open questions (ADR 0503); SCR-05 (F-03i) deliberately not applied.
- Decision rule for everything open (`05` §2.4): security (`docs/02`) > data preservation > simple use > simple code > features. Protocol decisions are recorded as ADRs 0124–0128.
- Affected packages: **C-01** (labels, bounds), **C-02** (`pr-format`), **C-03**, **C-04**, **C-07**, **C-12**, **E-01**, **E-02**, **E-03**, **E-05**, **E-06**, **E-08**, **E-11**, **F-04** (contract, fake), **F-05** (mock), **I-01**, **S-xx**, **T-01**, **T-03**, **T-04**.

## Why
G0 freezes `spec/`, the CDDL and the vector harness. Batch 1 left proposals and
questions that change them: three SCRs from the spikes and C-01, nine C-02
questions, four F-04 questions and the F-05 remainder. Each needs either the
spec text the package already implements, or a decision that the package then
follows. This package applies all of them in one place so that every later
package starts from one frozen reading.

## Decisions

### 1. SCR-04 — field mark and the popup it opens (F-03h, ADR 0311): applied with its proposed defaults
Applied to `docs/07` §4.1/§4.2/§4.3, `docs/09` §6.2/§6.4, `docs/04` §6.2 rules 2, 4, 5,
`docs/08` §6 and `spec/protocol.md` §13 (summary).
- Rule 1 and 2: a popup opened by the mark ignores input for **500 ms**; **nothing is
  pre-selected**, every action needs an explicit choice made after the lock.
- Rule 3: the lock is decided by a per-window record in the background.
- Rule 4: the mark is **independent of vault state** (no brass on matches, constant reply).
- Rule 5: pointer-only mark; the onboarding names the shortcut.
- Rule 6: **no in-page save hint**.
- Rule 7: Komfort needs `scripting` and `webNavigation`. `docs/06` D-11 (the owner's
  decision document) is **not** edited: adding the two permissions to D-11 is the owner's.
- Rule 8: a page can switch the marks off (accepted denial of service).
**Pending owner decisions:** the 500 ms lock, no pre-armed `Enter` in mark-opened popups,
the vault-independent mark and the absence of an in-page hint are SCR-04's proposals. Each
place says "Vorgabe aus SCR-04 Regel n; Entscheidung des Eigentümers ausstehend" (or the
English equivalent), so each can be reverted alone.

### 2. SCR-06 — key holding in the extension (F-03g, ADR 0310 rev 3/4): applied
- `protocol.md` §11.2: `PinSlot = [..., holder, pepper_id, failures, sealed_urk]`, HKDF salt
  = pepper or empty, header (AAD) = slot without `failures` and `sealed_urk`; CDDL group
  choice `pin-holder`; `protocol.md` §2.6 notes the two-element difference.
- `protocol.md` §11.4 (idle polling, sleep/resume guard tick, lock events that start the
  background, Firefox screen-lock gap), new §11.5 (Chrome split URK with `hold-check`,
  Firefox memory-only with keepalive, script in extension pages out of scope).
- `protocol.md` §4.5 and threat model N4: the extension's ASK lies in `storage.local`
  without platform protection.
- `spec/labels.md`: `pin-unlock` amended (salt), new `hold-check` (also in
  `pr_crypto::labels`). `docs/08` §9, §10, §10.1 and `docs/03` §11 follow; SCR-06 change 6
  (`docs/05` F-03g card) was already on main.
- **PIN policy and Z8 (pending owner decisions; coordinator default, security first):** the
  extension does **not** offer PIN unlock until the owner decides; a memory image of a
  PIN-locked device allows offline guessing and no extension has hardware-limited
  attempts, so the extension PIN would deviate from Z8. **If it is offered**, the PIN is at
  least **8 digits or a passphrase of at least 4 words** ("6 digits or one word" is
  withdrawn). The slot format is fixed either way, so E-08 can build it. `docs/02` is not
  changed: Z8 gets no exception unless the owner gives one.
- SCR-06 open point 1 (PRF slot on disk in Firefox) belongs to F-03i: see 7.

### 3. SCR-07 — crypto spec alignment (C-01): applied, item 7 reworded
| Item | Decision |
|---|---|
| 1 KDF memory | `protocol.md` §4.1, `08` §3.1: m = 256 MiB, t = 3, p = 1 (ADR 0304); PIN 64 MiB; 128 MiB only if the Android gate fails. PROVISIONAL mark and §15 row removed. |
| 2 AAD cap | `protocol.md` §3.2: AAD ≤ 64 KiB, checked before hashing (`aead_open` step 1, Limits). |
| 3 `SealedTo.sealed` | **Spec tightens per use, code primitive stays at the generic cap.** CDDL `sealed-rekey-grant` (116..120) for `DeviceGrant`/`StoredGrant`, `sealed-vault-key` (48) for `VaultKeyGrant`; generic `SealedTo` keeps 16..65 536, which equals `pr-crypto`'s `MAX_SEAL_TO_PLAINTEXT_LEN` (65 520) + tag, so spec and code agree without a code change; `limits::REKEY_GRANT`/`VAULT_KEY` already match. `protocol.md` §3.3 states the plaintext bound. |
| 4 `AeadSealed.ct` | Per-structure bounds (table in `protocol.md` §2.4); the 64 MiB primitive bound stays for `LocalSealed`. The pairing payload gets its own bound now (it is fixed in the spec): `sealed-pairing-payload` ct 173..62 641 (largest `PairingPayload`: 1024 vault heads); new `pr-crypto` `limits::PAIRING_PAYLOAD` with its derivation; §6.8 chunk bound. |
| 5 prefix rule | `protocol.md` §3.2: `aead_seal` refuses an unregistered AAD prefix, `aead_open` does not check it; a new AAD structure is registered in spec and code in one change. `08` §2 follows. |
| 6 signature length | No spec change (spec, CDDL, `08`, code agree on 4730; ADR 0302 carries the amendment). |
| 7 DIT / timing | Threat model N6 and new residual risk 19 state that the code is *written and reviewed* without secret-dependent branches or memory accesses and that the timing tests found none above their detection floor (tests cannot prove absence), that operand-dependent CPU timing cannot be ruled out below that floor, and that **no such effect is confirmed** in PassReach's code: the M4 effect was a harness bias, the M5 report is unconfirmed. The wording follows SCR-07 item 7 as amended on main by `c01-timing-harness` (status "not confirmed", constant-time design cited, not the timing tests); that package may amend SCR-07 item 7, ADR 0545 and ADR 0547 further, and SCR-08 does not touch them. |

### 4. ADR 0528 — C-02's spec questions: all decided (ADR 0128)
| # | Decision |
|---|---|
| 1 | `CommitsResponse` and `SnapshotResponse` pages ≤ 16 MiB (the old 8 MiB commit-page bound could not hold one maximal commit); `LocalSealed` ≤ 64 MiB + 128 B; `RekeyPending` ≤ 9 MiB + 236 B; **≤ 100 000 items per vault** (tombstones included; bounds `StateList`; a commit beyond is `TooLarge`). `protocol.md` §2.4, `api.md` §1.5/§1.7/§2.7, `08` §1. |
| 2 | The id-map limit is a **rule-stage** check, everywhere, also in unknown values; the reference decoder stays a profile decoder; implementations may refuse earlier. `protocol.md` §2.1 rule 5. |
| 3 | `rule_id` required on every rule vector; the 40 were given theirs; `validate.py` refuses a rule vector without one; `undeclared_rule_ids` is empty. |
| 4 | Every rule vector breaks one rule: `excluded-device-adds/-revokes` put the excluded entry after `identity_rotate`; `begin-skips-epoch` keeps its pair; `end-before-rotate` has no rotation; history-only vectors added (`end-wrong-epoch`, `remaining-unknown-device`, `signer-not-remaining`, `begin-while-open`). `reported_as` is empty. **`validate.py` enforces it** (critique round 1): it runs every rule check on a rule vector and requires that rules broken besides `rule_id` are exactly the vector's `also_breaks`. That found five more double breaks: `CommitsResponse/counter-gap` and `RekeyRequest/not-adjacent` were rebuilt; `RekeyRequest/entries-swapped`, `CommitsResponse/record-unpadded` and `ChainListResponse/signer-not-remaining` cannot avoid the second rule and declare it. |
| 5 | cddl 0.10.7 is the newest release, so no newer pin: `validate.py` adds a **shadow check** (each nested map replaced by its first key, each tag 24 by tag 25; a mutant the tool accepts marks a defect); vectors `ChainAppendResponse/seq-is-map`, `seq-tag24`, `DeviceInfo/name-tag24`. |
| 6 | **Writers omit every documented default**; readers treat absent and default as equal (merge sees no change). `protocol.md` §7.1. |
| 7 | The rotation pairing is a **page rule** (`protocol.md` §5.3), checked on every page; vector `unpaired-begin-later-page`, valid `page-starts-with-rotate`. |
| 8 | Valid `ChainAppendRequest` vectors `device-revoke`, `security-state`, `recovery-revoke`, `rotation-end`. |
| 9 | Valid `ServerResponseSigInput/near-zero-nonce-first`, `-last`. |

### 5. F-04's protocol questions
- **(a) Pairing rejection → the hand-over waits (ADR 0124).** The new device deposits
  `PairingConfirm {accept, mac}` (`PUT /v1/pairing/{id}/confirm`, MAC over
  `PairingConfirmMacInput`, bound to its hello); the existing device hands over only after
  its own approval and an accepting decision. A reject message after the hand-over was
  rejected as fail-open. `PairingStatusResponse` gets optional key 3; the server does not
  enforce the order (the client does), so the existing mailbox flow stays valid.
- **(b) Recovery login on an enrolled device (ADR 0125):** it **keeps its `device_id`**
  if it is active and its device keys open under the recovered URK, and then writes only
  the `pw_envelope_hash` entry of the password change; otherwise it enrols anew and
  revokes its old id if that id is still active (`device_revoke` names only an active
  device, §5.3 rule 4).
- **(c) Master password for pairing approval, PIN and platform key (ADR 0126):** adopted
  into `protocol.md` §9.4 (with the other actions that already needed it); stricter than
  `08` §7.1 before SCR-08; `08` §7.1, §10.1 follow.
- **(d) Emergency kit in the security log (ADR 0126):** yes, every showing, print or export
  writes `EmergencyKitShown`.

### 6. F-05's questions (ADR 0503) and the Host field (ADR 0127)
SCR-03 answered 32 of the 36 (table in ADR 0503's amendment). The rest:
R1 expiry valid up to and including age L; R2 `genesis` in a restore upload →
`ChainConflict`; R3 sliding windows, refused requests count, `Retry-After` until a silent
caller is below the limit; R4 1025th vault → `TooLarge`; R5 lock-out 60 s doubling to
15 min, requests during it count but do not lengthen it; R6 signing budget per minute,
unsigned `503`s and closed connections count nowhere; R7 the invitation is checked before
request rules; R8 exact, case-sensitive `Content-Type`; R9 chunk order `NotFound`,
`Forbidden`, `AlreadySet`, index, length; **target host on `/v1/*`, per HTTP version:
HTTP/1.1 needs exactly one `Host` field (RFC 9112 §3.2; an absolute-form target's
authority replaces it, §3.2.2); HTTP/2 takes `:authority`, or without it exactly one `Host`, and a `Host` that is present
must equal `:authority` (RFC 9113 §8.3.1); `400` otherwise**, at §1.7 step 3. All in `spec/api.md`.

### 7. SCR-05 — passkey PRF unlock (F-03i): deliberately not applied
Owner decision pending; coordinator recommendation: drop PRF unlock from Wave A.
`protocol.md` §11.3 (`PrfSlot`) stays as it was and PROVISIONAL; `08` §10.1 says SCR-05
is not applied. Setting up a passkey, if it ever comes, needs the master password (§9.4).

## Pending owner decisions (applied as defaults, each revertible alone)
**Decided by the owner on 2026-12-22 (SCR-12 section 3):** item 1 stays as applied; items 2
and 3: this version unlocks with the master password only (no PIN, no PRF); item 4: option
B. Still open from item 1: the entry of the two permissions in `docs/06` D-11.

1. SCR-04: 500 ms input lock; no pre-armed `Enter` in mark-opened popups; mark
   independent of vault state; no in-page save hint; `docs/06` D-11 permissions
   (`scripting`, `webNavigation`).
2. SCR-06 open point 2: PIN unlock in the extension not offered (Z8 deviation); if
   offered, ≥ 8 digits or a ≥ 4-word passphrase.
3. SCR-05 / F-03i decision 0: keep PRF unlock in Wave A at all.
4. SCR-03 save prompt option A or B (unchanged; B stays in the spec).

## Changed vectors
Before: 134 structures, 204 valid, 1029 invalid. After: **136 structures, 221 valid,
1065 invalid** (CBOR: 212 + 1042). `validate.py` passes (stages: cddl 666, encoding 274,
format 23, rule 102).
- New structures: `PairingConfirm`, `PairingConfirmMacInput`.
- 53 new vectors: `ChainAppendRequest/device-revoke`, `security-state`, `recovery-revoke`,
  `rotation-end`; `ChainAppendResponse/seq-is-map`, `seq-tag24`; `ChainListResponse/
  begin-while-open`, `end-wrong-epoch`, `page-starts-with-rotate`,
  `remaining-unknown-device`, `signer-not-remaining`, `unpaired-begin-later-page`;
  `DeviceGrant/sealed-too-long`, `sealed-too-short`; `DeviceInfo/name-tag24`;
  `PairingConfirm/*` (8); `PairingConfirmMacInput/*` (11); `PairingHandover/largest`,
  `sealed-too-large`, `sealed-too-small`; `PairingStatusResponse/complete-confirmed`,
  `confirm-null`, `confirmed`, `rejected`; `PinSlot/chrome-holder`, `failures-above-5`,
  `no-failures`, `short-pepper-id`, `unknown-holder`; `PinSlotHeader/chrome-holder`,
  `holder-without-pepper`, `pepper-without-holder`; `ServerResponseSigInput/
  near-zero-nonce-first`, `-last`; `StoredGrant/sealed-generic-size`;
  `VaultKeyGrant/sealed-not-a-key`.
- Vectors with new bytes: every `PinSlot` and `PinSlotHeader` vector (new shape);
  every `VaultKeyGrant` and `SignedVaultKeyGrant` vector (sealed VK is 48 bytes) and
  `SignedContactCard/embedded-wrong-type` (embeds that grant);
  `ChainListResponse/excluded-device-adds`, `excluded-device-revokes`,
  `begin-skips-epoch`, `end-before-rotate` (one defect each);
  `CommitsResponse/counter-gap` (records of commit 1) and `RekeyRequest/not-adjacent`
  (grants match its `remaining`), rebuilt in critique round 1 so each breaks one rule.
  39 in all.
- 40 vectors gained a `rule_id` (bytes unchanged); 3 gained `also_breaks` (bytes
  unchanged): `RekeyRequest/entries-swapped`, `CommitsResponse/record-unpadded`,
  `ChainListResponse/signer-not-remaining`. None removed.

## Mechanical follow-ups done on this branch
- `tools/vectors`: `spec_manifest::PINNED` 136 / 221 / 1065, `CBOR_VECTORS` 212 + 1042,
  README count line; `handed-off-rules.json` (rule ids, history vectors, `reported_as`).
- `pr-format`: new bounds (`SealedRekeyGrant`, `SealedVaultKey`, `SealedPairingPayload`),
  `PinSlot`/`PinSlotHeader` shape with the holder check, `PairingConfirm`,
  `PairingConfirmMacInput`, `PairingStatusResponse` key 3, registry, fuzz families and
  committed corpus seeds, structure count 131.
- `pr-crypto`: `limits::PAIRING_PAYLOAD` with its derivation from the CDDL; label
  `HOLD_CHECK`. Nothing under `crates/pr-crypto/tests/timing*` was touched.
- Mock (F-05): the hand-over's sealed payload bound (the contract test sends every
  invalid request vector). No F-04 fake change was needed: no contract test fails.

## Work for the owning packages (not done here)
| Package | Work |
|---|---|
| F-04 (contract, before G0) | `SecurityEventKind::EmergencyKitShown` and its entry in `emergency_kit()` (fake); `set_pin` doc and fake rule: not offered in the extension / ≥ 8 digits or ≥ 4-word passphrase; `confirm_pairing` waits for the new device's decision, `PairingRejected` and the late-rejection path go (ADR 0124), **including the contract test `crates/pr-client/tests/contract/onboarding.rs` (around line 416), which still asserts `ClientEvent::PairingRejected`** and must instead assert that a "no" on the new device leaves the existing device without a hand-over and without a new device entry; the new device's reaction to `AlreadySet` on its confirm (§9.1); recovery login keeps the `device_id` (ADR 0125), and the `login_with_recovery_code` doc in `crates/pr-client/src/api.rs` changes: "every attempt at the code counts toward the server's limit" holds only on the enrolment path, while on the kept-id path the code is checked locally against the bootstrap recovery envelope and the server sees no attempt (no security loss: the code is 32 random bytes and the envelope is public through bootstrap anyway). |
| F-05 (mock and its contract tests) | `PUT /v1/pairing/{id}/confirm` and key 3 of `PairingStatusResponse`; the HTTP/1.1 half of the target-host rule on `/v1/*` (the mock speaks only HTTP/1.1); `sealed-rekey-grant` bound for `DeviceGrant`/`StoredGrant`/`RekeyRequest` grants; the 100 000-item limit (`TooLarge`). Contract tests in `tests/api-contract`: add `PairingConfirm` to the `REQUESTS` table of `tests/contract/vectors.rs` (today its invalid vectors never reach a server); new tests for the target-host rule on `/v1/*`, the 100 000-item limit and the `sealed-rekey-grant` bound inside `RekeyRequest`; the lock-out level reset of `api.md` §1.6 (requests during a lock-out delay it). |
| C-02 (`pr-format`) | 16 MiB caps for `CommitsResponse`/`SnapshotResponse`, exact `LocalSealed`/`RekeyPending` caps, `StateList` bound from the item limit in the size table (ADR 0522). |
| C-03 | Grant open with `open_from_bounded(limits::REKEY_GRANT)`; the history vectors now handed off under `chain-rotation-order` and `chain-signer-valid`; recovery on an enrolled device (ADR 0125). |
| C-04 / C-12 | Bounded opens (`SEALED_BODY`, `ATTACHMENT_CHUNK`); writers omit defaults; merge treats absent = default. |
| C-07 | Pairing: wait for `PairingConfirm`, verify its MAC, hand over with the `PAIRING_PAYLOAD` bound; proofs of §9.4; `EmergencyKitShown`; `Platform` session/hold/pepper methods (`08` §10); recovery branch of ADR 0125; DIT decision for native clients (threat model 19). |
| E-01 / E-08 / E-11 | Key holding per §11.4/§11.5; PIN slot per §11.2, not offered until the owner decides; Firefox settings text for the screen-lock gap. |
| E-02 / E-03 / E-05 / E-06 | SCR-04 rules 1–8 (defaults pending the owner); no in-page save hint. |
| S-xx (server) | Everything in ADR 0127; confirm endpoint; page and item limits. |
| I-01 | Text for `EmergencyKitShown`; drop `pair-rejected-late` when C-07 drops the path; texts for "the other device rejected" and "someone else used this link". |
| T-01 / T-03 / T-04 | Pairing decision cases (forged or withheld confirmation fails closed; `AlreadySet` on the new device's confirm aborts); the HTTP/2 half of the target-host rule against `passreachd` (`:authority` without `Host` accepted, one `Host` without `:authority` accepted, a differing `Host` refused); SCR-04 T-04 cases and T-03 pages (`spikes/f03h/RESULTS.md`). |

## Critique round 1 (2026-12-14)
| Finding | Done |
|---|---|
| M1 recovery text vs API and rule 4 | `protocol.md` §4.4, ADR 0125: the kept id writes only the `pw_envelope_hash` entry of the password change; the old id is revoked only if still active. |
| M2 Host rule vs HTTP/2 | `api.md` §1.1, ADR 0127, §6 above: per version; HTTP/1.1 exactly one `Host` (absolute-form authority replaces it), HTTP/2 `:authority` required and a present `Host` must equal it (amended in round 2, m3). |
| m1 contract-test changes | F-04, F-05 and T-01 rows of the work table name them. |
| m2 recovery-code contract text | F-04 row: the `login_with_recovery_code` doc changes for the kept-id path. |
| m3 `AlreadySet` on confirm | `protocol.md` §9.1, ADR 0124: abort and tell the user to cancel on the existing device. |
| m4 item 19 | Threat model 19: "written and reviewed without …; the timing tests found none above their detection floor", aligned with SCR-07 item 7 on main. |
| m5 pointers | SCR-07 status line; ADR 0570, 0572, 0310, 0311; `pending-messages.md`; `protocol.md` §15 lists the owner defaults. |
| m6 one rule per vector | `validate.py` enforces it (`also_breaks`); see ADR 0128 item 4 and "Changed vectors". |
| m7 lock-out reset | `api.md` §1.6: a request during a lock-out counts as over the limit for the 15-minute reset, as the mock does. |

## Critique round 2 (2026-12-14)
| Finding | Done |
|---|---|
| m1 one-rule check stops early | `validate.py`: the rule checks finish after a failed `need()` (a check that needs data an earlier failure ruled out, such as the payload of an entry of the wrong type, is skipped; fixed in `rule_chain_history`, `rule_create_account`, `rule_rekey`, `rule_snapshot`); a check run that still ends in an exception now fails the vector as `rule-check-incomplete`. The five vectors named in the finding now run all checks; no further broken rule turned up. ADR 0128 item 4, `protocol.md` §5.3. |
| m2 `also_breaks` undocumented | `tools/vectors/README.md` documents `rule_id` and `also_breaks`: an owning package passes a rule vector if the implementation rejects it at the rule stage and reports `rule_id` or any rule of `also_breaks` (the spec fixes no check order). ADR 0128 item 4, `protocol.md` §5.3. |
| m3 HTTP/2 without `:authority` | `api.md` §1.1, ADR 0127: accepted with exactly one `Host` (RFC 9113 §8.3.1); neither → `400`. Same security (still exactly one host), no refusal behind proxies that keep `Host`. The F-05 mock speaks only HTTP/1.1; the T-01 case list names the new case. |
| m4 ADR 0301 pointer | ADR 0301 item 6 now also names `spec/threat-model.md` §7 item 19. |

## Gates
Run on the branch head on main `6132b0f3` after the round-2 fixes (2026-12-14, `PR_EXT_PORT=4501`; the round-1 run gave the same results):
- `spec/tools/validate.py`: passed (136 structures, 221 valid, 1065 invalid);
  `spec/tools/check_labels.py`: passed (35 labels). `validate.py` now also checks that each
  rule vector breaks only its rule (plus declared `also_breaks`).
- Every recipe of `just ci`, each as its own `just` call: `reuse`, `lint-config`,
  `no-heldback`, `npm-pins`, `i18n`, `design-check`, `design-lint`, `fmt-check`, `lint`,
  `test`, `contract-selfcheck`, `deny`, `audit`, `vet`, `coverage`, `simd-gate`,
  `crypto-feature-gate`, `crypto-diff`, `crypto-fuzz` (300 s per target), `wasm`,
  `wasm-smoke`, `wasm-example`, `vectors` (native, node, chromium, firefox), `ext-build`,
  `ext-lint`, `ext-typecheck`, `ext-audit`, `webext-audit`, `ext-test`: all green.
- **Excluded:** `crypto-timing`, which fails on this machine because of the known harness
  bias that `c01-timing-harness` fixes; this branch does not touch `pr-crypto`'s timing
  tests or code paths they measure.
