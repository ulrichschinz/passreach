# SCR-07 — Align the specification with pr-crypto (C-01)

- Status: **accepted** by the owner 2026-12-28; proposed 2026-12-12 (branch `c01-pr-crypto`, C-01 fix round 1); for the second spec job. Nothing in `spec/` is edited by this SCR's branch. **Items 1–6 applied by SCR-08 (2026-12-14); item 7 applied reworded** (threat model N6 and residual risk 19 claim no confirmed operand-dependent effect; SCR-08 §3).
- Date: 2026-12-12
- Origin: work package C-01 (`pr-crypto`), security critique round 1 (major 2: timing and Arm DIT; major 4: spec/code divergences a–f)
- Affected packages: **C-01** (`pr-crypto`), **C-02** (`pr-format`: CDDL bounds), **C-03**, **C-04**, **C-07**, **C-12** (callers of the bounded open functions), **E-01** (KDF placement)

## Why
The C-01 critique found the construction byte for byte per spec and ADRs,
but six places where `spec/` and the code (or the ADRs the code follows)
say different things, and a timing property of the platform that the
threat model does not state. Each item below quotes the current spec text,
states what the code does, and recommends a resolution with its reason.
Items 1–6 are the critique's (a)–(f); item 7 is the threat-model and
ADR 0301 addition.

## Items

### 1 (a) Argon2id memory: §4.1 says 128 MiB, ADR 0304 and code say 256 MiB
- **Spec now** (`spec/protocol.md` §4.1): "**One fixed parameter set** for all accounts
  and devices, fixed by spike F-03d (expected m = 128 MiB, t = 3, p = 1).
  **PROVISIONAL (F-03d).** Hard client lower bound: m ≥ 64 MiB, t ≥ 3; the schema range
  is 64–256 MiB, t 3–16, p = 1 (`KdfParams`)." §15 lists "Argon2id parameter set | F-03d | —".
- **Code:** `KdfParams::DEFAULT` = m 262 144 KiB (256 MiB), t 3, p 1; `KdfParams::PIN` =
  64 MiB, t 3, p 1; `KdfParams::new` refuses m outside 64–256 MiB, t outside 3–16, p ≠ 1.
- **Recommendation:** replace the parenthesis with "fixed by spike F-03d, ADR 0304:
  m = 256 MiB (262 144 KiB), t = 3, p = 1; PIN slots (§11.2) m = 64 MiB, t = 3, p = 1.
  If the Android gate of ADR 0304 fails, new accounts use m = 128 MiB." Drop
  "PROVISIONAL (F-03d)" and set the ADR column of the §15 row to 0304 (or remove the
  row). `docs/08` §3.1 follows.
- **Reason:** F-03d decided 256 MiB (ADR 0304, rule of `05` §4: the largest m that stays
  inside the budget). The spec still states the spike's expectation. The schema range
  already allows 256 MiB, so no vector changes.

### 2 (b) AAD length: §3.2 has no cap, code caps at 64 KiB
- **Spec now** (§3.2, `aead_open` step 1): "len(commit) = 32, len(nonce) = 24,
  16 ≤ len(ct) ≤ 64 MiB + 16, else Decrypt". No limit on `aad`.
- **Code:** `MAX_AAD_LEN` = 65 536; `aead_seal` returns `InvalidInput` and `aead_open`
  returns `Decrypt` above it, checked **before** hashing (ADR 0543, ADR 0305 item 10).
- **Recommendation:** step 1 becomes "len(commit) = 32, len(nonce) = 24,
  16 ≤ len(ct) ≤ 64 MiB + 16, len(aad) ≤ 64 KiB, else Decrypt"; the "Limits" bullet
  becomes "≤ 2^64 seals per key; plaintext ≤ 64 MiB; AAD ≤ 64 KiB, checked before
  hashing".
- **Reason:** ADR 0305 item 10 asks for a fixed cap in the spec with the single error.
  Every AAD of suite 0 is a CBOR header of at most a few hundred bytes; 64 KiB leaves
  room for future headers and bounds the hashing work on hostile input.

### 3 (c) `SealedTo.sealed`: CDDL caps at 65 536, code allowed 64 MiB + 16
- **Spec now:** `spec/cddl/00-common.cddl`: `SealedTo = [ kem_ct: kem-ct, sealed: bstr
  .size (16..65536) ]`. `spec/protocol.md` §3.3 gives no plaintext limit.
- **What actually goes through `seal_to`** (suite 0, both uses):
  - `passreach/v1/seal/rekey`: `enc(RekeyGrant)` = `[0, "rekey-grant", account_id (16),
    epoch (u32), urk (32), ask (32)]` = 100–104 bytes (epoch 0–23 → 100, up to 2^32−1
    → 104), so `sealed` = 116–120 bytes (`DeviceGrant`, `StoredGrant`, §8.2);
  - `passreach/v1/seal/vault-key`: the 32-byte `VK` (§12, `VaultKeyGrant`), so
    `sealed` = 48 bytes.
- **Code before this fix:** `MAX_SEAL_TO_PLAINTEXT_LEN` = 64 MiB.
  **Code now:** `MAX_SEAL_TO_PLAINTEXT_LEN` = 65 520, so `sealed` ≤ 65 536 — the CDDL
  cap — in `seal_to` and `open_from`; plus `seal_to_bounded` / `open_from_bounded` with
  a caller-chosen smaller plaintext bound, and the constants
  `limits::REKEY_GRANT_PLAINTEXT_MAX` (104) and `limits::VAULT_KEY_PLAINTEXT` (32).
- **Recommendation:** the **spec** tightens to the per-use sizes and the code's default
  stays at the generic cap:
  - CDDL: keep the generic `SealedTo` with `sealed: bstr .size (16..65536)` for
    future labels, and add `sealed-rekey-grant = [kem-ct, bstr .size (116..120)]` for
    `DeviceGrant` field 2 and `StoredGrant` field 2, and `sealed-vault-key = [kem-ct,
    bstr .size 48]` for `VaultKeyGrant`;
  - §3.3: "The plaintext is at most 65 520 bytes; each use states its exact size
    (§8.2: `enc(RekeyGrant)`, 100–104 bytes; §12: `VK`, 32 bytes), and the receiver
    checks it before opening."
  - C-03 (rotation) and SH-02 (sharing) call `open_from_bounded` with
    `REKEY_GRANT_PLAINTEXT_MAX` / `VAULT_KEY_PLAINTEXT`.
- **Reason:** the 64 MiB bound copied `aead_seal`'s and has no use: a grant is
  tiny. A tight decode bound in `pr-format` (which already enforces CDDL sizes on
  decode) refuses hostile 64 KiB blobs before the hybrid decapsulation (≈ 0.7 ms) runs,
  and the bounded open makes the same bound hold for a caller that skips the decoder.
  The code side changed now (the coordinator's alternative: "enforce the tighter CDDL
  caps now"); the spec side is this item.

### 4 (d) `AeadSealed.ct`: CDDL caps at 278 544, §3.2 and code allow 64 MiB + 16
- **Spec now:** `spec/cddl/00-common.cddl`: `AeadSealed = [ commit: hash32, nonce:
  nonce24, ct: bstr .size (16..278544) ]`, `sealed-key = [hash32, nonce24, bstr .size 48]`,
  `sealed-body = [hash32, nonce24, bstr .size (528..278544)]`. §3.2: `aead_open` step 1
  "16 ≤ len(ct) ≤ 64 MiB + 16"; "Limits: … plaintext ≤ 64 MiB". §2.4: "`sealed_body.ct` ≤
  278 544 bytes". `spec/cddl/50-local.cddl`: `LocalSealed.sealed` ct `.size (16..67108880)`.
- **What actually goes through `aead_seal`** (suite 0):

  | Use | Plaintext | ct bound | CDDL now |
  |---|---|---|---|
  | `wrapped_item_key`, `sealed_urk` (pw, recovery, PIN, PRF) | 32-byte key | 48 | `sealed-key` 48 ✓ |
  | `sealed_body` | `pad(enc(ItemBody))` ≤ 272 KiB | 528 … 278 544 | `sealed-body` ✓ |
  | `KeyEnvelope.sealed_identity` | `enc(IdentityKeys)` 166 B | 182 | `.size 182` ✓ |
  | `PairingPayload` (API field 3) | pairing hand-over | — | generic `AeadSealed` ≤ 278 544 |
  | `LocalSealed` (device keys, local index, rekey-pending) | ≤ 64 MiB (local index, §2.4) | 67 108 880 | own type ✓ |
  | attachment chunk (§6.8) | 64 KiB chunk of `pad(file)` | 65 552 | not a CDDL value (blob bytes) |

- **Code before and after this fix:** `MAX_PLAINTEXT_LEN` = 64 MiB for `aead_seal` /
  `aead_open` (needed by `LocalSealed`). **New:** `aead_seal_bounded` /
  `aead_open_bounded` take the caller's plaintext bound (≤ 64 MiB) and refuse a larger
  input with the usual single error **before** any key derivation; `limits::` carries the
  per-structure plaintext bounds (`SEALED_KEY` 32, `SEALED_BODY` 278 528,
  `IDENTITY_KEYS` 166, `AEAD_SEALED` 278 528, `ATTACHMENT_CHUNK` 65 536,
  `LOCAL_SEALED` 64 MiB).
- **Recommendation:** neither number is wrong; the spec should say which one applies
  where. **Spec side changes, code primitive stays:**
  - §3.2 "Limits": "plaintext ≤ 64 MiB is the bound of the primitive (needed by
    `LocalSealed`, §11). Each structure that carries an `aead_seal` output has its own,
    smaller bound in `spec/cddl/` (table in §2.4); a receiver enforces that bound when it
    decodes the structure and opens with it."
  - §6.8: "each chunk's `ct` is 16 … 65 552 bytes; a receiver opens chunks with that
    bound."
  - `PairingPayload`: give it its own size once C-07 fixes the payload (expected a few
    KiB: device keys, chain head, server identity), instead of the generic 278 544.
  - Callers (C-03 envelopes, C-04 records, C-07 pairing and local storage, C-12 chunks)
    use `aead_open_bounded` with the `limits::` constant of their structure.
- **Reason:** `LocalSealed` really needs 64 MiB, so lowering the primitive to 278 544
  would break local storage; raising the CDDL to 64 MiB would let a hostile server make a
  client hash and decrypt 64 MiB for any envelope. Per-structure bounds at the decoder
  (C-02 enforces CDDL sizes on decode) plus the bounded open keep both.

### 5 (e) The `aead_seal` prefix rule and its absence in `aead_open`
- **Spec now** (§3.2 "AAD rules"): "the AAD is always the encoding of a closed structure
  that begins with `[suite, struct_type]`, and never contains `commit`, `nonce` or `ct` of
  the seal it protects (ADR 0103). The AAD structures of suite 0 are: `RecordKeyAad`, …,
  `AttachmentChunkAad`." It does not say who checks it.
- **Code:** `aead_seal` refuses (`InvalidInput`) an AAD whose CBOR prefix is not an
  array of ≥ 2 elements with `suite` = 0 and a `struct_type` from `AAD_STRUCT_TYPES`
  (ADR 0543); `aead_open` does not check it.
- **Recommendation:** add to §3.2: "`aead_seal` MUST refuse an AAD that does not begin
  with `[suite, struct_type]` of a registered AAD structure. `aead_open` does not check the
  prefix: an AAD other than the one sealed fails the commitment, so the check would add
  no security and a second error path." And: "A new AAD structure is registered in this
  list and in the implementation in the same change."
- **Reason:** the asymmetry is correct (the critique agreed): the seal side is where a
  programming error (sealing under an unregistered or foreign AAD) can be stopped; on the
  open side the commitment already binds the exact AAD bytes.

### 6 (f) Signature length: ADR 0302 says ≤ 4731, spec and code say ≤ 4730
- **Spec now** (§3.4): "Signature length is 4635 … 4730 bytes (ADR 0107)."; CDDL
  `signature = bstr .size (4635..4730)`.
- **Code:** `SIGNATURE_MIN_LEN` 4635, `SIGNATURE_MAX_LEN` 4730 (low-S, ADR 0107); the
  RFC-level hazmat verifier (test-only) accepts up to 4731.
- **ADR 0302** (Verify step 1, format table, item 6): "4635 ≤ len(sig) ≤ 4731".
- **Recommendation:** no spec change. ADR 0302 carries a dated amendment (made on this
  branch) that PassReach's bound is 4730 per ADR 0107, and 4731 is the RFC 10073
  bound without the low-S rule, used only by the test-only RFC verifier.
- **Reason:** spec, CDDL, `docs/08` and code agree; only the older ADR's wording differs.

### 7 Threat model and ADR 0301: CPU data-independent timing (Arm DIT)
- **Status (2026-12-14): not confirmed.** The C-01 critique round 1 and fix round 1
  reported that on an Apple M5 with DIT off, `aead_open` with a low-entropy wrong key
  (every byte 0x08) is about 1 ns faster than with random keys, at about 1 050 ns per call
  (same sign on every seed, growing with √n, t_p99 ≈ −6…−10 at n = 100 000 and ≈ −9…−15 at
  n = 400 000, gone with DIT on). Those numbers were measured with a timing harness that
  chose the class input with a branch inside the timed region. On an Apple M4 that branch
  alone produced a systematic, √n-growing bias of about 0.2–0.5 ns with DIT on and off
  (ADR 0545, amendment 2026-12-14); with the corrected, branch-free harness the M4 shows no
  0x08 effect above the gate's detection floor (about 4 ns per call at n = 100 000, about
  1 ns at n = 400 000, measured with a planted delay on a loaded M4). The M5 result
  therefore cannot be separated from harness bias and is **not** listed as a confirmed
  operand-dependent effect of `aead_open`. The reported effect (about 1 ns) is at the
  gate's resolution, so the CI gate cannot decide it: a green `just crypto-timing` on an
  M5 does not rule it out. Before this item states it, it needs a dedicated M5
  re-measurement with the corrected harness: n ≥ 400 000, DIT off and on, only from runs
  whose harness control passes (procedure in ADR 0545, amendment 2026-12-14).
- **What stays true without the measurement:** Arm and recent Intel cores guarantee
  data-independent instruction timing only with a mode bit (Arm DIT, Intel DOITM) that
  browsers and WASM engines never set, so PassReach cannot exclude operand-dependent
  instruction timing in the browser; the timing tests can only bound it on the CPUs they
  run on.
- **Proposed text for `spec/threat-model.md` §7** (new residual risk):
  "**CPU timing of secret operands.** Arm cores (Armv8.4+) and recent Intel cores guarantee
  data-independent instruction timing only with a mode bit set (Arm DIT, Intel DOITM); other
  x86 cores give no such guarantee that web content could switch on. No browser and no WASM
  engine sets it, and native processes do not by default. PassReach's cryptography is
  written and reviewed to have no secret-dependent branches or memory accesses (comparisons
  and selections through `subtle`, such as `SymmetricKey::ct_eq`; ML-KEM through libcrux's
  portable backend, ADR 0301 and 0542, whose secret independence is a best-effort type-level
  check, not a proof), but cannot rule out sub-nanosecond operand-dependent instruction
  timing in the browser; the timing tests (ADR 0545) found none above about 4 ns per call at
  n = 100 000 (about 1 ns at n = 400 000) on the CPU measured with the corrected harness
  (Apple M4), and an earlier report of about 1 ns on an Apple M5 is unconfirmed. Exploiting
  such an effect would need an attacker who times the victim's own operations on the same
  core with sub-nanosecond resolution and many repetitions on a key the attacker cannot
  choose; browsers coarsen timers for web content. Accepted for v1."
- **Proposed addition to N6** (non-goals): "… beyond what browser isolation provides,
  **including operand-dependent instruction timing of the CPU (Arm DIT and Intel DOITM are
  not available to web content)**".
- **ADR 0301 open items** (added on this branch): WASM timing not measured; CPU
  data-independent timing (DIT) is never set in browsers or WASM; native clients could
  set it.
- **What E-01 and C-07 can and cannot do:**
  - **E-01 (extension) cannot** set DIT or DOITM: WASM has no instruction for it and the
    browser process does not expose it. It **can** keep secret-dependent work off the
    page (service worker / dedicated worker only, never a content script), keep the
    number of secret-key operations an attacker can trigger low (no oracle per page load,
    SCR-03 rule `prompt-no-oracle`), and rely on the browser's timer coarsening and
    site isolation for cross-origin attackers.
  - **C-07 (native clients: CLI, desktop, Android later) can** set DIT on aarch64 for the
    thread that runs `pr-crypto` (one `msr` instruction; Linux and macOS allow it at EL0;
    on Android/Linux also per thread). This needs a reviewed `unsafe` exception like
    `pr-test-dit` (ADR 0547) in a native-only crate, or a platform API. It **cannot** set
    DOITM on x86 (kernel MSR; Linux exposes no per-process switch as of 6.x).
  - Recommendation: decide in C-07 whether native clients set DIT around unlock and
    decryption (cost: a small slowdown on some cores; benefit: removes operand-dependent
    timing natively, whether or not the M5 report is confirmed). For the browser the
    residual risk above is accepted.
- **Reason:** no operand-dependent effect is confirmed, but the platform gives no
  guarantee without DIT/DOITM; any such effect would be small, need a co-located attacker
  with fine timers and repeated victim operations, and does not reveal a random key in any
  known way; the spec should state the residual risk rather than claim constant time
  without qualification.

## Edits proposed for the second spec job
- `spec/protocol.md` §4.1 (item 1), §3.2 (items 2, 4, 5), §3.3 (item 3), §6.8 (item 4),
  §15 row "Argon2id parameter set" (item 1).
- `spec/cddl/00-common.cddl` (item 3: `sealed-rekey-grant`, `sealed-vault-key`),
  `spec/cddl/70-api.cddl` (`DeviceGrant`, `StoredGrant` use `sealed-rekey-grant`),
  `spec/cddl/60-sharing.cddl` (`VaultKeyGrant` uses `sealed-vault-key`); vectors that
  carry a `SealedTo` with another size must be regenerated (none expected: the existing
  grants are real `RekeyGrant`s).
- `spec/threat-model.md` §4 N6 and §7 (item 7).
- `docs/08-protokoll-praezisierung.md` §3.1 (item 1).

## Edits made on the C-01 branch (not in `spec/`)
- Code: `MAX_SEAL_TO_PLAINTEXT_LEN` 65 520; `seal_to_bounded`, `open_from_bounded`,
  `aead_seal_bounded`, `aead_open_bounded`; module `limits` (items 3, 4).
- ADR 0545 corrected (timing effect, decision rule, DIT control) and amended 2026-12-14
  (harness bias, harness control, 0x08 effect unconfirmed); ADR 0547 (DIT helper, amended
  2026-12-14);
  ADR 0301 open items extended; ADR 0302 amendment (item 6).
- `docs/05-implementierungsplan.md`: KDF obligations in the C-07 and E-01 cards.
