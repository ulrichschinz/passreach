# Status

Working log of the implementation of `docs/05-implementierungsplan.md` (Wave A, target: checkpoints G2A and G3).
If your context starts fresh: read this file first, then continue with the first package that is not `done`.

States: `open` · `building` · `in critique` · `done`. Dates are ISO.

## Checkpoints

| Checkpoint | State | Date |
|---|---|---|
| G0 | open | |
| G1 | open | |
| G2A | open | |
| G3 | open | |

## Packages

| Package | State | Critique rounds | Open findings | Date |
|---|---|---|---|---|
| F-00 Tools | building | – | | 2026-12-11 |
| F-01 Repo and CI | done (merged) | 3 | Round-3 Major (third-party licence globs) fixed by the coordinator and verified with the critic's test. Open: push, first CI run, branch protection, DCO (owner); `vectors`/`soak` placeholders | 2026-12-12 |
| F-02 Spec draft | done (merged) | 4 + 4 | 134 structures, 204 valid / 1029 invalid vectors; SCR-01, SCR-02 and SCR-03 applied (SCR-03 after four critique rounds of its own). Not yet frozen (G0): a second spec job collects SCR-04/05/06 and the C-01/C-02 spec points | 2026-12-12 |
| F-03a ML-KEM primary | done (merged) | 2 | libcrux-ml-kem primary, portable-only on native (NEON gate in `spikes/f03a/ci/`); ml-kem oracle. Open: x86_64/Android builds, KeyGen timing, T1 follow-up before any fallback A (ADR 0301) | 2026-12-12 |
| F-03b Composite signature | done (merged) | 2 | Coverage of the spike glue 82.99 % (C-01 must reach 90 %); C-01 requirements in ADR 0302 | 2026-12-11 |
| F-03c seal_to | done (merged) | 3 | HPKE variant A on an own `hpke::Kem` over libcrux; gates 1 and 3 for that `Kem` are C-01 obligations (ADR 0303) | 2026-12-11 |
| F-03d Argon2id timings | done (merged) | 2 | m = 256 MiB, t = 3, p = 1 (≤ 0.48 s p95 on the slowest target). KDF in a separate discarded WASM instance with stack clearing (security requirement for C-01/E-01); Android gate before Wave B (ADR 0304) | 2026-12-12 |
| F-03e AEAD key commitment | done (merged) | 2 | Minor: WASM harness cannot check `rejected_at` (covered by Rust and Python). Spec change to 08 §2 and AAD fixes pending as SCR before G0 (ADR 0305) | 2026-12-11 |
| F-03f Deterministic CBOR | done (merged) | 2 | Own strict codec (no deps, no_std); 0 disagreements with 1181 spec vectors and 200 000 mutated inputs vs the reference decoder. C-02 must run the 1-hour fuzz (incl. `structured`) and the vectors on wasm32 | 2026-12-12 |
| F-03g Extension key holding | in critique (queued) | 2 | Fix round 2 done: offscreen holder hardened (38 hook variants refused or blind), exactly one top-level offscreen document bound by documentId, PIN attempts serialised, 15-minute default lock, sleep/resume guard, claims in ADR 0310 qualified, extension-page gap restated with measured consequences, proposal SCR-06. Security critique round 3 queued (weekly usage budget). Owner question: PIN policy | 2026-12-12 |
| F-03h Field mark → popup | fixing (paused) | 2 | Round 2: 1 blocker, 4 majors. Fix round 2 mostly committed (popup lock independent of the opener check, constant reply before the popup opens, explicit-selection rule, benign pages keep their marks, ADR 0311 and SCR-04 updated); paused at the weekly usage limit during its final harness run (results uncommitted) | 2026-12-13 |
| F-03i Passkey PRF unlock | on hold (owner) | 2 | Fix round 2 done (14 of 14 mutants caught; deleted slot shown to linger on disk; setup refuses authenticators that give the same PRF output without user verification). Result of the spike: PRF unlock would need a hardware security key on every platform, could not be offered in Firefox without a sealed slot on disk, and revoking it means deleting the passkey, which for a non-resident credential means resetting the key. Coordinator recommendation: drop PRF unlock from Wave A, keep ADR 0312 and SCR-05 as the record. No further critique round until the owner decides | 2026-12-12 |
| F-04 Client contract + fake | in critique | 2 | Fix round 2 done: fill mode chosen in trusted UI limits the payload, payment data needs its own confirmation, passkey user verification only from a proof, device name and platform in the API, passkey list checks the origin, contract suite has a clock (102 tests), 122 mutants with 2 equivalent survivors, `just ci` green. Critique round 3 queued (weekly usage budget) | 2026-12-12 |
| F-05 Server contract + mock | fixing | 1 | Fix round 1 done: skips are fatal, mock loopback-only with control header, Content-Type enforced, 109 contract tests, mutation survivors only on 3 documented defensive paths. Next: align with SCR-03 once the spec branch is merged, then critique round 2 | 2026-12-12 |
| F-06 Vector harness | done (merged) | 1 | `just vectors`: one checker, native and wasm32-wasip1 in Node, Chromium, Firefox, byte-identical reports, negative control on every target; pinned spec inventory (134 structures, 199 valid, 1014 invalid: change `spec_manifest::PINNED` with SCR-03); registration check for every vector file; external harnesses in `tools/vectors/external.json` (C-01 registers `crypto-vectors` there; C-02 moves onto the harness at merge). Suites must be deterministic (no randomness, clock, HashMap). Not yet run in hosted CI | 2026-12-12 |
| D-01 Design tokens + pattern book | done (merged) | 4 | 113 tokens, pattern book with all popup states, 193 Playwright tests per browser, axe clean. After round 4 the coordinator merged with one targeted fix, checked with the critic's probe (201 hostname cases, 0 readable forms that UTS 46 forbids). Written requirements in ADR 0447 for C-08/E-03: UTS 46 round trip in the core, skeleton check against saved hosts and top domains (valid look-alikes such as `gọọgle` are still shown readable), waiting state on guarded buttons, confirmation layout at 200 %. No fold on locking (ADR 0445) | 2026-12-12 |
| D-02 pr-sigil | done (merged) | 1 | 99.3 % coverage; vectors native+WASM (WASM not yet in CI, F-06). Tile-colour bias accepted as specified (ADR 0405) | 2026-12-12 |
| I-01 Languages | done (merged) | 2 | 198 messages de/en (150 + 48 component texts from D-01), one source for Rust and TS (golden file), wording check incl. Du-form, terms, Duden ellipsis. Still to add: 19+ texts listed by F-04 (`crates/pr-client/pending-messages.md` on its branch) | 2026-12-12 |
| T-03 Test sites | done (merged) | 3 | 81 form + 20 attack pages on `.test` hosts; SCR-02 (fill rules) to apply before E-05. Tooling fixes merged (check fails closed, fixed ports, busy-port report, README: scoring, auto-send, `existing`). Open: `trigger` key for fill cases, loot-script check (both for T-04); Firefox pass not in `check.mjs`; a missing browser binary fails with a stack trace instead of a clean message | 2026-12-12 |

| C-01 pr-crypto | fixing (paused) | 1 | Round 1: construction sound, gate 3 of ADR 0303 passed; 4 majors outside the cryptography. Fix round 1 mostly committed on the branch (typed labels, per-use bounds, test gaps, SIMD feature check, fuzz vet store, proposal SCR-07); paused at the weekly usage limit before its final gates and report | 2026-12-13 |
| C-02 pr-format | in critique | 1 | Fix round 1 done: secrets are length-only in Debug and wiped on drop (four secret types, redaction test over all vectors); pr-format enforces every rule one decoded structure decides (32), the 18 hash/state parts are handed to C-03/C-04 through `tools/vectors/handed-off-rules.json`, checked in `just vectors` once the owner crate depends on pr-format; vectors on the F-06 harness (2428 cases, 5 targets); tight per-structure size bounds; coverage 96.74 %. Next: apply SCR-03 after the spec merge, then security critique round 2 | 2026-12-12 |
| T-03b Held-back pages | done (not merged, on purpose) | 2 | 22 form + 5 attack pages on branch `t03b-heldback-pages`; it must never reach main. Round 2 passed. Open minors for T-04: reason for the Mehlwerk e-mail classification, less common hiding methods, a CI path guard against `tests/sites-heldback/` on main | 2026-12-12 |

Later packages are added when their batch starts (plan §10).

## Needs the home server / owner

- **Save prompt (SCR-03), decision:** to keep the save prompt from revealing stored passwords to a page, either (A) it opens automatically on every detected login, including typed logins to sites already saved ("already saved"), or (B) it never opens automatically: toolbar badge only, the popup compares when the user opens it. B is written into the spec as the default (recommended by the critique and the coordinator); A is documented in SCR-03.
- **PIN policy (F-03g), decision:** in Firefox and in the Chrome fallback the PIN slot has no extra secret, so script that gets into an extension page could guess a 6-digit PIN offline in about 1.2-2.3 core-days (8 digits: about 115-230 core-days; "one word", which the spec allows, is weaker than 6 digits). Options: keep 6 digits; require at least 8 digits or a passphrase (proposed); do not offer PIN unlock there.
- **F-03i, decision 0 (first):** keep passkey PRF unlock in Wave A at all? See the F-03i row; recommendation: drop it (PIN and master password unlock remain). Decisions 1 and 2 below only matter if it stays.
- **F-03i, decision:** PRF unlock with synced passkeys or over hybrid transport is protected only by classical cryptography on the provider's side (deviation from goal Z5). Default until decided: device-bound passkeys only, no hybrid transport. Alternative: allow synced passkeys with a notice.
- **F-03i, decision 2:** PRF unlock stores a sealed slot on disk, and a deleted slot stays readable in the profile files. In Firefox this contradicts the decision that nothing key-related is on disk (ADR 0310). Default until decided: PRF unlock is off in Firefox.
- **F-03i, manual test:** before PRF unlock is enabled, the checklist `spikes/f03i/MANUAL.md` (branch spike/f03i-passkey-prf; about 45 minutes per Mac for both browsers) must be run with real authenticators, after critique round 2 has confirmed it.

## Spec change package SCR-01 (applied)

`docs/scr/SCR-01-spike-and-spec-results.md` is applied to `08`, `02` and the C-03 card. Earlier notes below are kept for history.

## Spec change package (SCR) to prepare before G0 (history)

Collects every change to `08` coming from the spikes: ADR 0302 (signature-free hashes, low-S, context "passreach/v1", label prefix of `server-response`), ADR 0303 (32-byte KEM seed, grant authentication, `info` rules), ADR 0305 (AEAD HKDF info with nonce and AAD digest, AAD struct types).

Cross-document amendments still to apply (from the F-03c critique round 2): ADR 0111 / `spec/protocol.md` §8.2 must require that a rotation grant's epoch is the latest `identity_rotate` in the verified chain and higher than the device's current epoch; ADR 0301 now states the 32-byte hybrid seed (done).

## Spec change packages SCR-02 and SCR-03 (applied, merged 2026-12-12)

- `docs/scr/SCR-02-matching-and-fill-rules.md` (ADRs 0202-0207) is applied to `04`, `07`, `08` and mirrored in `spec/protocol.md` §13.
- `docs/scr/SCR-03-api-edge-cases.md` with ADR 0123: 17 API edge cases plus the findings of four critique rounds (retry rules, signed event-stream errors, blob authorization, rate limits per device and source with a failure bucket and a signing budget, consistent reads, snapshot rules incl. `SnapshotUnexpected`, fresh item id on re-creation, save prompt rule `prompt-no-oracle`). After four rounds the coordinator merged with the round-4 wording fixes, each checked against the requested text. Vectors: 134 structures, 204 valid, 1029 invalid; the bytes of all vectors with genesis commits changed.
- SCR-03 ends with change lists that are now work items: F-05 (19 items), S-xx, F-04, C-03/C-06, C-02, C-12, T-01, E-03, E-06, C-08, T-03/T-03b/T-04 (expectation format version 2; nine cases change).
- Owner decision pending: save prompt option A or B (B is in the spec).

## Spec proposals not yet applied (on spike branches)

SCR-04 field mark and popup (F-03h), SCR-05 passkey PRF unlock (F-03i, on hold), SCR-06 extension key holding (F-03g). Further spec points for a second spec job before G0: from C-01 (KDF memory 256 MiB in §4.1, AAD length cap, CDDL caps of `SealedTo.sealed` and `AeadSealed.ct`, prefix rule, signature length wording, DIT finding for the threat model) and from C-02 (ADR 0528: response byte limits, id-map limit, `rule_id` on every rule vector, one rule per rule vector, cddl tool defects, writer guidance), plus F-04's two protocol questions (pairing reject message; device id on recovery login).

## Paused since 2026-12-13 00:17

The 7-day usage window reached the owner's 90 % guard. All agents are stopped; work resumes after the reset on Thursday 2026-12-17 23:00. Order of work then: finish the C-01 and F-03h fix rounds; apply SCR-03 to C-02 and F-05; critiques for C-01, C-02, F-03g, F-03h, F-04, F-05; test-site expectations (format 2); second spec job (SCR-04 to SCR-07 and the open spec points).

## Orchestration note

Builders and all security and design critiques run on Opus 5.5; low-risk critiques and re-checks on Sonnet 5.5. A local usage watcher (untracked, `.claude/limit-watch/`) pauses all agents at 90 % of the 5-hour or 7-day limit and resumes them after the reset.

## Prepared outward steps (not executed)

1. Create the GitHub remote and push `main`; watch the first CI run (Linux: Firefox deps, hash-pinned reuse).
2. Branch protection on `main`: require status `CI passed`, linear history, no force push.
3. Fill `TODO(owner)` in `SECURITY.md` and `CODE_OF_CONDUCT.md`; decide how DCO is enforced; add `repository` to `Cargo.toml`.
4. Confirm the licence pointer for the RFC 10073 test vectors (`LicenseRef-IETF-Trust-Legal-Provisions`, ADR 0009).
