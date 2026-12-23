# Security model

A reader's summary of the threat model and the security architecture, and an
honest account of what has been checked and what has not. Sources:
[spec/threat-model.md](../../spec/threat-model.md) (English, authoritative),
[docs/02](../02-bedrohungsmodell.md) (German original of the threat model),
[docs/03](../03-sicherheitsarchitektur-krypto.md) (German security
architecture) and [docs/08](../08-protokoll-praezisierung.md) (German protocol
precision, wins over 03). Where this page and those documents disagree, they
are right.

> **Read this first.** PassReach 0.1.0-alpha.1 has had **no external audit**.
> The packages merged in the alpha sprint of 2026-12-14 have had **no critique
> rounds and no security review**. Several protections described below are
> specified but not implemented yet (see [Known alpha gaps](#known-alpha-gaps)).
> Use test data only.

## Assets

| ID | Asset | Need |
|---|---|---|
| G1 | Vault content: passwords, notes, TOTP seeds, passkey private keys, attachments | confidentiality and integrity for decades (harvest now, decrypt later) |
| G2 | Vault metadata: item types, count, names, domains, times | confidentiality and integrity |
| G3 | Master password, Account Secret Key, recovery code | confidentiality |
| G4 | Key material: vault, item, identity and device keys | confidentiality, authenticity |
| G5 | Availability of the vault, also offline and when the server fails | high |
| G6 | Integrity of shipped software | high |
| G7 | Server configuration, account and device lists | integrity |

## Attackers

| ID | Attacker |
|---|---|
| A1 | Malicious or compromised server (full control of database, responses and timing) |
| A2 | Network attacker who records today and has a quantum computer later |
| A3 | Overlay operator or Tailscale control plane (can add nodes, get `ts.net` certificates) |
| A4 | Malicious web page (scripts, iframes, clickjacking, phishing domains) |
| A5 | Malicious Android app (later, Wave B) |
| A6 | Another browser extension |
| A7 | Thief of a locked device |
| A8 | Supply-chain attacker (dependencies, CI, store accounts, signing keys) |
| A9 | Malicious contributor |
| A10 | Family member with an own account and legitimate access to shared vaults |
| A11 | Automation inside an unlocked client (AI browser agent, script) |

## Security goals

| ID | Goal | Against |
|---|---|---|
| Z1 | The server learns no content and as little metadata as possible (account, device, vault and record ids, padded sizes, upload times) | A1 |
| Z2 | A malicious server cannot change, swap, inject, delete or roll back content unnoticed | A1 |
| Z3 | A malicious server cannot substitute keys, add devices or add memberships | A1, A3 |
| Z4 | A malicious server cannot weaken the password KDF and gets no offline password oracle usable without the ASK | A1 |
| Z5 | Everything that outlives a session is hybrid post-quantum protected | A2 |
| Z6 | Network access never replaces authentication; server authenticity is checked independently of TLS | A3 |
| Z7 | Credentials go only to the right origin, and every fill needs a user action in trusted UI | A4, A5, A6, A11 |
| Z8 | A locked device reveals nothing without password, biometrics or PIN; PIN attempts are hardware-limited | A7 |
| Z9 | Releases are signed, reproducible and verifiable | A8, A9 |
| Z10 | Shared vaults are separated cryptographically, not only by server ACL | A10 |
| Z11 | The vault stays readable when the server fails or disappears | G5 |
| Z12 | Crypto agility: algorithms are versioned and replaceable by re-wrapping | future cryptanalysis |

## Non-goals

| ID | Not protected |
|---|---|
| N1 | A fully compromised **unlocked** device (root malware, keylogger) |
| N2 | Hiding *that* someone uses PassReach, and access times, from the own server |
| N3 | Coercion |
| N4 | A weak master password **if** the attacker also has the ASK |
| N5 | Availability against the server itself (a malicious server can always refuse; Z11 limits the damage) |
| N6 | Micro-architectural side channels in the browser beyond browser isolation, including data-dependent CPU instruction timing |

## How the design meets the goals

| Mechanism | Goals | Where |
|---|---|---|
| Two-secret key derivation (password + 256-bit ASK): a stolen server database allows no offline password guessing | Z4 | [protocol.md](protocol.md#account), docs/03 §3 |
| KDF parameters inside the authenticated password envelope, envelope hash in the signed account chain, client floor m ≥ 64 MiB, t ≥ 3 | Z4 (attack BW07) | docs/08 §3.1 |
| Signed account chain from a client-created genesis; only devices in the chain can sign; the server cannot add devices or switch off security features (`security_state` instead of server feature flags) | Z3 (BW01–03, BW10) | docs/08 §3.3 |
| One AEAD object per item; AAD binds suite, vault, item, revision, kind and epoch; all metadata inside the AEAD body; padding to size steps | Z1, Z2 (BW04, BW05) | docs/08 §4.1 |
| Linear chain of signed commits with `state_root`; clients remember the head and detect rollback, fork, omission, injection and commits of revoked devices | Z2 | docs/08 §4 |
| Server identity key; every response signed; clients pin `server_id` from the invitation or kit | Z6 | docs/08 §7.3 |
| Hybrid KEM (ML-KEM-1024 + P-384) and hybrid signatures (ML-DSA-87 + ECDSA P-384), NIST level 5 with P-384 as the classical leg | Z5 | docs/03 §2 |
| One suite per version, suite id in every AAD and signed message, no legacy decryptors | Z2, Z12 (BW11/12) | docs/03 §1 |
| No network requests from decrypted fields (no favicons; computed sigils instead) | Z1 (BW06) | docs/09 §5 |
| Fill only after a user action in the popup; frame origin from the browser, not from the page; password only into fields that are `type=password` at fill time; save prompts never open by themselves | Z7 | docs/04 §6.2, docs/08 §6 |
| Keys stay in the Rust core; UI layers get handles; secrets in zeroizing types; constant-time comparisons | Z7, Z8 | docs/03 §12 |
| A key per shared vault, sealed to each member's pinned identity key and signed by the inviter | Z10 | docs/03 §8 (Phase 4, planned) |
| Local replica, export, emergency kit | Z11 | docs/03 §9 (replica persistence planned) |
| Signed, reproducible releases with a hash-based offline root | Z9 | docs/03 §13 (planned) |

The full mapping of the ETH Zürich attacks on Bitwarden (BW01–BW12, issue
10) to PassReach countermeasures is in
[spec/threat-model.md §6](../../spec/threat-model.md).

## Residual risks

Accepted and documented in [spec/threat-model.md §7](../../spec/threat-model.md)
(19 items). The ones contributors meet most often:

1. **Young post-quantum implementations.** No independently audited Rust
   ML-KEM or ML-DSA exists (December 2026). Mitigation: hybrid construction,
   differential tests against a second implementation, abstraction for quick
   replacement.
2. **First contact is trust on first use.** Fingerprints and QR codes must be
   compared when joining a server.
3. **Browser platform.** An extension cannot protect itself against another
   extension with full rights or a compromised browser.
4. **Metadata towards the own server** (record count, padded sizes, times,
   device ids) stays visible.
5. **Emergency-kit login without a second device** has no local state to
   detect a rollback; the device trusts the server on first sync and says so.
6. **"Revoke only" does not stop a device that knows the URK**; only rotation
   protects future data.
7. **Session tokens are not bound to the TLS channel.**
8. **Formats before the audit:** suite 0 is a draft; migration is promised.
9. **Composite signatures are not strongly unforgeable** (bytes are
   malleable); mitigated by never hashing or identifying by signature bytes.
10. **`seal_to` is unauthenticated and not key-committing**; every grant
    carries its own authentication.
11. **Self-written glue code** (composite signature, AEAD commitment, hybrid
    KEM use) has no published proof for its exact composition and needs
    external review before suite 1.
12. **CPU timing of secret operands** cannot be ruled out below the detection
    floor of the timing tests, in browsers in particular.

## What is checked, and what is not

### Checked (with the evidence that exists)

| Claim | Evidence | Limit |
|---|---|---|
| `pr-crypto` computes the specified primitives correctly | Known-answer vectors (Wycheproof, NIST ACVP, IETF RFC/draft vectors, own vectors) with byte-identical reports natively, in Node, Chromium and Firefox (`just crypto-vectors`) | vectors cover what they cover |
| `pr-crypto` agrees with independent implementations | 10 000-case differential tests against oracle crates (`ml-kem`, `libcrux-ml-dsa`, `rust-argon2`, and others) (`just crypto-diff`) | an oracle can share a bug |
| Tampering is rejected | negative tests: every changed byte gives `Error::Decrypt` or `BadSignature` | — |
| Parsers do not crash on hostile input | 33 cargo-fuzz targets in ten crates (`tools/fuzz/targets.toml`), among them the importers and the server's endpoints; all run in CI; `pr-format` met the one-hour criterion with 471 M runs and no finding | fuzzing finds bugs, it does not prove absence; the targets outside `pr-format` have only had short runs |
| The wire format matches the spec | valid and invalid vectors for every structure (counts in [protocol.md](protocol.md)), checked by the Python validator and by `pr-format` on four targets; `pr-format` agrees with the reference strict decoder | the spec itself is a draft |
| No secret-dependent timing above the detection floor | dudect-style timing tests with Arm DIT off and a DIT-on control (ADR 0545, 0547) | a harness bias was found after merge; the fix is a follow-up package; tests cannot prove absence |
| ML-KEM uses only the portable backend | `just simd-gate` inspects the binary | — |
| Test-only features do not reach production builds | `just crypto-feature-gate`, `just store-feature-gate`, `tools/ci/check-no-fake.sh` | — |
| Coverage | thresholds in `just coverage`: `pr-crypto` and `pr-format` ≥ 90 %, `pr-client` ≥ 90 % (also its fake), `pr-store` ≥ 85 %, `pr-i18n` ≥ 85 % | coverage is not correctness |
| Critique | `pr-crypto`, `pr-format`, the client contract and fake, the mock server, the extension key-holding and field-mark spikes went through independent critique rounds (security critique for 🔐 packages) and a pre-merge verification (plan §2.2) | reviewers were project agents, not external auditors |

### Not checked

- **No external audit** of anything.
- **No critique or security review of the alpha sprint code:** `pr-account`,
  `pr-vault`, `pr-store`, `pr-sync`, the real `pr-client`, `pr-wasm` real
  bindings, `pr-cli`, `passreachd`, the extension shell, the real core in the
  extension and basic fill.
- **`just ci` has not been run on `main` after the sprint merges.** Fuzzing
  and coverage of the sprint code were deferred.
- **Attack-server tests (T-01) cover the native client only.** `just
  attack-test` runs a malicious server against the real client; the browser
  transport is not covered. The client loads no snapshots yet, so an
  incomplete snapshot is only checked with `pr_vault::verify_snapshot`. The bugs it found are the ignored tests in
  `tools/evil-server/tests/attacks/known_failures.rs`.
- **The 24-hour soak run has not been done.** `just soak` (T-02, three real
  clients with kills and network trouble) has run for minutes at a time only.
- **No phase critique** at checkpoint G0 or later; the spec is not frozen.
- **No memory-residue test** of the real client after `lock()` (C-07
  acceptance criterion).
- **No proof** of the composite constructions; they need external review
  before suite 1.

## Known alpha gaps

From [docs/STATUS.md](../STATUS.md) ("Alpha sprint") and
[docs/START.md](../START.md) (German), confirmed in the code on 2026-12-14.
Each must be closed before real data:

| Gap | Effect | Specified behaviour |
|---|---|---|
| Vault replicas are not persisted | unlocking needs the server; the extension forgets the account on browser restart or reload; unsynced edits are lost when the process ends (the CLI syncs after every `add`/`edit`/`rm`) | local replica in `pr-store` (docs/08 §10) |
| One-shot CLI commands log in every time | with default rate limits the server locks the CLI out after a few commands; local tests run the server with `--no-rate-limits` | CLI agent process holding the session (docs/04 §5) |
| The client does not verify server response signatures | a network attacker or a different server could feed responses; only `server_id` is compared with `GET /v1/server`. Vault content stays end-to-end encrypted and commits are still verified | every response verified against the pinned `SRV_sig` (docs/08 §7.3) |
| Extension KDF: password copies in JavaScript strings | cannot be wiped; the KDF instance itself is zeroed and discarded (ADR 0696) | Firefox worker path to verify |
| Account Secret Key in a 0600 file (`<data-dir>/slots/`) | the ASK is protected only by file permissions | OS keychain (docs/03 §11) |
| Server key unencrypted in `passreachd.sqlite3` (mode 0600) | anyone who can read the file can impersonate the server | wrapped key, optionally TPM or systemd credentials (docs/03 §11) |
| Pairing and blobs not persisted on the server | pairing and attachments are unusable | S-03, C-12 |
| No TLS; server listens on loopback only | local testing only | TLS via `tailscale serve` or own rustls termination (docs/04 §9) |
| Master password not NFKC-normalised | avoid non-ASCII passwords | NFKC (spec/protocol.md §4.1) |
| Extension key holding is the simplest variant (URK in background memory, keep-alive, idle lock) | a background restart locks; no PIN unlock | ADR 0310 split holding on Chromium |
| Matching is exact host only, done in the extension | no "related" section, no PSL | `pr-match` (C-08) |
| Firefox not re-tested with the real core | unknown | E-11 |

Not present at all in the alpha: PIN and passkey unlock, device pairing,
TOTP, attachments, sharing, import and export, key rotation, recovery,
saving new logins from a page, filling in iframes and shadow DOM. All are
planned; see [ROADMAP.md](../../ROADMAP.md).

## Reporting a vulnerability

See [SECURITY.md](../../SECURITY.md). Do not open a public issue for a
security problem.
