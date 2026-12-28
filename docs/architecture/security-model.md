# Security model

A reader's summary of the threat model and the security architecture, and an
honest account of what has been checked and what has not. Sources:
[spec/threat-model.md](../../spec/threat-model.md) (English, authoritative),
[docs/02](../02-bedrohungsmodell.md) (German original of the threat model),
[docs/03](../03-sicherheitsarchitektur-krypto.md) (German security
architecture) and [docs/08](../08-protokoll-praezisierung.md) (German protocol
precision, wins over 03). Where this page and those documents disagree, they
are right.

> **Read this first.** Project agents reviewed the code of PassReach
> 0.2.0-alpha.1 independently of its authors several times up to 2026-12-24;
> there was **no external audit**. Several protections described below are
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
| Local replica, export, emergency kit | Z11 | docs/03 §9 |
| Signed, reproducible releases with a hash-based offline root | Z9 | docs/03 §13 (planned) |

The full mapping of the ETH Zürich attacks on Bitwarden (BW01–BW12, issue
10) to PassReach countermeasures is in
[spec/threat-model.md §6](../../spec/threat-model.md).

## Residual risks

Accepted and documented in [spec/threat-model.md §7](../../spec/threat-model.md)
(21 items). The ones contributors meet most often:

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
- **No critique round per package for the code merged since 2026-12-14:**
  `pr-account`, `pr-vault`, `pr-store`, `pr-sync`, the real `pr-client`,
  `pr-wasm`, `pr-cli`, `passreachd` and the extension. Instead project agents
  reviewed all of it together, by topic, several times up to 2026-12-24; what
  they found is fixed or in the table below.
- **Long fuzzing** (`just fuzz-long`) of the targets outside `pr-format` has
  not been done, and coverage was not measured on the current state.
- **Attack-server tests (T-01) cover the native client only.** `just
  attack-test` runs a malicious server against the real client; the browser
  transport is not covered. The client loads no snapshots yet, so an
  incomplete snapshot is only checked with `pr_vault::verify_snapshot`.
- **The 24-hour soak run** (`just soak`, T-02, three real clients with kills and
  network trouble) is clean (2026-12-27). It does not run the extension.
- **No phase critique of its own** at checkpoint G0; the reviews of the release
  candidate (2026-12-24 to 2026-12-26) stand in for it. No external audit.
- **No memory-residue test** of the real client after `lock()` (C-07
  acceptance criterion). What the CLI reads and shows is tested
  (`fdio::tests::nothing_stays_in_memory`, ADR 0831).
- **No proof** of the composite constructions; they need external review
  before suite 1.

## Known alpha gaps

Checked row by row against the code on 2026-12-24. The working log is
[docs/STATUS.md](../STATUS.md); what the gaps mean in use is in
[handbook chapter 8](../handbook/en/08-security-guide.md#alpha-deviations).

| Gap | Effect | Specified behaviour |
|---|---|---|
| The extension keeps the Account Secret Key unencrypted in the browser profile (`storage.local`) | whoever can read the profile has the ASK and the encrypted vault; only the master password is left | stated residual risk (docs/08 §10); disk encryption helps |
| The browser does not wipe what the extension replaces: after a password change the old password envelope and the old sealed copy of the device keys stay in the files of the browser profile (found in Chromium and Firefox in the review of 2026-12-24) | the *old* password and the profile, or a later copy of it, open everything on the device, also after new keys: the device keeps its device keys, and these open the present vault keys. New keys only keep later changes from an earlier copy of the device that renewed them | stated residual risk ([threat model §7](../../spec/threat-model.md) no. 20, ADR 0830); disk encryption helps, or removing that browser with new keys and setting it up again in a new profile. A cure needs a change of the store or of the protocol |
| `passreach`, `passreach-admin` and `passreachd` never leave a core file, and on Linux other programs without root rights cannot read their memory (ADR 0825). Not covered: a crash dump of the browser, swap and hibernation | what is in memory can reach the disk that way | stated residual risk (threat model §7 no. 21); disk encryption helps, swap included |
| Outside macOS the CLI keeps the Account Secret Key in a 0600 file (`<data-dir>/slots/`) | protected only by file permissions; macOS uses the login keychain (ADR 0695) | OS keychain (docs/03 §11) |
| Without `--seed-key` the server's signing seed is unencrypted in `passreachd.sqlite3` (mode 0600); `passreachd` warns at the start, and both install scripts set a seed key (ADR 0694) | anyone who can read the file can impersonate the server | always wrapped, optionally by a TPM (docs/03 §11) |
| `passreachd` has no TLS of its own and refuses to listen on anything but loopback | needs `tailscale serve` or another front end | own rustls termination as an option (docs/04 §9) |
| The master password passes through JavaScript strings in the extension | copies cannot be wiped; the KDF instance itself is zeroed and thrown away (ADR 0544, 0696) | no way known in a browser |
| The extension holds the URK in the background's memory while unlocked, with an idle lock | a restart of the background locks the vault; no PIN and no platform key | split holding (ADR 0310) |
| The never-save list and the equivalent domains are only in memory | gone after a restart of the browser | a sealed place on disk (needs an SCR) |
| After a server restore an account waits until every device has stated its heads, or a person ends the wait (SCR-18, SCR-20) | new changes stay on the devices until then | intended; a lost device has to be released by hand |
| The session agent of the CLI is unix only | elsewhere every command asks for the master password and signs in | an agent on every platform (docs/04 §5) |

Closed since the first version of this table (2026-12-14):

| Former gap | Now |
|---|---|
| Vault replicas not persisted | the replica and unsent changes are on disk before a change is reported, and unlocking works without the server (ADR 0720 to 0722, 0725) |
| One-shot CLI commands log in every time | session agent (`passreach unlock`), with the default rate limits on |
| Server response signatures not verified | every answer is checked against the pinned server key, bound to its request (`pr-sync`, `verify_response`; one test for each part in `answer_tests.rs`). Unsigned by design: the content of a blob, whose hash is in the item; the event stream, which is only a hint; and a `503` before sign-in |
| Pairing and blobs not persisted on the server | both are in the database and in backups |
| Matching by exact host in the extension | `pr-match` with the Public Suffix List and all match modes; another site of the same domain needs a confirmation |
| Firefox not tested with the real core | the browser tests run in Chromium and Firefox on the real client |

Not in this version: PIN and platform-key unlock, sharing between accounts,
and the Android app. See [ROADMAP.md](../../ROADMAP.md).

## Reporting a vulnerability

See [SECURITY.md](../../SECURITY.md). Do not open a public issue for a
security problem.
