<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

# PassReach roadmap

> **PassReach is an alpha (0.1.0-alpha.1).** There has been no external audit and
> no security review of the code merged in the alpha sprint of 2026-12-14. Use
> test data only: no real passwords, no real accounts. See
> [Known alpha gaps](#known-alpha-gaps) and [SECURITY.md](SECURITY.md).

This roadmap is the English summary of the implementation plan
[`docs/05-implementierungsplan.md`](docs/05-implementierungsplan.md) (German), the
product scope and parity matrix
[`docs/07-produkt-und-paritaet.md`](docs/07-produkt-und-paritaet.md) (German) and
the working log [`docs/STATUS.md`](docs/STATUS.md). Where this file and those
documents disagree, they win; please open an issue so this file can be fixed.

What has been released so far is listed in [CHANGELOG.md](CHANGELOG.md). How to try
the alpha: [`docs/START.md`](docs/START.md) (German quick start) and the
[handbook](docs/handbook/en/index.md). How the parts fit together:
[`docs/architecture/`](docs/architecture/overview.md).

State of this file: 2026-12-14.

## Contents

- [Waves, phases and checkpoints](#waves-phases-and-checkpoints)
- [Where we are](#where-we-are)
- [Current priority (from 2026-12-14)](#current-priority-from-2026-12-14)
- [How a package is built](#how-a-package-is-built)
- [Work packages](#work-packages)
- [Feature list (parity with Bitwarden)](#feature-list-parity-with-bitwarden)
- [Known alpha gaps](#known-alpha-gaps)
- [Deferred tests and reviews](#deferred-tests-and-reviews)
- [Open owner decisions](#open-owner-decisions)
- [Out of scope](#out-of-scope)

## Waves, phases and checkpoints

The work is split into two **waves**. Wave A is everything except Android; wave B
is the Android app and starts at the earliest after checkpoint G1. Sharing and the
1.0 release come after both.

| Wave | Phase | Goal | Checkpoint and its criteria |
|---|---|---|---|
| A | 0 Foundation | Tools, repository, specification, spikes, contracts with fakes, design basis | **G0:** specification, CDDL and vector harness frozen; the fake client runs as WASM; the mock server runs; the UI pattern book is accepted |
| A | 1 Walking skeleton | Real cryptography, server and CLI end to end; UI shells | **G1:** two CLI devices: account, pairing, offline conflict, snapshot; the attack server (T-01) is fully detected; a 24-hour soak run without divergence; `passreachd` runs behind `tailscale serve`; extension shell (E-00) accepted |
| A | 2A Extension | Extension for Chromium and Firefox ready for daily use, CLI complete | **G2A:** every row marked "wave A" in the [feature list](#feature-list-parity-with-bitwarden) met; the UX bar of `docs/07` §3 met; Bitwarden import; T-04 and T-01 green; four weeks of daily use without data loss |
| A | 3 Operations and hardening (in parallel from G1) | Install package, backup, two nodes, key rotation, recovery, fuzzing, reproducible builds, release signatures | **G3:** restore and failover tested automatically; security evidence runs in CI |
| B | 2B Android | Android app | **G2B:** criteria of `docs/04` §7.3 |
| – | 4 Sharing | Shared vaults, contacts | **G4:** family test with three accounts |
| – | 5 Release 1.0 | External audit, publication | **G5:** audit report published, findings fixed |

"Safe and stable", a condition for every checkpoint (`docs/05` §2.5):

- **Soak run (T-02):** three clients, random operations (create, edit, delete, go
  offline, kill the process, restart the server) for 24 hours; at the end the same
  `state_root` on every device, no lost field value, no crash.
- **Attack server (T-01):** every scenario is detected and leads to the state
  "server not trusted", never to accepting the data.
- **No crashes:** fuzzers run without findings; no panic in the core on bad input.
- **Restart safety:** killing the process at any point of a write leaves a
  consistent local store (kill tests).

Long runs (24-hour soak, hours of fuzzing) run on a dedicated machine and their
reports are committed; hosted CI runs a short version on every merge.

## Where we are

| Checkpoint | State |
|---|---|
| G0 | open: the specification is a draft and not frozen yet |
| G1 | open |
| G2A | open |
| G3 | open |
| G2B, G4, G5 | not started |

Phase 0 is nearly done (all packages built and critiqued except the frozen
specification and one spike on hold). On 2026-12-14 the project owner chose **a
usable alpha first and tests afterwards**: a set of phase 1 and phase 2A packages
was merged onto `main` in reduced form **without critique rounds**. The result is
0.1.0-alpha.1: a local server, a CLI and a browser extension that work end to end
with test data. The next step is to try the alpha, then work through the
[current priority list](#current-priority-from-2026-12-14), which closes most of the
[known gaps](#known-alpha-gaps), and run the deferred tests and reviews.

## Test phase (from 2026-12-16)

The full `just ci` passes on macOS and x86_64 Linux (2026-12-15). The project
owner now tests PassReach in daily use ([docs/TESTING.md](docs/TESTING.md))
before anything else. Open decisions keep their defaults, and the hardening
round and G0 come after the first test results. See `docs/STATUS.md`
"Test phase".

## Current priority (from 2026-12-14)

On 2026-12-14 the project owner set a priority list for the work after the alpha
sprint (`docs/05` §0). Its goal is to make PassReach fit for daily use as the main
password manager of a self-hosted installation. These packages come **before** the
remaining waves and phases below. The order follows the ranking of `docs/05` §2.4:
keeping data and security first.

| Rank | Package | Content | Known gap it closes | State |
|---|---|---|---|---|
| H-1 🔐 | Local storage | Replica, pending changes (outbox) and sync state in `pr-store` (SQLite on native clients, IndexedDB in the extension), encrypted as `docs/08` §10 specifies; the vault opens offline; nothing is lost on restart | vault replicas are not persisted; the extension forgets the account on restart; unsynced edits are lost | partly done (step 1: verified commit pages kept in `client.sqlite3` and replayed on unlock, fail closed; open: outbox, offline unlock, extension not wired) |
| H-2 🔐 | Import and export | Bitwarden JSON import (plain and password-protected) in `pr-import`, mapping every item type and reporting what was not taken over; encrypted full export from PassReach and re-import; CLI `passreach import` and `passreach export` | no import or export | partly done (Bitwarden JSON import, plain and password-protected: `passreach import --bitwarden`; cards and identities come in as notes; open: encrypted PassReach export and re-import) |
| H-3 | Server backup and operations | `passreachd backup` and `restore` (consistent, encrypted SQLite snapshot), a backup schedule, a systemd unit, running behind `tailscale serve`; a test that a backup can be restored | no server backup or restore yet | partly done (`passreachd backup-key`, `backup`, `restore`, systemd units; open: units not run on a real host, restore hardening) |
| H-4 🔐 | Extension security | Security critique and fixes of filling (origin, frames, redirects); client check of the server's response signatures; Argon2id in a separate, discarded instance (ADR 0304/0544); Account Secret Key in the keychain; server key stored wrapped | fill not yet critiqued; no response signature check; Argon2id in the core instance; Account Secret Key as a file; server key unencrypted | partly done (H-4a: client checks `PassReach-Server-Sig`, fill refuses foreign and http form targets; H-4b: server seed wrapped with `--seed-key`, CLI secret key in the macOS keychain; open: Argon2id isolation in the extension, ADR 0696) |
| H-5 | CLI session | A short-lived session, so that `passreachd` runs with its default rate limits | one-shot commands logged in every time and needed `--no-rate-limits` | partly done (`passreach unlock` / `lock` agent, read commands without a new sign-in, default rate limits; open: writes still sign in per command, unix only, idle timer ignores sleep) |
| H-6 | Format stability | Checkpoint G0 (freeze specification and contracts) and a migration rule: every later format change ships with a tested migration | the specification is a draft; formats may change without migration | partly done (versioned SQLite migrations with fixtures, G0 freeze list and guard `just g0-freeze`; open: guard and list not yet frozen themselves) |

Not in this list and still open: the mobile app (wave B), pairing through the
mailbox, and attachments on the server.

## How a package is built

Every work package goes through build, critique and fix (`docs/05` §2.2; the short
version for contributors is in [CONTRIBUTING.md](CONTRIBUTING.md)):

1. **Build:** code and tests that meet the done criteria (`just ci` green, lints,
   coverage of at least 85 %, 90 % for `pr-crypto`, `pr-format`, `pr-vault` and
   `pr-account`, texts in German and English).
2. **Critique:** a fresh reviewer who did not see the build runs everything and
   tries to break it. Packages marked 🔐 also get a security critique against the
   threat model (`docs/02`), packages marked 🎨 a design and usability critique.
3. **Fix** all blockers and major findings, then critique again, until a round
   finds none.

A merge request names the security goals of `docs/02` it touches and every
deviation from the specification; a deviation needs a spec change package (SCR,
[`docs/scr/`](docs/scr/)).

## Work packages

States used below:

| State | Meaning |
|---|---|
| **done** | built, passed critique, merged on `main` |
| **alpha** | merged on `main` in the alpha sprint **without critique**; "partial" means only the part described is there |
| **in progress** | being worked on |
| **on hold** | waiting for an owner decision |
| **planned** | not started; see the plan for the full card |

Sizes and full acceptance criteria are in `docs/05`. 🔐 = security critique
required, 🎨 = design critique required.

### Phase 0 — Foundation

| ID | Package | What it delivers | State |
|---|---|---|---|
| F-00 | Tools | Development tool chain, `docs/dev-setup.md`, `justfile` | done |
| F-01 | Repository and CI | Monorepo, Cargo workspace, licence files with SPDX headers and `reuse lint`, CI workflow (actions pinned by commit) | done; first hosted CI run and branch protection wait for the public repository |
| F-02 🔐 | Specification draft | `spec/protocol.md`, `spec/api.md`, CDDL for every structure, labels, errors, threat model, test vectors | done as a draft; SCR-01 to SCR-04, SCR-06, SCR-07 and SCR-08 applied; **not frozen** (G0) |
| F-03a 🔐 | Spike: ML-KEM | Choose the primary ML-KEM implementation | done: `libcrux-ml-kem` primary, `ml-kem` as test oracle (ADR 0301) |
| F-03b 🔐 | Spike: composite signature | ML-DSA-87 + ECDSA P-384 per RFC 10073 | done (ADR 0302) |
| F-03c 🔐 | Spike: `seal_to` | HPKE with a hybrid ML-KEM-1024 + P-384 KEM, or a fallback | done: HPKE variant (ADR 0303) |
| F-03d | Spike: Argon2id timings | KDF parameters for native and WASM | done: m = 256 MiB, t = 3, p = 1 (ADR 0304) |
| F-03e 🔐 | Spike: AEAD key commitment | Committing AEAD construction | done (ADR 0305) |
| F-03f | Spike: deterministic CBOR | Codec choice | done: own strict codec without dependencies (ADR 0306) |
| F-03g 🔐 | Spike: key holding in the extension | Where the unlocked key lives across worker restarts | done (ADR 0310, SCR-06); PIN questions are [owner decisions](#open-owner-decisions) |
| F-03h | Spike: field mark opens the popup | `openPopup()` from a content-script message in both browsers | done (ADR 0311, SCR-04) |
| F-03i 🔐 | Spike: passkey PRF unlock | Unlock with a passkey's PRF output | on hold: recommendation is to drop it from wave A ([owner decision](#open-owner-decisions)) |
| F-04 | Client API contract and fake | Public API of `pr-client`, `FakeClient` with a sample vault, WASM bindings, contract suite | done |
| F-05 | Server API contract and mock | In-memory server for every endpoint of `spec/api.md`, fault switches, contract tests | done |
| F-06 | Vector harness | `just vectors` on native, Node WASM, Chromium and Firefox | done |
| F-07 | Threat model in the repository | Part of F-02 (`spec/threat-model.md`) | done (with F-02) |
| F-08 | Android signing key and developer registration | Owner task, needed for wave B only | planned |
| D-01 🎨 | Design tokens and pattern book | `design/tokens.json`, fonts, icons, UI components, pattern book in both themes | done |
| D-02 | `pr-sigil` | Computed sigils and the home seal (recognition aid, not a security feature) | done |
| I-01 | Languages | Fluent files de/en, loaders for Rust and TypeScript, wording check | done |
| T-03 | Test sites | 81 form pages and 20 attack pages on `.test` hosts with expectation files | done |
| T-03b | Held-back test sites | Pages the fill builder never sees | done; kept off `main` on purpose |

### Phase 1 — Walking skeleton

| ID | Package | What it delivers | State |
|---|---|---|---|
| C-01 🔐 | `pr-crypto` | KEM, signatures, AEAD, KDF, HKDF behind traits; zeroized key types | done; follow-up `c01-timing-harness` (timing test harness) in progress |
| C-02 🔐 | `pr-format` | Types and strict encoding/decoding for every structure; fuzzers | done |
| C-03 🔐 | `pr-account` | Password envelope, Account Secret Key, key envelope, account chain with device signatures, devices, emergency kit | alpha |
| C-04 🔐 | `pr-vault` | Item model and templates, records, commits, `state_root`, merge | alpha |
| C-05 | `pr-store` | `Store` trait with SQLite (native) and IndexedDB (WASM), kill tests | alpha |
| C-06 | `pr-sync` | HTTP transport, server signature check, pull/push, outbox, snapshot, failover, events | alpha (partial: account creation, logins, chain, commit pull and push; no response-signature check, snapshots, blobs, events, back-off, failover or TLS) |
| C-07 🔐 | `pr-client` (real) | Real client behind the F-04 contract: state machine, setup, pairing, kit login, unlock, search | alpha (partial: `RealClient`; many API areas still answer `Unsupported`) |
| S-01 | Server scaffold | `passreachd`: configuration, sockets, logs without secrets, server identity, response signatures | alpha (partial: server identity and real response signatures; no config file, Unix socket or TLS) |
| S-02 | Server storage | Schema and migrations, `Storage` trait, content-addressed blob store | alpha (partial: state stored as one snapshot in SQLite; no migrations, blobs not persisted) |
| S-03 | Invitations, pairing mailbox, bootstrap | One-time invitations, pairing endpoints, account bootstrap | alpha (partial: invitations and bootstrap; pairing not persisted) |
| S-04 🔐 | Login and sessions | Challenge, device signature, emergency-kit login, logout, immediate revocation | alpha (partial: device and identity login signatures verified) |
| S-05 🔐 | Account chain | Accept chain entries with full checks, envelope change, atomic rotation | alpha (partial: chains verified on every append) |
| S-06 🔐 | Vault commits and account creation | Genesis and commit acceptance with all checks, snapshot, quotas | alpha (partial: commit signatures verified) |
| S-07 | Events | Server-sent events | alpha (partial: endpoint from the mock; clients do not subscribe yet) |
| S-08 🔐 | Protections | Rate limits, lockouts, size limits, audit events, security headers | alpha (partial: default rate limits stay on with `passreach unlock`) |
| A-01 | `passreach-admin` basics | Local admin socket, `init`, `invite create`, `status`, `accounts` | planned (crate is a skeleton; `passreachd --new-invite` prints an invitation instead) |
| A-02 | Backup | Encrypted backup, verify, restore with clients re-syncing | planned |
| A-03 | `doctor` | Server health checks with remedies | planned |
| L-01 | CLI basics | `setup`, `pair`, `unlock`, `lock`, `ls`, `search`, `get`, `add`, `edit`, `rm`, `sync`, `devices`, `status`, `doctor`; agent process; `--json` | alpha (partial: `init`, `login`, `unlock`, `lock`, `status`, `sync`, `ls`, `search`, `get`, `copy`, `add`, `edit`, `rm`, `generate`, `shell`; no `pair`, `devices`, `doctor`, agent or `--json`) |
| T-01 🔐 | Attack server | `tools/evil-server` with named attacks against client and server | planned (crate is a skeleton) |
| T-02 | End to end and soak | G1 scenarios as scripts, 24-hour soak | planned (an alpha smoke script exists) |
| E-00 🎨 | Extension shell on `FakeClient` | Manifests for Chromium and Firefox, Vite build, message channel with sender checks, every view with demo data | alpha |

### Phase 2A — Extension and complete CLI

| ID | Package | What it delivers | State |
|---|---|---|---|
| C-08 🔐 | `pr-match` | URL matching with the Public Suffix List, form rules as data | planned (crate is a skeleton; the alpha matches by exact host) |
| C-09 | `pr-import` | Importers (Bitwarden, KeePass, browser CSV, 1Password, LastPass, CXF) and exporters | planned |
| C-10 | `pr-gen`, `pr-totp`, health report | Generators, TOTP/HOTP/Steam, strength estimate, weak/reused/old report | planned (crates are skeletons; the alpha has a basic password generator in the client) |
| C-11 🔐 | Passkey authenticator | WebAuthn create and get in the core | planned |
| C-12 | Attachments | Chunked encryption, resumable upload and download | planned |
| C-13 | Search | Index over all text fields, typo tolerance, ranking | planned (the alpha has a simple search) |
| E-01 🔐 | Background with the real core | Key holding per F-03g, locking, message router with sender checks, KDF in a separate worker | alpha (partial: real core, in-memory key holding with idle lock; Argon2id runs in the core instance) |
| E-02 🎨 | Setup and server | Onboarding, invitation link, fingerprint, permissions, Comfort/Strict mode, pairing, emergency kit page | alpha (partial: sign-in with server address, kit link and master password) |
| E-03 🎨 | Complete popup | Match levels, sigil, quick view, commands, shortcuts, TOTP | alpha (partial: matches for the page and all items; Enter fills) |
| E-04 🎨 | Complete vault view | List, detail, editing, tags, trash, history, conflicts, devices, settings | alpha (partial: items are listed) |
| E-05 🔐 | Detect and fill | Content script, field classification, fill on command for one frame, field mark | alpha (partial: login forms in the top frame; no iframes, Shadow DOM or field mark) |
| E-06 | Save and update | Save prompt via badge, update on match | planned |
| E-07 🎨 | Generator flows | Generator in popup and editor, "generate and save" | planned |
| E-08 🔐 | PIN and passkey unlock | In-memory PIN slot, re-confirmation per item | planned (depends on [owner decisions](#open-owner-decisions)) |
| E-09 🔐 | Passkeys in the browser | Page bridge without secrets, rpId checks, confirmation in the popup | planned |
| E-10 | Import, export, reports | UI for C-09/C-10, opt-in breach check | planned |
| E-11 | Firefox polish | Sidebar, permissions, AMO lint | planned |
| E-12 🔐 | Release chain | Reproducible zip, source package for Mozilla, offline CRX key | planned |
| T-04 | Extension tests | Playwright in Chromium and Firefox against T-03 and a local server, UX measurements | planned (alpha end-to-end smoke tests exist) |
| L-02 | Complete CLI | `import`, `export`, `totp`, `gen`, `history`, `restore`, `health`, `attach`, `run --env`, `emergency-kit` | planned |

### Phase 3 — Operations and hardening (in parallel from G1)

| ID | Package | What it delivers | State |
|---|---|---|---|
| O-01 | Install package A | systemd unit with sandbox, `tailscale serve` script and guide, tailnet access rules | planned |
| O-02 | Container image | Distroless, non-root, Tailscale example | planned |
| O-03 | Two nodes | Litestream template, read-only standby, promote/demote | planned |
| O-04 | Without Tailscale | Own TLS in `passreachd` (optional ACME DNS-01), trust anchors and pins in the CLI | planned |
| O-05 | Monitoring | Metrics, alerts via ntfy | planned |
| O-06 | Restore test | Monthly automatic restore test with report | planned |
| A-04 🎨 | Admin TUI | `passreach-admin tui` | planned |
| R-01 🔐 | Recovery code | Second envelope, chain entry, revocation | planned |
| R-02 🔐 | Revocation with key rotation | Resumable rotation flow with grants for remaining devices, wizard | planned |
| L-03 | SSH agent | SSH keys from the vault in the CLI agent | planned |
| SEC-01 🔐 | Fuzzing | All parsers and server endpoints, 24 hours without finding | planned (per-crate fuzz targets exist for `pr-format`, `pr-crypto`, `pr-vault`, `pr-account`) |
| SEC-02 🔐 | Memory residue tests | No key residue after locking (native and extension) | planned |
| SEC-03 🔐 | Timing tests in CI | Constant-time checks of the crypto wrapper | planned (local timing tests exist, see C-01) |
| SEC-04 | Reproducible builds | Server, CLI, WASM, extension byte-identical across two builds | planned |
| SEC-05 🔐 | Release signatures | Offline SLH-DSA root, release key, signed manifest, `passreach verify-release` | planned |
| SEC-06 🔐 | Overall review | Review against `docs/02`, `docs/03`, `docs/08`; extend T-01 | planned |
| SEC-07 | Dependency review | Complete cargo-vet, minimal npm | planned |

### Phases 4 and 5 — Sharing and release 1.0

| ID | Package | What it delivers | State |
|---|---|---|---|
| SH-01 🔐 | Contacts | Contact card, pin by code/QR and safety number, key-change display | planned |
| SH-02 🔐 | Shared vaults | Member log, grants, roles (read, write, manage) | planned |
| SH-03 🔐 | Remove a member | New epoch, re-wrap, distribution | planned |
| SH-04 🎨 | Sharing UI | Extension and CLI | planned |
| R-03 | Emergency access | Optional | planned |
| REL-01 | External audit | Protocol and cryptography, extension, later Android; report published | planned |
| REL-02 | Documentation site | Including migration from Bitwarden | planned |
| REL-03 | Store and package releases | Chrome Web Store, Firefox AMO, Edge; Homebrew, deb, container | planned |
| REL-04 | Maintainer rules | Release process, vulnerability reporting | planned |

### Wave B — Android (overview; detailed cards before it starts)

All planned: N-00 scaffold and UniFFI spike · N-01 core integration · N-02 setup,
pairing, diagnostics · N-03 🔐 unlock (Keystore, biometrics, PIN) · N-04 🎨 vault UI
with offline editing · N-05 sync (WorkManager, SSE, optional UnifiedPush) ·
N-06 autofill service · N-07 🔐 caller verification · N-08 save/update ·
N-09 🔐 credential provider (passkeys) · N-10 codes, clipboard, tile ·
N-11 🔐 hardening · N-12 publication (signing key from F-08).

### Order of work

The critical path is F-02 → C-02 → C-04 → C-06 → C-07 → E-01 → E-05 → G2A. The
riskiest parts are merge and sync (C-04, C-06), form detection on the real web
(E-05) and the cryptography spikes. The full dependency graph and the batches of
parallel packages are in `docs/05` §10. The plan's time estimate (`docs/05` §11) is
an estimate, not a promise; the external audit sets the date for 1.0.

## Feature list (parity with Bitwarden)

The goal of PassReach is a product that is at least as good as Bitwarden in daily
use. `docs/07` §1 makes that measurable as a parity matrix. Below, **Target** is the
phase in which a feature is planned, **Alpha** says whether 0.1.0-alpha.1 already
has it:

- Target: **A** = wave A (needed for G2A) · **B** = wave B (Android) ·
  **Sharing** = phase 4 · **after 1.0** · **different** = solved another way
  (equivalent or better) · **not planned** = deliberately left out
- Alpha: ✅ = in the alpha (test data only) · **partial** = a basic form is there ·
  **planned** = not yet

### Vault and items

| Feature | Target | Alpha | Notes |
|---|---|---|---|
| Logins, cards, identities, secure notes, SSH keys (plus Wi-Fi, licence, bank account, ID document, API access) | A | partial | Templates exist in `pr-vault`; the CLI creates logins only |
| Custom fields (text, hidden, yes/no, linked; plus sections, date, IBAN, PIN) | A | planned | |
| Several URIs per item with match rule | A | partial | `add --url` can be repeated; matching is exact host only |
| Equivalent domains | A | planned | |
| Folders | different | partial | Tags with `/` hierarchy instead of folders; `--tag` in the CLI |
| Favourites, trash (30 days), archive | A | partial | CLI flags exist (`--favorite`, `rm`, `ls --trash/--archive`) |
| Password history | A | planned | |
| Item history with restore (Bitwarden has none) | A | planned | |
| Clone item | A | planned | |
| Attachments (up to 100 MiB) | A | planned | |
| Re-prompt per item | A | planned | |
| Store and show TOTP | A | planned | |
| Open address and sign in | A | planned | |
| Store and use passkeys | A | planned | |
| Search (full text, several terms, tag filter, typo tolerance) | A | partial | Simple search (`passreach search`) |
| Sort and filter | A | partial | |
| Several accounts at once | after 1.0 | – | Storage is prepared |

### Browser extension

| Feature | Target | Alpha | Notes |
|---|---|---|---|
| Popup with matches for the current page | A | ✅ | Tested in Chromium |
| Fill by click, shortcut, context menu | A | partial | Shortcut and popup; no context menu yet |
| Inline menu in the input field | different | planned | A **field mark** in the field opens the trusted popup; no clickjacking target |
| Autofill on page load | not planned | – | Main source of published attacks |
| Offer to save and update | A | planned | |
| Fill cards and identities | A | planned | |
| TOTP after filling | A | planned | |
| Password, passphrase and username generator with history | A | partial | Basic password generator; alias services after 1.0 |
| Vault in its own window or tab | A | partial | Vault view lists items |
| Unlock with PIN | A | planned | Depends on [owner decisions](#open-owner-decisions) |
| Unlock with biometrics | different | on hold | Via passkey PRF; F-03i on hold |
| Vault timeout and timeout action | A | partial | Idle lock |
| Clear clipboard automatically | A | partial | CLI `copy` clears after 30 s |
| Import and export (Bitwarden, KeePass, browser CSV, 1Password, LastPass, CXF) | A | planned | Export to Bitwarden is part of wave A so a phone can keep using Bitwarden until wave B |
| Reports (weak, reused, old, compromised, without code or passkey) | A | planned | Breach check only after explicit opt-in |
| Phishing protection | different | partial | Strict host matching; on any mismatch both host names are shown and filling needs a confirmation |
| Firefox, Chrome, Edge, Brave, Vivaldi, Opera | A | partial | Chromium tested; Firefox not re-tested with the real client; Safari and Firefox for Android after 1.0 |

### Server, account, administration

| Feature | Target | Alpha | Notes |
|---|---|---|---|
| Self-hosting | A | partial | One binary (`passreachd`), loopback HTTP only |
| Web vault | different | – | Full-tab vault in the extension and the CLI; no client served by the server |
| Admin portal | different | planned | `passreach-admin` CLI and TUI, local only |
| Two-factor login | different | ✅ | Device key + Account Secret Key + password; no server-readable 2FA secrets |
| Log in with device | different | planned | Pairing is the default way; the alpha joins devices with the emergency kit instead |
| Live sync | A | planned | Server-sent events, no cloud relay |
| Read offline | A | planned | Vault data is not stored locally in the alpha |
| Write offline (Bitwarden has none) | A | planned | |
| Device list and signing out other devices | A | partial | Device list in the client; revocation with key rotation planned |
| Security log for the user | A | planned | |
| Account recovery | A | partial | Emergency kit works; recovery code planned (R-01) |
| Key rotation | A | planned | Guided wizard (R-02) |
| Organizations, collections | Sharing | planned | Shared vaults with roles; no enterprise features |
| Emergency access | after 1.0 | – | |
| Send (share by link) | after 1.0 | – | |
| SSO, SCIM, policies, enterprise event log, billing | not planned | – | Not a goal |

### Other clients

| Client | Target | Alpha |
|---|---|---|
| CLI (full, plus `run --env` and SSH agent) | A | partial |
| Android | B | planned |
| Desktop app (Tauri) | after 1.0 | – |
| iOS | after 1.0 | – |

Beyond parity, PassReach must meet these acceptance criteria (`docs/07` §2): no
known attack by a malicious server works (T-01 green); post-quantum secure from day
one; fully usable offline without data loss on conflicts; one command installs the
server and restore from backup is tested; no third party learns which sites are in
the vault (no icon fetches, no telemetry); clear error messages for connection
problems. The UX bar with measurable targets is `docs/07` §3.

## Known alpha gaps

From [`docs/STATUS.md`](docs/STATUS.md) "Alpha sprint" and
[`docs/START.md`](docs/START.md). All of these must be fixed before real data:

- **Vault replicas are only partly persisted.** The CLI keeps verified commit
  pages in `client.sqlite3` (H-1 step 1), but there is no outbox and unlocking
  still needs the server. The extension forgets the account on restart or reload;
  edits not synced when a process ends are lost (the CLI syncs after `add`, `edit`,
  `rm` and `import`).
- **CLI writes still sign in per command.** `passreach unlock` starts a session
  agent (unix only) so read commands need no new sign-in and `passreachd` runs
  with its default rate limits; do not use `--no-rate-limits`.
- **Extension KDF isolation** (ADR 0696): done in Chromium (fresh, discarded
  KDF instance per derivation); Firefox's dedicated-worker path still unverified.
- **The Account Secret Key is in the macOS keychain** only on macOS; elsewhere it is
  a 0600 file. The keychain entry is bound to the data-directory path: moving or
  restoring the directory loses the key, so keep the Emergency Kit.
- **The server key is wrapped only with `--seed-key`** (a key file or systemd
  credential); without it the seed stays in the server's SQLite file, protected by
  file mode 0600 only.
- **Pairing and blobs are not persisted** on the server.
- **Firefox was not re-tested** with the real client.
- HTTP on loopback only, no TLS.
- The master password is not NFKC-normalised; avoid non-ASCII passwords.
- Not available: PIN and passkey unlock, device pairing, TOTP, attachments,
  sharing, export (import: Bitwarden JSON only), key rotation, saving new logins from a page, filling
  in iframes and Shadow DOM.
- On the real client a fill "match" counts only for an `https` page on the default
  port whose host equals the item's host exactly; everything else asks for a
  confirmation.
- The binaries and the extension still report version `0.0.0`.

Each of these is **planned** for the work after the alpha trial; most of them are
covered by the [current priority list](#current-priority-from-2026-12-14) H-1 to
H-6. Work on them is paused while the owner tries the alpha.

## Deferred tests and reviews

The alpha sprint deferred, by owner decision of 2026-12-14:

- the full `just ci` on `main` (no full CI run, fuzzing or coverage for the sprint
  code);
- the critique and security critique of every package merged in the sprint (C-03,
  C-04, C-05, E-00, the SCR-08 follow-ups of F-04, F-05 and C-02, and the six
  sprint packages: server, `pr-account` completion, sync and `RealClient`, CLI,
  extension on the real core, basic fill);
- the phase critique at G0;
- the attack server T-01;
- the soak run (T-02);
- fuzzing runs;
- the x86_64 bring-up (two checks are known to fail on x86_64: the SIMD gate and a
  lint in the timing-test helper).

## Open owner decisions

From [`docs/STATUS.md`](docs/STATUS.md) "Needs the home server / owner" and SCR-08
"Pending owner decisions". Defaults are applied until the owner decides.

| Decision | Options | Default until decided |
|---|---|---|
| **Save prompt** (SCR-03) | (A) open automatically on every detected login, including already saved ones; (B) never open automatically: toolbar badge only, compare when the user opens the popup | B (in the spec) |
| **PIN policy** (F-03g) | Keep 6 digits; require at least 8 digits or a passphrase; offer no PIN unlock where the PIN slot has no extra secret (Firefox, Chrome fallback) | No PIN unlock in the extension; if offered, at least 8 digits or a 4-word passphrase |
| **Extension PIN against goal Z8** (F-03g, SCR-06) | Accept the extension PIN as a documented deviation from Z8, or master password only in the extension | Not offered (Z8 deviation avoided) |
| **Passkey PRF unlock at all** (F-03i, decision 0) | Keep it in wave A or drop it | Recommendation: drop it; PIN and master password unlock remain |
| PRF with synced passkeys (F-03i) | Device-bound passkeys only, or allow synced passkeys with a notice (classical protection at the provider, deviation from Z5) | Device-bound only, no hybrid transport (only relevant if PRF stays) |
| PRF slot on disk in Firefox (F-03i) | A deleted slot stays readable in profile files, against ADR 0310 | PRF unlock off in Firefox (only relevant if PRF stays) |
| PRF manual test (F-03i) | Run the spike's manual checklist (`spikes/f03i/MANUAL.md` on the F-03i spike branch, not on `main`) with real authenticators before enabling | Not enabled |
| Field mark and popup rules (SCR-04) | 500 ms input lock, no pre-armed `Enter` in mark-opened popups, mark independent of vault state, no in-page save hint, `scripting` and `webNavigation` permissions | Applied as proposed |

Further outward steps that need the owner (creating the public repository, branch
protection, security contact, DCO enforcement, `repository` in `Cargo.toml`) are
listed in `docs/STATUS.md` "Prepared outward steps".

## Out of scope

- **Android** is wave B. It starts at the earliest after G1, with detailed package
  cards written first. Until then PassReach is not on phones; export to Bitwarden is
  part of wave A for that reason.
- **Sharing** (shared vaults, contacts, organizations) is phase 4, after wave A.
- **Release 1.0** is phase 5 and requires an **external audit** whose report is
  published and whose findings are fixed. No 1.0 before that.
- **After 1.0:** several accounts at once, emergency access, Send, desktop app,
  iOS, Safari, Firefox for Android, alias services.
- **Deliberately not planned:** autofill on page load; enterprise features (SSO,
  SCIM, policies, enterprise event log, billing); a web vault served by the server.
- **Bounds of the parity matrix:** anything marked "after 1.0" stays out until
  1.0, so the scope does not grow.
