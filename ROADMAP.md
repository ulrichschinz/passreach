<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

# PassReach roadmap

> **PassReach is an alpha (0.2.0-alpha.1).** There has been no external audit and
> no security review of the code merged since 2026-12-14. We do not recommend it
> for real passwords yet; anyone who starts anyway should follow
> [handbook chapter 12](docs/handbook/en/12-live-phase.md). See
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

State of this file: 2026-12-22, checked against the code.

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
was merged onto `main` in reduced form **without critique rounds** (0.1.0-alpha.1).
Further rounds until 2026-12-15 added most of phase 2A and parts of phase 3, again
without critique; the result is 0.2.0-alpha.1. Next come the remaining
[known gaps](#known-alpha-gaps) and the
[deferred tests and reviews](#deferred-tests-and-reviews).

## Test phase (from 2026-12-16)

The full `just ci` passed on macOS and x86_64 Linux (2026-12-15). The project
owner tests PassReach in daily use ([docs/TESTING.md](docs/TESTING.md)). The first
test round, with the Docker deployment behind Tailscale and the extension in
Chrome, ended on 2026-12-22; its findings are fixed. Open decisions keep their
defaults; the hardening round and G0 are still to come. See `docs/STATUS.md`
"Test phase".

## Current priority (from 2026-12-14)

On 2026-12-14 the project owner set a priority list for the work after the alpha
sprint (`docs/05` §0). Its goal is to make PassReach fit for daily use as the main
password manager of a self-hosted installation. These packages come **before** the
remaining waves and phases below. The order follows the ranking of `docs/05` §2.4:
keeping data and security first.

| Rank | Package | Content | Known gap it closes | State |
|---|---|---|---|---|
| H-1 🔐 | Local storage | Replica, pending changes (outbox) and sync state in `pr-store` (SQLite on native clients, IndexedDB in the extension), encrypted as `docs/08` §10 specifies; the vault opens offline; nothing is lost on restart | vault replicas are not persisted; the extension forgets the account on restart; unsynced edits are lost | done, critique pending: commit pages and outbox are stored, offline unlock works in the CLI and the extension, the account survives a browser restart (ADR 0680) |
| H-2 🔐 | Import and export | Bitwarden JSON import (plain and password-protected) in `pr-import`, mapping every item type and reporting what was not taken over; encrypted full export from PassReach and re-import; CLI `passreach import` and `passreach export` | no import or export | done, critique pending: Bitwarden JSON, CSV and KeePass XML import; encrypted export and re-import (PRX1); Bitwarden export. A second import of the same file adds nothing |
| H-3 | Server backup and operations | `passreachd backup` and `restore` (consistent, encrypted SQLite snapshot), a backup schedule, a systemd unit, running behind `tailscale serve`; a test that a backup can be restored | no server backup or restore yet | done in part: encrypted backup and restore, nightly schedule, Docker and systemd installers, `passreach-admin doctor`. Open: clients refuse a server that was restored to an older state; backups over 64 MiB |
| H-4 🔐 | Extension security | Security critique and fixes of filling (origin, frames, redirects); client check of the server's response signatures; Argon2id in a separate, discarded instance (ADR 0304/0544); Account Secret Key in the keychain; server key stored wrapped | fill not yet critiqued; no response signature check; Argon2id in the core instance; Account Secret Key as a file; server key unencrypted | done, critique pending: response signatures checked, foreign and http form targets refused, isolated Argon2id, wrapped server seed, macOS keychain. Open: Account Secret Key on Linux and in the extension |
| H-5 | CLI session | A short-lived session, so that `passreachd` runs with its default rate limits | one-shot commands logged in every time and needed `--no-rate-limits` | done, critique pending: `passreach unlock` / `lock` serves reads and simple changes with default rate limits. Open: unix only |
| H-6 | Format stability | Checkpoint G0 (freeze specification and contracts) and a migration rule: every later format change ships with a tested migration | the specification is a draft; formats may change without migration | done in part: tested SQLite migrations, G0 freeze list and guard. Open: G0 itself (the freeze) |

Pairing through the mailbox and attachments on the server, which this list left
out, are built too (alpha). The mobile app (wave B) is not started.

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
| C-06 | `pr-sync` | HTTP transport, server signature check, pull/push, outbox, snapshot, failover, events | alpha (HTTP transport with TLS, response-signature check, pull and push, outbox, live events, retry in the extension; open: re-sending commits to a restored server, failover) |
| C-07 🔐 | `pr-client` (real) | Real client behind the F-04 contract: state machine, setup, pairing, kit login, unlock, search | alpha (setup, pairing, kit login, unlock, offline, search, rotation, recovery; open: listing and resolving conflicts, lasting settings, PIN and passkey unlock) |
| S-01 | Server scaffold | `passreachd`: configuration, sockets, logs without secrets, server identity, response signatures | alpha (server identity, response signatures, request log without identifiers, graceful shutdown; no config file or Unix socket; TLS see O-04) |
| S-02 | Server storage | Schema and migrations, `Storage` trait, content-addressed blob store | alpha (SQLite with tested migrations, attachments stored with a quota) |
| S-03 | Invitations, pairing mailbox, bootstrap | One-time invitations, pairing endpoints, account bootstrap | alpha (invitations, pairing mailbox and bootstrap) |
| S-04 🔐 | Login and sessions | Challenge, device signature, emergency-kit login, logout, immediate revocation | alpha (device, identity and emergency-kit login, revocation) |
| S-05 🔐 | Account chain | Accept chain entries with full checks, envelope change, atomic rotation | alpha (chains verified on every append, rotation in one step) |
| S-06 🔐 | Vault commits and account creation | Genesis and commit acceptance with all checks, snapshot, quotas | alpha (commit signatures verified, quota) |
| S-07 | Events | Server-sent events | alpha (event stream; extension and `sync --watch` follow it) |
| S-08 🔐 | Protections | Rate limits, lockouts, size limits, audit events, security headers | alpha (rate limits and lock-outs on by default, security headers) |
| A-01 | `passreach-admin` basics | Local admin socket, `init`, `invite create`, `status`, `accounts` | alpha (`invite`, `accounts`, `server info`; works on the data directory, no admin socket) |
| A-02 | Backup | Encrypted backup, verify, restore with clients re-syncing | alpha (encrypted backup and restore; open: clients re-syncing after a restore, backups over 64 MiB) |
| A-03 | `doctor` | Server health checks with remedies | alpha (`passreach-admin doctor`) |
| L-01 | CLI basics | `setup`, `pair`, `unlock`, `lock`, `ls`, `search`, `get`, `add`, `edit`, `rm`, `sync`, `devices`, `status`, `doctor`; agent process; `--json` | alpha (all listed commands, agent and `--json`) |
| T-01 🔐 | Attack server | `tools/evil-server` with named attacks against client and server | planned (crate is a skeleton) |
| T-02 | End to end and soak | G1 scenarios as scripts, 24-hour soak | planned (`just soak` is a placeholder) |
| E-00 🎨 | Extension shell on `FakeClient` | Manifests for Chromium and Firefox, Vite build, message channel with sender checks, every view with demo data | alpha |

### Phase 2A — Extension and complete CLI

| ID | Package | What it delivers | State |
|---|---|---|---|
| C-08 🔐 | `pr-match` | URL matching with the Public Suffix List, form rules as data | alpha (Public Suffix List, all match modes, equivalent domains; open: user's own domain groups) |
| C-09 | `pr-import` | Importers (Bitwarden, KeePass, browser CSV, 1Password, LastPass, CXF) and exporters | alpha (partial: Bitwarden JSON, CSV, KeePass XML; export PRX1 and Bitwarden; no 1Password, LastPass or CXF importer) |
| C-10 | `pr-gen`, `pr-totp`, health report | Generators, TOTP/HOTP/Steam, strength estimate, weak/reused/old report | alpha (generators, TOTP/HOTP/Steam, health report) |
| C-11 🔐 | Passkey authenticator | WebAuthn create and get in the core | alpha (ES256 and Ed25519) |
| C-12 | Attachments | Chunked encryption, resumable upload and download | alpha (CLI up to 100 MiB, extension up to 40 MiB) |
| C-13 | Search | Index over all text fields, typo tolerance, ranking | alpha (typo tolerance, ranking, filters) |
| E-01 🔐 | Background with the real core | Key holding per F-03g, locking, message router with sender checks, KDF in a separate worker | alpha (real core, idle and screen lock, isolated Argon2id in both browsers) |
| E-02 🎨 | Setup and server | Onboarding, invitation link, fingerprint, permissions, Comfort/Strict mode, pairing, emergency kit page | alpha (invitation, fingerprint, sign-in, pairing, kit print and save, Comfort/Strict; PIN, passkey and import buttons of the last step are placeholders) |
| E-03 🎨 | Complete popup | Match levels, sigil, quick view, commands, shortcuts, TOTP | alpha |
| E-04 🎨 | Complete vault view | List, detail, editing, tags, trash, history, conflicts, devices, settings | alpha (open: showing and resolving conflicts, lasting settings) |
| E-05 🔐 | Detect and fill | Content script, field classification, fill on command for one frame, field mark | alpha (frames of the same origin, Shadow DOM, confirmation for frames of other sites, one-time codes, multi-step logins; no cards or identities) |
| E-06 | Save and update | Save prompt via badge, update on match | alpha (toolbar badge only) |
| E-07 🎨 | Generator flows | Generator in popup and editor, "generate and save" | alpha |
| E-08 🔐 | PIN and passkey unlock | In-memory PIN slot, re-confirmation per item | planned (depends on [owner decisions](#open-owner-decisions)) |
| E-09 🔐 | Passkeys in the browser | Page bridge without secrets, rpId checks, confirmation in the popup | alpha (no conditional mediation) |
| E-10 | Import, export, reports | UI for C-09/C-10, opt-in breach check | alpha (partial: Bitwarden, CSV and PRX1 import, encrypted export, health report; no breach check) |
| E-11 | Firefox polish | Sidebar, permissions, AMO lint | alpha (sidebar, lock icon; lint runs in CI; not submitted to AMO) |
| E-12 🔐 | Release chain | Reproducible zip, source package for Mozilla, offline CRX key | alpha (reproducible zips and Mozilla source package; nothing signed or published) |
| T-04 | Extension tests | Playwright in Chromium and Firefox against T-03 and a local server, UX measurements | alpha (Playwright in Chromium and Firefox in CI; the run against a real server is manual) |
| L-02 | Complete CLI | `import`, `export`, `totp`, `gen`, `history`, `restore`, `health`, `attach`, `run --env`, `emergency-kit` | alpha |

### Phase 3 — Operations and hardening (in parallel from G1)

| ID | Package | What it delivers | State |
|---|---|---|---|
| O-01 | Install package A | systemd unit with sandbox, `tailscale serve` script and guide, tailnet access rules | alpha (`deploy/install.sh`, systemd units, `deploy/tailscale/`; the installer was not run as root on a real host) |
| O-02 | Container image | Distroless, non-root, Tailscale example | alpha (`deploy/docker/install.sh` with its own Tailscale node; used in the first test round; no published image) |
| O-03 | Two nodes | Litestream template, read-only standby, promote/demote | planned |
| O-04 | Without Tailscale | Own TLS in `passreachd` (optional ACME DNS-01), trust anchors and pins in the CLI | planned |
| O-05 | Monitoring | Metrics, alerts via ntfy | planned |
| O-06 | Restore test | Monthly automatic restore test with report | planned |
| A-04 🎨 | Admin TUI | `passreach-admin tui` | planned |
| R-01 🔐 | Recovery code | Second envelope, chain entry, revocation | alpha |
| R-02 🔐 | Revocation with key rotation | Resumable rotation flow with grants for remaining devices, wizard | alpha |
| L-03 | SSH agent | SSH keys from the vault in the CLI agent | planned (`passreach ssh-add` hands keys to a running ssh-agent) |
| SEC-01 🔐 | Fuzzing | All parsers and server endpoints, 24 hours without finding | planned (short fuzz runs of `pr-format`, `pr-crypto`, `pr-vault`, `pr-account` are part of `just ci`; import parsers and server endpoints are not fuzzed) |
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
phase in which a feature is planned, **Alpha** says whether 0.2.0-alpha.1 already
has it:

- Target: **A** = wave A (needed for G2A) · **B** = wave B (Android) ·
  **Sharing** = phase 4 · **after 1.0** · **different** = solved another way
  (equivalent or better) · **not planned** = deliberately left out
- Alpha: ✅ = in the alpha (not critiqued yet) · **partial** = a basic form is there ·
  **planned** = not yet

### Vault and items

| Feature | Target | Alpha | Notes |
|---|---|---|---|
| Logins, cards, identities, secure notes, SSH keys (plus Wi-Fi, licence, bank account, ID document, API access) | A | ✅ | Eleven types in the CLI and the extension |
| Custom fields (text, hidden, yes/no, linked; plus sections, date, IBAN, PIN) | A | partial | Text, hidden, address, e-mail and one-time code fields; linked fields are imported and shown |
| Several URIs per item with match rule | A | ✅ | Host, domain, exact, prefix, pattern, never |
| Equivalent domains | A | partial | Built-in list, shown as related sites; the user's own groups are not used yet |
| Folders | different | ✅ | Tags with `/` hierarchy instead of folders |
| Favourites, trash (30 days), archive | A | ✅ | |
| Password history | A | ✅ | |
| Item history with restore (Bitwarden has none) | A | ✅ | The last 10 revisions |
| Clone item | A | ✅ | |
| Attachments (up to 100 MiB) | A | ✅ | CLI up to 100 MiB, extension up to 40 MiB; a server backup holds 64 MiB in total |
| Re-prompt per item | A | ✅ | |
| Store and show TOTP | A | ✅ | Also HOTP and Steam codes |
| Open address and sign in | A | partial | Open the address; filling is a separate step |
| Store and use passkeys | A | ✅ | Off until the user allows access to all sites |
| Search (full text, several terms, tag filter, typo tolerance) | A | ✅ | |
| Sort and filter | A | ✅ | |
| Several accounts at once | after 1.0 | – | Storage is prepared |

### Browser extension

| Feature | Target | Alpha | Notes |
|---|---|---|---|
| Popup with matches for the current page | A | ✅ | Tested in Chromium and Firefox |
| Fill by click, shortcut, context menu | A | ✅ | |
| Inline menu in the input field | different | planned | A **field mark** in the field opens the trusted popup; no clickjacking target |
| Autofill on page load | not planned | – | Main source of published attacks |
| Offer to save and update | A | ✅ | Toolbar badge only, never opens by itself |
| Fill cards and identities | A | planned | |
| TOTP after filling | A | ✅ | Fills on code pages, or copy the code |
| Password, passphrase and username generator with history | A | ✅ | Alias services after 1.0 |
| Vault in its own window or tab | A | ✅ | Tab, side panel, Firefox sidebar |
| Unlock with PIN | A | planned | Depends on [owner decisions](#open-owner-decisions) |
| Unlock with biometrics | different | on hold | Via passkey PRF; F-03i on hold |
| Vault timeout and timeout action | A | partial | Works; a changed time is lost at a browser restart |
| Clear clipboard automatically | A | ✅ | 30 s by default; a changed time is lost at a browser restart |
| Import and export (Bitwarden, KeePass, browser CSV, 1Password, LastPass, CXF) | A | partial | Bitwarden, KeePass XML, browser CSV; export to Bitwarden (CLI) lets a phone keep using Bitwarden until wave B |
| Reports (weak, reused, old, compromised, without code or passkey) | A | partial | No check for compromised passwords; it would come only after explicit opt-in |
| Phishing protection | different | ✅ | On any mismatch both host names are shown and filling needs a confirmation |
| Firefox, Chrome, Edge, Brave, Vivaldi, Opera | A | partial | Chromium and Firefox tested; Edge, Brave, Vivaldi and Opera not; Safari and Firefox for Android after 1.0 |

### Server, account, administration

| Feature | Target | Alpha | Notes |
|---|---|---|---|
| Self-hosting | A | ✅ | One binary (`passreachd`) behind `tailscale serve`; installers for Docker and systemd |
| Web vault | different | – | Full-tab vault in the extension and the CLI; no client served by the server |
| Admin portal | different | partial | `passreach-admin` CLI; the TUI is planned |
| Two-factor login | different | ✅ | Device key + Account Secret Key + password; no server-readable 2FA secrets |
| Log in with device | different | ✅ | Pairing with a safety number; no QR code yet |
| Live sync | A | ✅ | Server-sent events, no cloud relay |
| Read offline | A | ✅ | |
| Write offline (Bitwarden has none) | A | ✅ | Conflicts are kept but cannot be shown or resolved yet |
| Device list and signing out other devices | A | ✅ | With key rotation if the device may have been unlocked |
| Security log for the user | A | ✅ | |
| Account recovery | A | ✅ | Emergency kit and recovery code |
| Key rotation | A | ✅ | |
| Organizations, collections | Sharing | planned | Shared vaults with roles; no enterprise features |
| Emergency access | after 1.0 | – | |
| Send (share by link) | after 1.0 | – | |
| SSO, SCIM, policies, enterprise event log, billing | not planned | – | Not a goal |

### Other clients

| Client | Target | Alpha |
|---|---|---|
| CLI (full, plus `run --env` and SSH agent) | A | ✅ (no own SSH agent) |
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

Checked against the code on 2026-12-22. To be fixed before PassReach is
recommended for real data:

- **A restored server is refused.** Devices that know newer commits than the
  backup report "server not trusted" and cannot unlock while the server is
  reachable; the designed re-upload is not built (A-02, C-06). Way out:
  [handbook chapter 12](docs/handbook/en/12-live-phase.md#if-the-server-is-lost).
- **An unsigned answer blocks offline work.** If `passreachd` is down while
  `tailscale serve` answers for it (HTTP 502), clients report a wrong server
  identity and do not unlock (C-07).
- **A newly added device needs one sync before it works offline.** Kit login,
  pairing and recovery store a placeholder instead of the personal vault id; only
  a sync corrects it (C-07, H-1).
- **Settings are not stored:** lock time, clipboard time, the never-save list and
  the default match mode live in memory only.
- **The master password is not NFKC-normalised;** umlauts can lock a user out on
  another system.
- **Conflicts** are kept but cannot be listed or resolved (`Unsupported`).
- **Account Secret Key at rest:** a 0600 file on Linux and plain text in the
  browser profile; only the CLI on macOS uses the keychain.
- **Backups** hold at most 64 MiB, attachments included.
- **The server key is wrapped only with `--seed-key`;** both installers set it.
- `passreachd` has no TLS of its own (O-04); `tailscale serve` provides it.
- Not available: PIN and passkey unlock, a QR code for pairing, sharing, filling
  cards and identities, moving an account to another server address.
- The pairing dialogs of the extension have no browser test yet.

## Deferred tests and reviews

Deferred by owner decision of 2026-12-14 and still open:

- the critique and security critique of every package marked **alpha** above;
- the phase critique at G0;
- the attack server T-01;
- the soak run (T-02);
- long fuzzing runs, and fuzzing of the import parsers and server endpoints.

Done since then: the full `just ci` with coverage and short fuzzing, on macOS and
on x86_64 Linux (2026-12-15).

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
