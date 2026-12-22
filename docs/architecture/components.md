# Components

Every crate, app, tool and test package in the repository, with its purpose,
its public entry points, its state and the work package of the plan
([docs/05](../05-implementierungsplan.md), German) that owns it. Package
states come from [docs/STATUS.md](../STATUS.md) as of 2026-12-14.

## States used on this page

| State | Meaning |
|---|---|
| **done** | Built, reviewed in independent critique rounds (plan §2.2; batch-1 packages also had a pre-merge verification), merged. Still no external audit. |
| **alpha** | Merged in the alpha sprint of 2026-12-14 **without critique rounds and without security review** ("critique pending" in STATUS). Works end to end with test data; known gaps listed. |
| **contract** | A frozen interface plus a fake or mock implementation for tests; done in the sense above. |
| **skeleton** | An empty crate or binary that only prints its name and version. The work is planned, see [ROADMAP.md](../../ROADMAP.md). |

## Dependency graph (workspace crates)

Normal dependencies; dashed arrows are optional (behind a feature) or, where
marked, dev-only. Other dev-dependencies are left out.

```mermaid
flowchart LR
    crypto[pr-crypto] -.->|dev only| dit[pr-test-dit]
    format[pr-format]
    account[pr-account] --> crypto & format
    vault[pr-vault] --> crypto & format
    store[pr-store]
    sync[pr-sync] --> account & vault & crypto & format
    client[pr-client] --> sigil[pr-sigil]
    client -.->|feature real| sync
    client -.->|feature real| store
    client -.->|feature real| account
    client -.->|feature real| vault
    wasm[pr-wasm] --> client
    wasm -.->|feature real| sync
    cli[pr-cli] --> client & sync & store & crypto
    cli --> i18n[pr-i18n]
    server[pr-server] --> account & crypto & format
    server --> mock[pr-mock-server]
```

`pr-test-dit` is drawn because it is part of the crypto test set-up (timing
control).

## Core crates (`crates/`)

All core crates are MPL-2.0, `#![forbid(unsafe_code)]` (except `pr-wasm`,
which uses `deny` for generated binding code, ADR 0575), and inherit the
workspace lints (no `unwrap`/`expect`/`panic` outside tests, ADR 0002).

### pr-crypto

| | |
|---|---|
| Purpose | The cryptographic suite 0 ("PR1 draft"): every building block of [docs/08 §2](../08-protokoll-praezisierung.md) behind the `CryptoSuite` trait and as free functions |
| Entry points | `aead_seal` / `aead_open` (XChaCha20-Poly1305 with context commitment), `seal_to` / `open_from` (HPKE Base with MLKEM1024-P384), `kem_encap` / `kem_decap`, `sign` / `verify` (RFC 10073 composite ML-DSA-87 + ECDSA P-384), `argon2id` (m = 256 MiB, t = 3, p = 1), `hkdf`, `hkdf_expand`, `hmac_sha512`, `h`, `labelled_hash`, `key_id`, `pad` / `unpad`, `random_bytes`, `SigningKey`, `labels`, `limits` |
| Guarantees | One error per opening path (`Error::Decrypt`, `Error::BadSignature`); AEAD refuses unregistered AADs; key types zeroize and have no `Clone` |
| Sub-crates | `kat/` (`pr-crypto-kat`: known-answer vectors natively, in Node and browsers), `kdf-wasm/` (`pr-crypto-kdf-wasm`: Argon2id in a separate, discardable WASM instance, ADR 0304/0544), `fuzz/` (7 cargo-fuzz targets, own lockfile, outside the workspace) |
| Features | `test-vectors` (test only, checked by `just crypto-feature-gate`), `wasm-kdf` (enables `argon2id` on wasm32; meant only for `kdf-wasm`) |
| State | **done** (C-01, two critique rounds, pre-merge verification). Open: the timing harness had a bias; until the follow-up `c01-timing-harness` merges, `crypto-timing` is no merge gate for branches that do not touch `pr-crypto` |
| ADRs | 0301–0305, 0540–0547 |

### pr-format

| | |
|---|---|
| Purpose | The wire formats: a strict deterministic-CBOR profile and a Rust type for every structure in `spec/cddl/` |
| Entry points | `validate` (profile check), the `Wire` trait (`decode` strict for closed, preserving for open structures; `encode` canonical), `Embedded`, `Signed`, `SignedChainEntry` (with `hash_input()`), `STRUCTURES`, `roundtrip`, `DecodeError` (with `Stage` and spec `Rule`) |
| Notes | No dependencies, no hashing, no signature checks. Rule parts that need crypto or state are handed off to `pr-account` and `pr-vault` (`tools/vectors/handed-off-rules.json`, ADR 0521) |
| State | **done** (C-02, three critique rounds; one-hour fuzz criterion met with 471 M runs over 8 targets, coverage 96.8 %) |
| ADRs | 0306, 0520–0528 |

### pr-account

| | |
|---|---|
| Purpose | Account chain, password/key/recovery envelopes, Account Secret Key, emergency kit, device add and revoke, rotation building blocks |
| Entry points | `ChainState` (full and incremental verification, fork and head checks), `new_account`, `NewAccount::create_request`, `password_unlock`, `kit_login`, `unlock_identity`, `recovery_unlock`, `device_add`, `device_add_recovery`, `device_rename`, `device_revoke`, `change_password`, `set_recovery`, `prepare_rekey`, `accept_rekey_grant`, `rotation_end`, `AccountSecretKey`, `EmergencyKit`, `Composite` (real signature check), `checks` (rules handed off by `pr-format`) |
| Features | `placeholder-signatures` (tests and contract fixtures only, ADR 0663) |
| Fuzzing | `fuzz/` exists (own lockfile) but is not wired into a `just` recipe or CI |
| State | **alpha** (C-03; merged in the sprint without critique) |
| ADRs | 0660–0667 |

### pr-vault

| | |
|---|---|
| Purpose | Item model and templates, records, commits, `state_root`, verification, merge, local replica with outbox |
| Entry points | `templates`, `Template::instantiate`, `seal_record`, `open_record`, `Keyring`, `build_commit`, `VaultState`, `record_hash`, `commit_hash`, `verify_page`, `verify_genesis`, `verify_snapshot`, `check_ancestor`, `snapshot_allowed`, `merge_items`, `merge_content`, `Replica` |
| Errors | `VerifyError` with `Untrusted` sub-code (server broke a rule) versus `OpenError::Damaged` (author error, one item marked damaged), ADR 0620 |
| Data | `templates/*.toml` (item templates as data, ADR 0623) |
| Fuzzing | `fuzz/` exists but is not wired into a `just` recipe or CI |
| State | **alpha** (C-04 including fix-round-1 work; merged in the sprint without a final critique) |
| ADRs | 0620–0627 |

### pr-store

| | |
|---|---|
| Purpose | Local persistence behind the async `Store` trait with six tables (`meta`, `records`, `commits`, `outbox`, `bases`, `blobs`); atomic `Store::commit` of a list of `StoreOp`s |
| Implementations | `SqliteStore` (native, one file per account, mode 0600, ADR 0641), `IdbStore` (wasm32, IndexedDB, ADR 0642), `MemoryStore` (reference model) |
| Tests | shared suite for all three, kill tests (SIGKILL during commit), load test (50 000 records natively in under a second), browser harness `browser/` (`pr-store-browser`) |
| Features | `suite`, `fault-injection` (test only, checked by `just store-feature-gate`) |
| State | **alpha** (C-05; merged in the sprint without critique). The real client uses it only for account metadata so far; vault replicas are not persisted yet |
| ADRs | 0640–0646 |

### pr-sync

| | |
|---|---|
| Purpose | The HTTP client of `spec/api.md` and push/pull of vault commits |
| Entry points | `Api` (`server_info`, `create_account`, `bootstrap`, `login_device`, `login_emergency_kit`, `chain`, `chain_append`, `account`, `commits`, `push`, `logout`), `refresh_chain`, `authors`, `apply_commits`, `pull_after`, the `Http` trait, `native` (hyper client, feature `native`) |
| Left out in the sprint | verification of server response signatures, snapshots, blobs, events, rate-limit back-off, failover between server URLs, TLS in the native transport |
| State | **alpha** (C-06 sprint cut) |

### pr-client

| | |
|---|---|
| Purpose | The one interface every app uses: `Client` and its namespaces (`Vault`, `Autofill`, `PendingSaves`, `SyncApi`, …) as object-safe traits with boxed futures; `ClientError` mapped to user texts; the platform interfaces `Store`, `Transport`, `Platform` |
| Entry points | `Client`, `ListFilter`, `SecretString`, `SecretHandle`, `Status`, `LockState`, `TrustState`, `platform::*`, `fake::FakeClient` (feature `fake`: deterministic 200-item sample vault, ADR 0576), `real` (feature `real`) |
| Real client works | `create_account`, `login_with_emergency_kit`, `unlock_with_password`, `lock`, vault list/search/get/reveal/create/update/trash/restore/delete/archive/favourite/duplicate/tags, `sync.now`/`state`, `sigil`, `home_seal`, `generator.password` |
| Real client returns `Unsupported` | pairing, PIN and passkey unlock, autofill, passkeys, TOTP, devices, sharing, import/export, the rest of the generator (passphrase, username, history), diagnostics, health, conflicts UI, templates, settings, attachments, history, recovery, rotation |
| Tests | contract suite `tests/contract/` (runs against the fake; the real client is meant to pass it too), `tests/real_smoke.rs` against the mock |
| State | API contract and fake: **contract/done** (F-04, four critique rounds). Real client: **alpha** (C-07 sprint cut) |
| ADRs | 0570–0579 |

### pr-wasm

| | |
|---|---|
| Purpose | wasm-bindgen bindings of `pr-client` for the extension |
| Entry points | `WasmClient` (methods named after namespaces, for example `vaultList`, returning Promises of plain objects with generated TypeScript types), `WasmClient.fake` (feature `fake`), `WasmClient.real()` (feature `real`), `WasmEvents`, `parse_origin`, `PassReachError` |
| Features | `fake`, `real` (Argon2id never in this instance: the `kdf` slot callback runs it in a fresh `pr-crypto-kdf-wasm` instance, ADR 0304/0544/0696) |
| State | **contract/done** for the fake bindings (F-04); real bindings **alpha** |
| ADRs | 0575, 0576 |

### pr-sigil

| | |
|---|---|
| Purpose | Computed sigils (small pictures from a domain, package name or item id) and the home seal, as SVG and Braille ([docs/09 §5](../09-design-system.md), German). Recognition aid, **not** a security feature |
| Entry points | `Sigil`, `Kind`, `HomeSeal`, `BrailleSigil`, palette and override types |
| State | **done** (D-02, 99.3 % coverage) |
| ADRs | 0400–0405 |

### pr-i18n

| | |
|---|---|
| Purpose | User texts for Rust clients: embeds `i18n/{de,en}/*.ftl`, negotiates a locale, formats with English fallback; wraps variables in Unicode isolation marks |
| Entry points | `Localizer`, `Locale`, `negotiate`, `FluentArgs`; binary `pr-i18n-check` (feature `check`, run by `just i18n`) |
| State | **done** (I-01) |
| ADRs | 0420–0423 |

### pr-cli (`passreach`)

| | |
|---|---|
| Purpose | Terminal client and reference client for end-to-end tests |
| Commands | `init`, `login`, `unlock`, `lock`, `status`, `sync`, `ls`, `search`, `get`, `copy`, `add`, `edit`, `rm`, `generate`, `shell`, `help`, `version` (run `passreach --help`) |
| Options | `--data-dir DIR` (default `$PASSREACH_DIR` or `~/.passreach`), `--lang en\|de`, `--fake [--empty] [--seed N]` (in-memory demo client) |
| Data | `<data-dir>/client.sqlite3` (account metadata), `<data-dir>/slots/` (Account Secret Key as a 0600 file: alpha deviation, the keychain is planned) |
| State | **alpha** (L-01 sprint cut). One-shot commands log in every time; `shell` keeps one session. The `--help` text still says the real client is "not in this build yet"; that sentence is stale, the real client is the default |

### pr-server (`passreachd`) — AGPL-3.0-or-later

| | |
|---|---|
| Purpose | The sync server for the `/v1` API of `spec/api.md` |
| How it is built | The request pipeline and endpoint logic are the F-05 mock's (`tools/mock-server`, used as a library). `passreachd` plugs in a real composite server identity key, real client-signature checks (`pr-account` chain verification, device login signature, commit signatures), OS randomness for tokens and nonces, and persistence (after every non-GET request the durable state is written as one CBOR snapshot into `DIR/passreachd.sqlite3`, WAL, `synchronous=FULL`, mode 0600) |
| Command line | `passreachd --data DIR [--port N] [--listen ADDR] [--new-invite] [--no-rate-limits] [--test-control]`; listens on `127.0.0.1:8787` by default and refuses non-loopback addresses |
| Not in the alpha | pairing and blobs are served from memory and not persisted; no Unix socket, no TLS, no admin, no standby, no Tailscale integration; the server key is stored unencrypted |
| State | **alpha** (sprint package on top of F-05; covers parts of S-01 to S-08) |
| Note | The module comment in `src/main.rs` and the `--listen` error message still say client signatures are not verified; `src/verify.rs` and the README show that they are. The comment is stale |

### pr-admin (`passreach-admin`) — AGPL-3.0-or-later

Skeleton: prints its name and version. Planned commands (`init`, `invite
create`, `status`, `backup`, `standby promote`, `doctor`, `tui`) are in
[docs/04 §4.5](../04-systemarchitektur.md) (German); plan packages A-01 to
A-03. See [ROADMAP.md](../../ROADMAP.md).

### pr-match, pr-import, pr-gen, pr-totp

Skeletons ("the implementation arrives with its work package"):

| Crate | Planned purpose | Package |
|---|---|---|
| `pr-match` | URL and app matching with the Public Suffix List, form classification data | C-08 |
| `pr-import` | importers: Bitwarden, KeePass KDBX, CXF, 1Password 1PUX, CSV | C-09 |
| `pr-gen` | password and passphrase generator, strength estimate | C-10 |
| `pr-totp` | TOTP, HOTP, Steam codes, `otpauth` URI parser | C-10 |

In the alpha, the extension decides "match" itself (exact host, `https`,
default port) because the real client does not implement `autofill` yet; the
real client has a small password generator of its own
(`pr-client/src/real/extras.rs`, passwords only, no passphrases). Both are
stop-gaps until these crates exist.

## Browser extension (`apps/extension`)

| | |
|---|---|
| Purpose | Chromium and Firefox extension (Manifest V3; one code base, service worker on Chromium, event page on Firefox, ADR 0600) |
| Stack | TypeScript (strict), Vite, Preact, Fluent; Playwright and axe for tests |
| Layout | `src/background/` (the only context that loads the WASM core; message router with sender checks, ADR 0601; key holding; fill decisions), `src/fill/` (content script injected on demand into the top frame), `src/popup/`, `src/setup/`, `src/vault/`, `src/ui/` (components of the pattern book), `src/patterns/` (pattern book), `src/i18n/`, `src/wasm.ts` (the switch between fake and real core) |
| Builds | `just ext-build`: demo on the fake client. `just ext-build-alpha`: real `pr-wasm` package (`target/wasm-pkg-real`) and the extension "PassReach (alpha)". Output: `apps/extension/dist` (Firefox) and `target/extension-chromium` (Chromium). `PR_DEV_HOSTS=1` adds `http://127.0.0.1/*` as a host permission for local testing |
| Permissions (alpha build) | `storage`, `activeTab`, `scripting`; optional host permissions `https://*/*`, `http://localhost/*`, `http://127.0.0.1/*`; command `Ctrl+Shift+L` / `Cmd+Shift+L` opens the popup |
| Key holding (alpha) | The URK lives only in the WASM memory of the background; a keep-alive call every 20 s while unlocked; idle lock after 15 minutes by default; a background restart locks. The split-key and PIN variants of ADR 0310 are not built |
| State | Design tokens and pattern book: **done** (D-01). Shell against the fake: **alpha** (E-00). Real core and basic fill: **alpha** (E-01 and E-05 sprint cuts). Tested in Chromium; Firefox not re-tested with the real core |
| ADRs | 0440–0447, 0600–0605 |

## Design and texts

| Directory | Purpose | State |
|---|---|---|
| `design/` | `tokens.json` (113 tokens), generator into `design/dist` (CSS variables, TypeScript constants, terminal colours), bundled fonts, Phosphor icon sprite, UI value lint | **done** (D-01) |
| `i18n/` | Fluent files `de/` and `en/`, `terms.toml` (fixed terms), test data | **done** (I-01) |

## Tools (`tools/`)

| Tool | Purpose | State | Package |
|---|---|---|---|
| `mock-server` (`pr-mock-server`) | In-memory mock of every endpoint of `spec/api.md`, with fault switches (latency, drop, `HeadMoved`, `SnapshotRequired`) and a `/mock/*` control surface; also the library `passreachd` is built on. `just mock` runs it on `127.0.0.1:8787` | **done** | F-05 |
| `evil-server` (`pr-evil-server`) | Malicious server to check that clients detect attacks | **skeleton** | T-01 |
| `vectors` (`pr-vectors`) | The one checker for all registered vector suites, run natively and as wasm32-wasip1 in Node, Chromium and Firefox with byte-identical reports; external harness registry `external.json`; hand-off check `handed-off-rules.json` | **done** | F-06 |
| `test-dit` (`pr-test-dit`) | Test-only: switches Arm DIT for the calling thread, for the timing control of `pr-crypto` | done (with C-01) | C-01 |
| `ci/` | Shell and Node checks called by `just` (lint config, coverage thresholds, no fake in release WASM, libcrux portable-only, crypto feature gate, npm pins, contract skips, no held-back test pages) | done | F-01 |
| `web-ext/` | Pinned Mozilla `web-ext` (runner and add-on linter) with its own lockfile and audit allow-list | done | F-01, ADR 0003/0006/0007 |
| `playwright-firefox-macos/` | Wrapper that lets Playwright's Firefox run on macOS (ADR 0008) | done | F-00 |
| `reuse/`, `fonts/` | Hash-pinned Python requirements for `reuse` and for the font subsetter | done | F-01, D-01 |

## Tests (`tests/`)

| Package | Purpose | State | Package |
|---|---|---|---|
| `api-contract` (`pr-api-contract`) | HTTP contract tests of `spec/api.md`. Without a URL each test starts its own in-process mock (part of `just test`); with a URL they run serially against that server (`just contract <url>`) | **done** against the mock | F-05 |
| `sites` | 81 login-form pages and 20 attack pages on `.test` hosts with machine-readable expectations (format 2) and a checker; served by `serve.mjs` | **done** (the checker is not a CI gate yet) | T-03 |

A set of held-back test pages (T-03b) lives on a separate branch on purpose
and must never reach `main`; `just no-heldback` guards that.

State of the contract suite against the real server: on 2026-12-14,
`just contract http://127.0.0.1:<port>` against `passreachd --test-control`
ran 166 tests: 158 passed, 8 failed (two of the failures need the mock's own
test signature and are reported as skipped by the harness). Making
`passreachd` pass the whole suite is open work.

## Specification (`spec/`)

| Path | Content |
|---|---|
| `protocol.md` | normative protocol draft, suite 0 |
| `api.md` | HTTP API v1 with field lists, edge cases, rate limits |
| `errors.md` | error codes and client states |
| `labels.md` | label register (`passreach/v1/<purpose>`) |
| `threat-model.md` | the English threat model; wins over docs/02 |
| `cddl/` | CDDL schemas, eight files |
| `vectors/` | test vectors, one file per structure; counts in [protocol.md](protocol.md) |
| `tools/` | Python validator, generator, label check and the reference strict CBOR decoder |

State: **draft**, not yet frozen. Freezing is checkpoint G0. See
[protocol.md](protocol.md).

## Spikes (`spikes/`)

Throwaway research code of the F-03 spikes (F-03a to F-03h; F-03i lives on its
own branch and is on hold). Each spike has a `RESULTS.md` and an ADR. Spikes
are excluded from the workspace and have their own lockfiles. They never ship.

| Spike | Question | ADR |
|---|---|---|
| f03a | ML-KEM primary implementation (libcrux-ml-kem chosen) | 0301 |
| f03b | Composite signature RFC 10073 | 0302 |
| f03c | `seal_to` construction (HPKE) | 0303 |
| f03d | Argon2id parameters | 0304 |
| f03e | AEAD key commitment | 0305 |
| f03f | Deterministic CBOR codec | 0306 |
| f03g | Key holding in the extension across worker restarts | 0310 |
| f03h | Field mark to popup | 0311 |
