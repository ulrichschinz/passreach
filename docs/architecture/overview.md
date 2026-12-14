# Architecture overview

This page is for contributors. It explains what PassReach is made of, how the
parts talk to each other, and where the authoritative documents live. Users
should start with the [handbook](../handbook/en/index.md).

> **Alpha warning.** The code on `main` is **0.1.0-alpha.1** (the alpha of
> 2026-12-14). It has had no external audit. The packages merged in the alpha
> sprint have had no critique rounds and no security review. Use test data
> only. The known gaps are listed in [security-model.md](security-model.md#known-alpha-gaps)
> and in [docs/STATUS.md](../STATUS.md) (English working log, section
> "Alpha sprint").

The other architecture pages:

| Page | Content |
|---|---|
| [components.md](components.md) | every crate, app, tool and test package, with its state and plan package |
| [protocol.md](protocol.md) | summary of the protocol, API and data formats, with links into `spec/` |
| [security-model.md](security-model.md) | threat model and cryptography for readers, and what is and is not proven |
| [building-and-testing.md](building-and-testing.md) | toolchain, `just` recipes, CI, running from source, how work is reviewed |

## What PassReach is

PassReach is a self-hosted, end-to-end encrypted password manager. Its design
goals (from the German design documents [02](../02-bedrohungsmodell.md),
[03](../03-sicherheitsarchitektur-krypto.md) and [04](../04-systemarchitektur.md)):

- **The server is untrusted storage.** It stores ciphertext, signed logs and
  public keys. A client accepts nothing from the server that it cannot check
  cryptographically.
- **Hybrid post-quantum cryptography** for everything that outlives a session:
  ML-KEM-1024 + ECDH P-384 for key encapsulation, ML-DSA-87 + ECDSA P-384 for
  signatures.
- **Two-secret key derivation:** the master password and a random 256-bit
  Account Secret Key (ASK) that never reaches the server.
- **One Rust core** for every client. The browser extension uses it as
  WebAssembly; the CLI links it natively; an Android app is planned (Wave B).
- **No web vault.** A web client served by the server would let the server
  ship the code that sees the keys.
- Designed to run inside a private network (for example a Tailscale tailnet),
  but network access is never treated as authentication.

## Products

The product list of [04 §1](../04-systemarchitektur.md) (German), with the
state on `main`:

| # | Product | What it is | State on `main` |
|---|---|---|---|
| P1 | PassReach Core | Rust library: crypto, formats, vault logic, sync, client API | alpha (see [components.md](components.md)) |
| P2 | Server `passreachd` | zero-knowledge sync server, one binary, SQLite | alpha: loopback only, no TLS |
| P3 | Admin `passreach-admin` | local server administration (setup, invites, backup, standby) | skeleton; planned, see [ROADMAP.md](../../ROADMAP.md) |
| P4 | CLI `passreach` | terminal client; reference client for tests | alpha |
| P5 | Browser extension | Chromium and Firefox, TypeScript + core as WASM | alpha (Chromium tested; Firefox not re-tested with the real core) |
| P6 | Android app | Kotlin + core via UniFFI | planned (Wave B), see [ROADMAP.md](../../ROADMAP.md) |
| P7 | Deployment kit | systemd units, container, `tailscale serve`, backups | planned; `deploy/` is empty |
| P8 | Specification and test vectors | `spec/` | draft, not yet frozen (checkpoint G0) |
| P9–P11 | Desktop app, iOS app, status dashboard | — | later; see [ROADMAP.md](../../ROADMAP.md) |

## Component diagram

An arrow means "uses" (depends on or talks to). Solid arrows exist on
`main`; dashed arrows are planned.

```mermaid
flowchart TB
    subgraph spec["spec/ (P8): protocol, API, CDDL, vectors"]
    end

    subgraph core["Rust core (P1)"]
        crypto["pr-crypto<br/>hybrid KEM, signatures, AEAD, Argon2id"]
        format["pr-format<br/>deterministic CBOR, all spec structures"]
        account["pr-account<br/>account chain, envelopes, emergency kit"]
        vault["pr-vault<br/>items, records, commits, merge, replica"]
        store["pr-store<br/>SQLite / IndexedDB"]
        sync["pr-sync<br/>HTTP API client, pull/push"]
        client["pr-client<br/>public client API, fake + real client"]
        sigil["pr-sigil"]
        i18n["pr-i18n"]
        account --> format
        account --> crypto
        vault --> format
        vault --> crypto
        sync --> account
        sync --> vault
        client --> sync
        client --> store
        client --> sigil
    end

    wasm["pr-wasm<br/>wasm-bindgen bindings"]
    cli["pr-cli<br/>passreach"]
    ext["apps/extension<br/>TypeScript, Preact"]
    server["pr-server<br/>passreachd"]
    mock["tools/mock-server<br/>F-05 mock, used as library"]
    admin["pr-admin<br/>passreach-admin (skeleton)"]
    android["Android app (planned)"]

    ext --> wasm --> client
    cli --> client
    cli --> i18n
    server --> mock
    server --> account
    server --> crypto
    cli -- "HTTP + CBOR, /v1" --> server
    ext -- "HTTP + CBOR, /v1" --> server
    admin -.-> server
    android -.->|UniFFI| client
    format -->|checked against vectors| spec
```

The full dependency list per crate is in [components.md](components.md).

## Trust boundaries

From [02 §5](../02-bedrohungsmodell.md) (German) and
[spec/threat-model.md §5](../../spec/threat-model.md):

```mermaid
flowchart TB
    subgraph device["User device (trusted while unlocked)"]
        rust["Rust core: the only place with plaintext keys"]
        ui["UI layer (TypeScript, later Kotlin): handles and ids, no raw keys"]
        rust <--> ui
    end
    web["Web pages, other apps, other extensions (A4, A5, A6)"]
    net["Network / tailnet (A2, A3)"]
    srv["Server: untrusted for content (A1)<br/>stores ciphertext, signed logs, public keys"]
    ui -- "B1: fill only after a user action, only the matching origin" --- web
    device -- "B2: TLS + end-to-end ciphertext + signatures" --- net
    net --- srv
```

A third boundary (B3) is the build and release chain (attackers A8 supply
chain, A9 malicious contributor). See [security-model.md](security-model.md).

## Data flow of a sync

The sequence below is what the alpha does today when a CLI command changes an
item (`passreach edit …`). Steps marked "alpha" differ from the specification;
the specified flow is [docs/08 §4](../08-protokoll-praezisierung.md) (German)
and [spec/protocol.md §6](../../spec/protocol.md).

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant C as pr-client (real)
    participant V as pr-vault Replica
    participant S as pr-sync Api
    participant D as passreachd

    U->>C: edit item (master password unlocks)
    C->>V: new record revision into the outbox
    S->>D: POST /v1/auth/challenge {device_id}
    D-->>S: nonce (signed response)
    S->>D: POST /v1/auth/device {sig over [suite,"auth",server_id,device_id,nonce]}
    Note over D: checks the signature against DK_sig<br/>in the verified account chain
    D-->>S: session token (900 s)
    S->>D: GET /v1/account/chain?after=seq
    Note over C: verifies new chain entries (pr-account)
    S->>D: GET /v1/vaults/{id}/commits?after=counter
    D-->>S: commits + records
    Note over C,V: verify each commit: parent hash, counter,<br/>author device in chain, record hashes, state_root.<br/>Failure: state "server untrusted"
    V->>V: three-way merge of outbox items against base
    C->>V: build ONE commit on the head, signed with DK_sig
    S->>D: POST /v1/vaults/{id}/commits {commit, records}
    alt head moved (409)
        D-->>S: 409 HeadMoved
        S->>D: pull again, merge, retry (at most 5 times)
    else accepted
        Note over D: checks commit signature, compare-and-swap<br/>on the head, writes state to SQLite
        D-->>S: new head (signed response)
    end
    Note over S: alpha: the response signature is NOT verified yet,<br/>only server_id from the invite or kit is checked
```

What the specification adds and the alpha does not do yet: verification of
every response signature (`PassReach-Server-Sig`), snapshots for new or long
absent devices, the "server behind" restore flow, events (SSE), back-off on
rate limits, failover between server URLs, and a persisted local replica.
These are planned; see [ROADMAP.md](../../ROADMAP.md).

## Key hierarchy

From [03 §4](../03-sicherheitsarchitektur-krypto.md) and
[spec/protocol.md §1.4, §4](../../spec/protocol.md). Labels are abbreviated:
every label is `passreach/v1/<purpose>`.

```mermaid
flowchart TB
    pw["Master password (NFKC)"]
    ask["Account Secret Key (ASK, 256 bit)<br/>devices + emergency kit, never on the server"]
    argon["Argon2id (m = 256 MiB, t = 3, p = 1)"]
    root["root_pw = HKDF-SHA-512(argon_out, salt = ASK, 'pw-root' ‖ account_id)"]
    kunlock["K_unlock ('unlock')"]
    kauth["K_auth ('server-auth')<br/>server stores only HMAC(pepper, K_auth)"]
    urk["User Root Key (URK, 256 bit random)"]
    pwenv["Password envelope<br/>(AEAD, header in AAD, hash in account chain)"]
    keyenv["Key envelope ('identity')<br/>IK_sig, IK_kem, ASK"]
    ik["Identity keys IK_sig (ML-DSA-87 + ECDSA P-384)<br/>IK_kem (ML-KEM-1024 + P-384)"]
    dk["Device keys DK_sig, DK_kem<br/>certified in the account chain"]
    vka["VK_account = HKDF(URK, 'account-vault')<br/>account vault"]
    vk["Vault key VK[epoch] (personal; shared vaults later)<br/>stored in the account vault"]
    ikey["Item key (per record revision)"]
    body["Item body (padded, AEAD)"]

    pw --> argon --> root
    ask --> root
    root --> kunlock
    root --> kauth
    kunlock -- opens --> pwenv
    pwenv -- contains --> urk
    urk -- opens --> keyenv
    keyenv --> ik
    ik -- "signs genesis; device_add by devices" --> dk
    urk --> vka
    vka -- "holds" --> vk
    vk -- "wraps (AAD RecordKeyAad)" --> ikey
    ikey -- "seals (AAD RecordBodyAad)" --> body
```

Rules: key-wrapping keys only wrap keys, content keys only encrypt content;
item keys are fresh for every revision; between devices of the same user keys
are wrapped symmetrically, across people or devices asymmetrically
(`seal_to`, HPKE). Details in [protocol.md](protocol.md) and
[security-model.md](security-model.md).

## Repository layout

```
passreach/
├── spec/           protocol.md, api.md, errors.md, labels.md, threat-model.md, cddl/, vectors/, tools/
├── crates/         the Rust workspace (core, server, admin, CLI, WASM bindings)
├── apps/extension/ browser extension (TypeScript, Vite, Preact)
├── design/         design tokens, fonts, icon sprite, generators (docs/09)
├── i18n/           Fluent texts, de and en, and the term list
├── tests/          api-contract (Rust), sites (test web pages for autofill)
├── tools/          mock-server, evil-server (skeleton), vectors, test-dit, ci scripts, web-ext, reuse, fonts
├── spikes/         throwaway research code of the F-03 spikes (not part of the product)
├── supply-chain/   cargo-vet audits and exemptions
├── deploy/         empty; the deployment kit is planned
└── docs/           design documents (German), ADRs, spec change packages, research, this directory
```

The repository is a monorepo by decision D-08 ([06](../06-entscheidungen.md),
German): protocol, core and clients change together in v1, and one repository
keeps vectors, server and clients in step.

## Where the authority lies

When documents disagree, this order applies:

1. `spec/` (English) is the normative draft. `spec/threat-model.md` wins over
   [docs/02](../02-bedrohungsmodell.md).
2. [docs/08](../08-protokoll-praezisierung.md) (German) wins over
   [docs/03](../03-sicherheitsarchitektur-krypto.md) and
   [docs/04](../04-systemarchitektur.md).
3. ADRs in [docs/adr/](../adr/README.md) record decisions taken during
   implementation; spec change packages (SCR) in [docs/scr/](../scr/) change
   the frozen contracts.
4. These English architecture pages are summaries. If they disagree with the
   sources above, the sources win; please open an issue.

## Licences

Per decision D-01 and [REUSE.toml](../../REUSE.toml), with the texts in
[LICENSES/](../../LICENSES/):

| Part | Licence |
|---|---|
| Server: `crates/pr-server`, `crates/pr-admin` | AGPL-3.0-or-later |
| Core crates, CLI, WASM bindings, extension, tools, tests, build files, spikes (code) | MPL-2.0 |
| Specification and documentation: `spec/`, `docs/`, `README.md`, `README.de.md`, `CONTRIBUTING.md`, `SECURITY.md`, `GOVERNANCE.md`, `ROADMAP.md`, `CHANGELOG.md`, `.github/pull_request_template.md`, Markdown in `spikes/` | CC-BY-4.0 |
| `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1) | CC-BY-4.0, copyright of the Contributor Covenant authors |
| Bundled fonts (Atkinson Hyperlegible Next and Mono, Fraunces) in `design/fonts/` | OFL-1.1 |
| Phosphor icon sprite in `design/icons/` | MIT |
| Third-party test vectors: Wycheproof | Apache-2.0 |
| Third-party test vectors: NIST ACVP | NIST-Software |
| IETF test vectors (RFC 9106, RFC 9180, RFC 10073, drafts) in `crates/pr-crypto/vectors/ietf/` | LicenseRef-IETF-Trust-Legal-Provisions |

Every file with a comment syntax carries its own SPDX header; `REUSE.toml`
covers only files that cannot (JSON, lock files, binaries) and the prose
trees. `just reuse` checks it.
