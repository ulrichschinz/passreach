<p align="center">
  <img src="apps/extension/icons/unlocked-128.png" width="96" height="96" alt="PassReach logo: the seal of the word passreach on a brass tile">
</p>

<h1 align="center">PassReach</h1>

<p align="center">
  An open-source, self-hosted password manager, designed so that your vault
  stays closed and tamper-evident, even against your own server.
</p>

<p align="center">
  <a href="README.de.md">Deutsch</a> ·
  <a href="docs/handbook/en/index.md">Handbook</a> ·
  <a href="docs/architecture/overview.md">Architecture</a> ·
  <a href="ROADMAP.md">Roadmap</a> ·
  <a href="SECURITY.md">Security</a>
</p>

PassReach is a password manager for people who want to run the server
themselves and still not have to trust it. Everything is encrypted on your
devices before it leaves them; the server stores ciphertext, signed chains and
padded sizes, and the clients are designed to detect a server that changes,
swaps, injects, deletes or rolls back data, or slips in keys or devices.
Long-lived secrets are designed to be protected by hybrid post-quantum
cryptography (ML-KEM-1024 and ML-DSA-87, each combined with P-384), so that
recorded data stays closed even against a future quantum computer. You use it
from a
browser extension for Chromium and Firefox and from a command-line client.

> [!WARNING]
> **PassReach is an alpha (0.2.0-alpha.1). Try it with test data.**
> There has been no external audit, and most of the code has had no critique
> rounds and no security review yet. Some gaps can cost you access or data,
> for example after a server restore (see [Known alpha gaps](#known-alpha-gaps)).
> We do not recommend it for real passwords yet. If you decide to use it
> anyway, follow
> [Starting with real passwords](docs/handbook/en/12-live-phase.md) and keep
> your previous password manager up to date next to it.

## Contents

- [Highlights](#highlights)
- [Screenshots](#screenshots)
- [Quick start (about 5 minutes)](#quick-start-about-5-minutes)
- [Feature status](#feature-status)
- [Known alpha gaps](#known-alpha-gaps)
- [Architecture](#architecture)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Reporting security issues](#reporting-security-issues)
- [Licence](#licence)
- [Acknowledgements](#acknowledgements)

## Highlights

- **End-to-end encrypted.** Items are encrypted on the client with
  XChaCha20-Poly1305 plus a key commitment; the master password goes through
  Argon2id (256 MiB, t = 3, p = 1) together with a random Account Secret Key
  that never leaves your devices and your emergency kit.
- **Self-hosted.** One small server, `passreachd`, with a single SQLite file.
  No cloud service, no telemetry.
- **Post-quantum hybrid cryptography.** Keys are sealed to devices with HPKE
  over the hybrid KEM ML-KEM-1024 + ECDH P-384; signatures are composite
  ML-DSA-87 + ECDSA P-384 (RFC 10073). The design aims to stay secure as long
  as one of the two halves holds; the composite constructions have not been
  externally reviewed yet.
- **Tamper-evident vault, even against your own server.** Accounts, devices
  and vault changes form signed chains that clients verify, and the server
  signs its responses. The design goal is that a malicious or compromised
  server cannot change, reorder, inject, delete or roll back your data, add
  devices or swap keys unnoticed (goals Z1–Z4 of the
  [threat model](docs/02-bedrohungsmodell.md), German). Clients check the
  signature of every server response. The attack-server test suite that is
  meant to prove this from the outside (T-01) does not exist yet.
- **Browser extension for Chromium and Firefox** (Manifest V3): popup with
  matches for the current page, a full vault page, filling of logins and
  one-time codes, an offer to save new logins, passkeys on websites, and
  computed sigils that help you recognise sites at a glance.
- **Works offline.** Devices keep an encrypted copy of the vault: unlock, read
  and edit without the server; changes are sent later. A newly added device must
  sync once first.
- **Command-line client** `passreach`: create an account, add and revoke
  devices, all item types, search, one-time codes, attachments, import and
  export, key rotation, plus an unlock session and an interactive shell.

## Screenshots

Real screenshots of the alpha extension (Chromium) against a local
`passreachd`, with test data only.

| Popup on a login page | Vault |
|---|---|
| <img src="docs/assets/readme/popup-dark.png" width="300" alt="Popup in the dark theme: the item Forum Test matches community.forum.test and can be filled; two other items are listed as recently used"> | <img src="docs/assets/readme/vault-dark.png" width="520" alt="Vault page in the dark theme: item list on the left, the selected item Forum Test with address, username and hidden password on the right"> |
| <img src="docs/assets/readme/popup-light.png" width="300" alt="The same popup in the light theme"> | <img src="docs/assets/readme/vault-light.png" width="520" alt="The same vault page in the light theme"> |

The theme follows your system setting (dark "Nacht" and light "Papier").

## Quick start (about 5 minutes)

This runs everything on one machine, on `127.0.0.1` over plain HTTP, with
throwaway data. It follows [docs/START.md](docs/START.md) (German). The [handbook](docs/handbook/en/index.md) has
the long version.
For a longer test on your own machines, with a server behind Tailscale and
the extension in Chrome, follow [docs/TESTING.md](docs/TESTING.md). To install
a server for daily use, follow
[handbook chapter 12](docs/handbook/en/12-live-phase.md).

**You need:** `git`, [`rustup`](https://rustup.rs) (the Rust version is
pinned in `rust-toolchain.toml`), and for the extension also
[`just`](https://just.systems), Node.js 22.12 or later, and Chromium/Chrome
(121 or later) or Firefox (140 or later). `just setup` checks the system tools
and installs the pinned Rust tools, including `wasm-bindgen`.

### 1. Build the server and the CLI

```sh
git clone <repository-url> passreach
cd passreach
cargo build --release -p pr-server -p pr-cli   # builds passreachd and passreach
```

Use release builds: Argon2id with 256 MiB is very slow in a debug build.
The binaries report the workspace version (0.2.0-alpha.1); the release chain is in [docs/release.md](docs/release.md).

### 2. Start the server

```sh
./target/release/passreachd --data ./pr-test/server --new-invite
```

It prints its base URL (`http://127.0.0.1:8787`), its `server_id` and, because
of `--new-invite`, an invite link `passreach:invite?u=...`. Each invite
creates exactly one account. Leave it running; Ctrl-C stops it.

- It listens on `127.0.0.1` only; `--port N` changes the port.
- It runs with its default rate limits. Do not use `--no-rate-limits` (tests
  only): `passreach unlock` (step 3) keeps a session, so commands do not sign
  in again.
- `--seed-key FILE` keeps the server's signing seed wrapped with a key from a
  file or systemd credential instead of in clear in its SQLite file.
  `passreachd backup-key`, `backup` and `restore` make and restore encrypted
  backups; a restore rolls the server back to the backup's state, and devices
  that know newer changes then refuse it. See the
  [server handbook](docs/handbook/en/03-server.md).
- Never use `--test-control` with real data.

### 3. Create an account with the CLI

In a second terminal:

```sh
P=./target/release/passreach
$P --data-dir ./pr-test/cli-1 init 'passreach:invite?u=...'   # the link from step 2
```

Compare the fingerprint, choose a master password (test data only), and keep
the **emergency kit** it prints. Its **kit link** (`passreach:kit?...`) holds
the server, account and Account Secret Key; you need it to sign in on a
further device or in the extension.

```sh
$P --data-dir ./pr-test/cli-1 add "Example" --url https://example.test --username alice
$P --data-dir ./pr-test/cli-1 ls
$P --data-dir ./pr-test/cli-1 get Example --show
$P --data-dir ./pr-test/cli-1 shell    # stays unlocked between commands; `quit` ends
```

Without a session every command asks for the master password.
`$P --data-dir ./pr-test/cli-1 unlock` starts a background agent (unix only,
15 minutes idle) so reads and simple changes need no password and no new
sign-in; `lock` ends it. Commands that ask for something new or work with files
(for example `import`) still ask for the master password. `$P --data-dir ./pr-test/cli-1 import --bitwarden export.json` imports
a Bitwarden JSON export (plain or password-protected). On macOS the Account Secret Key is kept in the keychain; the
entry is bound to the data-directory path, so moving or restoring the directory
needs the kit link again. The client checks the server's response signature
(`PassReach-Server-Sig`) on every response and stops if it is missing or wrong.
A second CLI device joins with
`$P --data-dir ./pr-test/cli-2 login` and asks for the kit link and the master
password. `PASSREACH_DEBUG=1` shows the technical cause of an error.

### 4. Build and load the browser extension

```sh
just setup                    # once: checks tools, installs the pinned ones
PR_DEV_HOSTS=1 just ext-build-alpha
```

This builds the real WASM core and the extension "PassReach (alpha)".
`PR_DEV_HOSTS=1` lets it reach `http://127.0.0.1` without a permission prompt;
for a server with an `https://` address build without it. (`just ext-build` without `-alpha` builds the
demo on the fake client instead.)

- **Chromium/Chrome:** open `chrome://extensions`, switch on developer mode,
  choose "Load unpacked" and select `target/extension-chromium`.
- **Firefox:** open `about:debugging#/runtime/this-firefox`, choose "Load
  Temporary Add-on" and select `apps/extension/dist/manifest.json`. Firefox
  removes it at every restart.

### 5. Sign in in the extension

1. The setup page opens after installation. Choose **"I already have an
   account"**.
2. Enter the server address `http://127.0.0.1:8787`, the **kit link** (a bare
   Account Secret Key is not enough with the real client) and your master
   password.
3. Open the popup with Ctrl+Shift+L (⌘⇧L on macOS). It shows matches for the
   current page and all items; Enter on a match fills the login form.

When you are done, stop `passreachd` with Ctrl-C and delete `./pr-test`.

## Feature status

What works in 0.2.0-alpha.1 and what is planned. The full list, with the
parity matrix and the plan's packages, is in [ROADMAP.md](ROADMAP.md).

| Area | Works now (alpha) | Planned |
|---|---|---|
| Server | `passreachd` with SQLite storage, invite links, composite ML-DSA-87 + ECDSA P-384 response signatures, checks client signatures, rate limits, attachments, live events, seed key, encrypted backup and restore; `passreach-admin` with `doctor`; install scripts for Docker with Tailscale and for systemd | Own TLS, two nodes, monitoring, backups over 64 MiB ([planned](ROADMAP.md)) |
| Account | Create an account with the emergency kit; add devices by pairing or kit link; revoke devices, key rotation, recovery code, change the master password, security log | PIN and passkey unlock, moving to another server address ([planned](ROADMAP.md)) |
| Vault | Eleven item types, custom fields, tags, favourites, archive, trash, one-time codes, attachments, item history, health report; encrypted local copy, offline reading and editing, live sync | Showing and resolving conflicts, shared vaults ([planned](ROADMAP.md)) |
| CLI | All of the above, plus import (Bitwarden, CSV, KeePass XML), export (encrypted, Bitwarden), `run --env`, `ssh-add`, `type`, `--json`, unlock session | Lasting settings ([planned](ROADMAP.md)) |
| Extension | Create an account or sign in, popup with page matches, fill logins and one-time codes (also in same-origin iframes and shadow DOM), save new logins, passkeys on websites, vault editor, generator, import and encrypted export, English and German; tested in Chromium and Firefox | Filling cards and identities, lasting settings, store packages ([planned](ROADMAP.md)) |
| Client checks | Response signature of every server answer, account chain from the pinned genesis, signed vault commits, `server_id` | Re-sending changes to a restored server; attack-server tests T-01 ([planned](ROADMAP.md)) |
| Android app | – | Wave B, after checkpoint G1 ([planned](ROADMAP.md)) |
| Release | – | External audit, signed releases, 1.0 (checkpoint G5) ([planned](ROADMAP.md)) |

## Known alpha gaps

Checked against the code on 2026-12-22; the working log is
[docs/STATUS.md](docs/STATUS.md).

- **After a server restore, devices that know newer changes refuse the server**
  and cannot unlock while it is reachable. The way out is in
  [handbook chapter 12](docs/handbook/en/12-live-phase.md#if-the-server-is-lost).
- If `passreachd` is stopped while `tailscale serve` still answers for it,
  devices refuse to unlock instead of working offline.
- A device added with the kit link, by pairing or by recovery does not unlock
  offline until it has synced once (`passreach sync`, extension: **Sync now**).
- A server backup holds at most 64 MiB, attachments included.
- Conflicts between devices are kept but cannot be shown or resolved yet.
- Settings (lock time, clipboard time, never-save list) are kept in memory only
  and return to their defaults after a browser restart.
- The master password is not NFKC-normalised yet; use only plain letters,
  digits and ASCII symbols.
- Outside macOS the CLI stores the Account Secret Key as a file with mode 0600
  in `<data-dir>/slots/`; the extension stores it unencrypted in the browser
  profile. The master password is then the only protection of a stolen disk.
- Without `--seed-key` the server's signing seed is stored unencrypted in its
  SQLite file. Both install scripts set a seed key.
- `passreachd` has no TLS of its own and listens on loopback only; use
  `tailscale serve` in front.
- JavaScript copies of the master password in the extension cannot be wiped.
- The `unlock` session agent of the CLI is unix only.
- Still to do: critique and security critique of the packages merged since
  2026-12-14, the phase critique at G0 (the specification is not frozen), the
  attack-server suite T-01, the soak test T-02, and an external audit. The full
  `just ci` with coverage and short fuzzing passed on x86_64 Linux and macOS on
  2026-12-15.

## Architecture

```mermaid
flowchart LR
  subgraph Devices["Your devices (plaintext stays here)"]
    direction TB
    EXT["Browser extension<br/>apps/extension<br/>TypeScript + Preact UI"]
    WASM["pr-wasm<br/>(WASM bindings)"]
    CLI["passreach CLI<br/>crates/pr-cli"]
    CLIENT["pr-client<br/>public client API, lock state"]
    CORE["pr-account · pr-vault · pr-sync · pr-store<br/>pr-crypto · pr-format · pr-sigil · pr-i18n"]
    EXT --> WASM --> CLIENT
    CLI --> CLIENT
    CLIENT --> CORE
  end
  subgraph Server["Your server"]
    D["passreachd<br/>crates/pr-server"]
    DB[("SQLite<br/>ciphertext, signed chains")]
    D --> DB
  end
  CORE -- "HTTP API (spec/api.md)<br/>encrypted records, signed requests and responses" --> D
```

The server never sees plaintext or keys. Every client shares one Rust core
(`pr-client` and the crates below it); the extension uses it through
WebAssembly. The wire formats are deterministic CBOR defined in
[`spec/`](spec/). More in [docs/architecture/overview.md](docs/architecture/overview.md)
and [docs/architecture/components.md](docs/architecture/components.md).

## Documentation

| For | Where |
|---|---|
| Users | [Handbook (English)](docs/handbook/en/index.md) · [Handbuch (Deutsch)](docs/handbook/de/index.md) · [Starting with real passwords](docs/handbook/en/12-live-phase.md) · [Alpha quick start](docs/START.md) (German) |
| Contributors | [Architecture overview](docs/architecture/overview.md) · [Components](docs/architecture/components.md) · [Protocol](docs/architecture/protocol.md) · [Security model](docs/architecture/security-model.md) · [Building and testing](docs/architecture/building-and-testing.md) |
| Specification | [spec/](spec/): protocol, API, CDDL, error codes, threat model, test vectors |
| Project | [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [Status log](docs/STATUS.md) · [Governance](GOVERNANCE.md) |
| Everything | [Documentation index](docs/README.md), including the German design documents 01–09, ADRs and spec change packages |

The design documents `docs/01`–`docs/09` (including the implementation plan
`docs/05`) and `docs/START.md` are in German; the status log
`docs/STATUS.md` is in English. The public documentation above is in
English; the handbook is also available in German.

## Contributing

Contributions are welcome, and because this is security software the process
is a little stricter than usual: small reviewed changes, Developer Certificate
of Origin sign-off, and every change that touches a security goal or deviates
from the spec has to say so. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md), then
[docs/architecture/building-and-testing.md](docs/architecture/building-and-testing.md).
The short version of the developer loop:

```sh
just setup    # check and install the pinned tools (idempotent)
just --list   # all recipes
just ci       # everything CI runs (long: about an hour)
```

Note that new features are on hold while the alpha is being tried; bug
reports and documentation fixes are most useful right now.

## Reporting security issues

Please report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md), never in a public issue. There are no supported
versions yet.

## Licence

PassReach follows the [REUSE specification](https://reuse.software). Every
file carries an SPDX header or is covered by [`REUSE.toml`](REUSE.toml); the
full texts are in [`LICENSES/`](LICENSES/).

| Part | Licence |
|---|---|
| Server: `crates/pr-server` (`passreachd`), `crates/pr-admin` | [AGPL-3.0-or-later](LICENSES/AGPL-3.0-or-later.txt) |
| Core crates (`pr-crypto`, `pr-format`, `pr-account`, `pr-vault`, `pr-sync`, `pr-store`, `pr-client`, `pr-sigil`, `pr-i18n`, `pr-wasm`, `pr-gen`, `pr-import`, `pr-match`, `pr-totp`), the CLI `pr-cli`, the browser extension `apps/extension`, `design/`, `i18n/`, `tools/`, `tests/`, spike code | [MPL-2.0](LICENSES/MPL-2.0.txt) |
| Specification and documentation: `spec/`, `docs/`, `README.md`, `README.de.md`, `CONTRIBUTING.md`, `SECURITY.md`, `GOVERNANCE.md`, `ROADMAP.md`, `CHANGELOG.md`, `.github/pull_request_template.md`, Markdown in `spikes/` | [CC-BY-4.0](LICENSES/CC-BY-4.0.txt) |
| `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1) | [CC-BY-4.0](LICENSES/CC-BY-4.0.txt) |
| Bundled fonts Atkinson Hyperlegible Next, Atkinson Hyperlegible Mono, Fraunces (`design/fonts/`) | [OFL-1.1](LICENSES/OFL-1.1.txt) |
| Phosphor Icons sprite (`design/icons/sprite.svg`) | [MIT](LICENSES/MIT.txt) |
| Third-party test vectors: Wycheproof | [Apache-2.0](LICENSES/Apache-2.0.txt) |
| Third-party test vectors: NIST ACVP | [NIST-Software](LICENSES/NIST-Software.txt) |
| Third-party test vectors: IETF RFCs and drafts | [IETF Trust Legal Provisions](LICENSES/LicenseRef-IETF-Trust-Legal-Provisions.txt) |

Files without a comment syntax (JSON, lock files, images, WASM) default to
MPL-2.0, AGPL-3.0-or-later inside the server crates, and CC-BY-4.0 inside
`docs/` and `spec/`. `REUSE.toml` is the
authoritative source; where this table and `REUSE.toml` differ, `REUSE.toml`
wins. `reuse lint` (or `just reuse`) checks it.

## Acknowledgements

PassReach builds on the work of many others:

- **Standards:** FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA); RFC 10073
  (composite ML-DSA); RFC 9180 (HPKE) with draft-ietf-hpke-pq and the hybrid
  KEM drafts draft-irtf-cfrg-hybrid-kems and
  draft-irtf-cfrg-concrete-hybrid-kems; RFC 9106 (Argon2); RFC 5869 (HKDF);
  RFC 6979; RFC 8949 (deterministic CBOR).
- **Cryptography libraries:** [libcrux](https://github.com/cryspen/libcrux)
  (ML-KEM, and ML-DSA as a differential test oracle) and the
  [RustCrypto](https://github.com/RustCrypto) crates (`ml-dsa`, `ml-kem` as an
  oracle, `p384`, `ecdsa`, `chacha20poly1305`, `argon2`, `sha2`, `sha3`,
  `hkdf`), and the [`hpke`](https://github.com/rozbb/rust-hpke) crate.
- **Test data:** Project Wycheproof (C2SP) and the NIST ACVP vectors, and the
  test vectors published with the IETF documents above.
- **Design:** the fonts Atkinson Hyperlegible Next and Mono and Fraunces, and
  Phosphor Icons.
- **Behavioural reference:** [Bitwarden](https://bitwarden.com) was studied as
  a reference for features and behaviour, and the published academic analysis
  of malicious-server attacks on password managers shaped the threat model.
  No Bitwarden code was copied into PassReach. PassReach is not affiliated
  with or endorsed by Bitwarden.
