# 1. Introduction

## What PassReach is

PassReach is an open-source password manager that you host yourself. One
small server (`passreachd`) runs on a machine you control, for example a
home server. Your devices (the command-line client `passreach` and the
browser extension for Chromium and Firefox) keep the vault encrypted and
sync it through that server.

The design goal that sets PassReach apart: **the vault stays closed and
tamper-evident even if your own server is broken into**, and data recorded
today stays protected against a quantum computer of the future. Everything is
encrypted and signed on your devices. The server stores ciphertext and
signed logs; it never holds a key that opens your vault.

PassReach is planned in two waves:

- **Wave A**: the core, the server, an admin tool, the CLI, the browser
  extension and operations.
- **Wave B**: an Android app.

Shared vaults (for a family) and release 1.0 come after that. The
[roadmap](../../../ROADMAP.md) has the details.

## The threat model in plain words

The full threat model is [`spec/threat-model.md`](../../../spec/threat-model.md)
(English) and [`docs/02-bedrohungsmodell.md`](../../02-bedrohungsmodell.md)
(German). In short, the finished PassReach is designed to protect you
against these attackers:

| Who | What PassReach is designed to do |
|---|---|
| **Someone who controls your server** (a burglar, a stolen disk or backup, a bad hosting operator) | They learn no item contents and as little metadata as possible. They cannot change, swap, insert, delete or roll back your items without your devices noticing. They cannot slip in their own keys or devices. |
| **Someone who records your traffic today and has a quantum computer later** | Everything that lives longer than a session is protected with hybrid encryption: a classical algorithm *and* a post-quantum one, never weaker than either. |
| **A malicious web page** | Logins are filled only into the site they belong to, and only after an action of yours in the extension's own interface. |
| **A thief of a locked device** | A locked device gives nothing away without your master password. |

What PassReach does **not** try to protect against (non-goals):

- Malware on a device while it is **unlocked** (a keylogger, root malware).
  No software password manager can do that; PassReach only keeps the time
  windows short (automatic lock).
- Hiding from your own server **that** you use PassReach and when.
- Someone forcing you to hand over your password.
- A weak master password *when the attacker also has your Account Secret
  Key*. Then only the strength of the key derivation (Argon2id) stands in the
  way.
- A server that simply refuses service. Your devices keep an encrypted local
  copy for that case, so you can still read and edit
  ([offline](07-sync-and-devices.md#offline)).

Two secrets protect your account: your **master password**, which you know,
and your **Account Secret Key**, a long random key that your devices store and
that is printed in your **emergency kit**. A copy of the server's database
alone is useless for guessing your password, because every guess also needs
the Account Secret Key.

## What the alpha can do

This describes 0.2.0-alpha.1 as of 2026-12-22.

- **Server** `passreachd`: signs every response with a hybrid key
  (ML-DSA-87 + ECDSA P-384), keeps its state and attachments in SQLite,
  checks the signatures of clients, issues one-time invitations, enforces
  rate limits. Encrypted backups, a restore, a health check and an install
  script for Docker with Tailscale
  ([chapter 3](03-server.md#running-as-a-service)).
- **CLI** `passreach`: create an account, add devices by pairing or with the
  kit link, all item types, search, one-time codes, attachments, import and
  export, health report, item history, a session (`unlock`) and an interactive
  `shell` ([chapter 5](05-cli.md)).
- **Browser extension** (Chromium and Firefox): create an account or sign in,
  fill logins and one-time codes, offer to save new logins, edit the vault,
  passkeys on websites, generator, import and encrypted export, devices
  ([chapter 6](06-extension.md)).
- **Offline**: the vault stays on the device, encrypted. You can unlock, read
  and edit without the server; changes are sent later. A newly added device must
  sync once first.
- **Devices**: remove a lost device, replace the account keys, set a recovery
  code for a forgotten master password
  ([chapter 8](08-security-guide.md#if-a-device-is-lost)).

## What the alpha cannot do

These are the known gaps and deviations. They were checked against the code on
2026-12-22. [`docs/STATUS.md`](../../STATUS.md) has the working log.

**Not reviewed**

- There has been no external audit.
- The parts merged since 2026-12-14 (server, client, sync, CLI, extension)
  have not had their critique and security-critique rounds.
- The test server that attacks the clients on purpose (T-01) and the 24-hour
  endurance test (T-02) do not exist yet. The full check run (`just ci`, with
  coverage and short fuzzing of the core parsers) passed on 2026-12-15. The
  parsers for imported files are not fuzzed.

**Can cost you data or access**

- **After a restore of the server, devices that know newer changes refuse the
  server** ("Server not trusted") instead of sending those changes again. They
  cannot unlock while that server is reachable. The way out is in
  [chapter 12](12-live-phase.md#if-the-server-is-lost).
- If `passreachd` is stopped while `tailscale serve` still answers for it,
  devices do not switch to offline work; they refuse to unlock
  ([chapter 7](07-sync-and-devices.md#offline)).
- **A newly added device does not unlock offline until it has synced once.** This
  holds after signing in with the kit link, after pairing and after recovery. Run
  `passreach sync` (extension: **Sync now**) once on every added device
  ([chapter 7](07-sync-and-devices.md#offline)).
- A server backup holds at most 64 MiB. Large attachments make it fail.
- When two devices change the same value, both values are kept, but no
  program can show or resolve the conflict yet
  ([chapter 7](07-sync-and-devices.md#conflicts)).
- An export does not contain the content of attachments, only their names and
  sizes; the export names them.

**Security deviations from the design**

- On Linux, and in the browser extension on every system, the **Account
  Secret Key is stored without protection by the operating system**. Anyone
  who can read your user's files can read it; your master password is then
  the only protection. On macOS the CLI uses the login keychain.
- Without a [seed key](03-server.md#the-seed-key) the **server's signing key
  is stored unencrypted**. Both install scripts set one up.
- `passreachd` has no TLS of its own and listens on loopback only. HTTPS comes
  from `tailscale serve`; that connection is not post-quantum hybrid by
  PassReach's own doing.
- The master password is **not normalised** (NFKC). Use only plain letters,
  digits and ASCII symbols, no umlauts or accents.
- JavaScript copies of the master password in the extension cannot be wiped.
- Settings such as the lock time last only until the browser or its extension
  background restarts; then the defaults apply again (lock after 15 minutes,
  clipboard cleared after 30 seconds).

**Not built yet** (planned, see the [roadmap](../../../ROADMAP.md))

- Unlock with PIN or passkey; a QR code for pairing; shared vaults; filling
  cards and identities into forms; the Android app; moving an account to
  another server address; signed releases and store packages.

**Less tested**

- Firefox with the real client passed its automated test on 2026-12-14; that
  test needs a running server and is not part of `just ci`. Edge, Brave and
  Vivaldi were not tested.

## Licences

PassReach is licensed per component, as decided in D-01
([`docs/06-entscheidungen.md`](../../06-entscheidungen.md), German) and
recorded in [`REUSE.toml`](../../../REUSE.toml). The licence texts are in
[`LICENSES/`](../../../LICENSES/).

| Part | Licence |
|---|---|
| Server: `crates/pr-server` (`passreachd`), `crates/pr-admin` (`passreach-admin`) | AGPL-3.0-or-later |
| Core crates (`crates/pr-*` except the two above), the CLI (`crates/pr-cli`), the browser extension (`apps/extension`), tools (`tools/`), spikes | MPL-2.0 |
| Specification (`spec/`) and documentation (`docs/`, `README.md`, `README.de.md`, `CONTRIBUTING.md`, `SECURITY.md`, `GOVERNANCE.md`, `ROADMAP.md`, `CHANGELOG.md`, `.github/pull_request_template.md`) | CC-BY-4.0 |
| `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1) | CC-BY-4.0 |
| Bundled fonts in `design/fonts/` | OFL-1.1 |
| Phosphor icons in `design/icons/` | MIT |
| Third-party test vectors (Wycheproof; NIST ACVP; IETF RFC vectors) | Apache-2.0; NIST-Software; LicenseRef-IETF-Trust-Legal-Provisions |

Every source file carries its own SPDX header; `reuse lint` checks this.

## Where to go next

- To build PassReach: [chapter 2](02-installation.md).
- To start with your own passwords: [chapter 12](12-live-phase.md).
- To understand the design: [`docs/architecture/overview.md`](../../architecture/overview.md).
