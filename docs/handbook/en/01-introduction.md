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
- A server that simply refuses service. Your devices are designed to keep a
  local copy for that case (planned, see below).

Two secrets protect your account: your **master password**, which you know,
and your **Account Secret Key**, a long random key that your devices store and
that is printed in your **emergency kit**. A copy of the server's database
alone is useless for guessing your password, because every guess also needs
the Account Secret Key.

## What the alpha can do

The alpha 0.1.0-alpha.1 (2026-12-14) is the first version you can run end to
end. In the alpha test run of 2026-12-14 these worked:

- **Server** `passreachd`: signs every response with a hybrid key
  (ML-DSA-87 + ECDSA P-384), keeps its state in SQLite, checks the
  signatures of clients, issues one-time invitations, enforces rate limits.
- **CLI** `passreach`: create an account (`init`), sign in on a second
  device with the kit link (`login`), add, list, search, show, edit, copy and
  delete logins, generate passwords, sync, and an interactive `shell`.
- **Two devices**: a change made on one CLI device arrives on another after
  `sync`.
- **Browser extension** (tested in Chromium): sign in with the kit link,
  list the items, search, show an item, open the popup with
  Ctrl+Shift+L / ⌘⇧L, and fill username and password into a login form with
  Enter.

## What the alpha cannot do

These are the known gaps and deviations of the alpha, from
[`docs/STATUS.md`](../../STATUS.md) ("Alpha sprint") and
[`docs/START.md`](../../START.md). They are the reason for the test-data-only
rule.

**Not reviewed**

- No external audit. No security review or critique round of the code merged
  in the alpha sprint. The full CI run (`just ci`), fuzzing and coverage were
  not run on this state.

**Security deviations from the design**

- The clients do **not yet verify the server's response signatures**. They
  only check that the server's identity (`server_id`) matches the one in the
  invitation or kit.
- The **Account Secret Key is stored as a plain file** with permissions 0600
  in `<data-dir>/slots/`, not in the operating system's keychain. Anyone who
  can read your files can read it.
- The **server's signing key is stored unencrypted** in its database,
  protected only by file permissions 0600.
- **HTTP on localhost only, no TLS.** The server refuses to listen on
  anything but a loopback address.
- In the extension, Argon2id runs in a fresh WebAssembly instance per
  derivation (ADR 0544); JavaScript copies of the password cannot be wiped.
- The master password is **not normalised** (NFKC). Avoid non-ASCII
  characters in test master passwords.
- The browser extension does not clear the clipboard after copying.

**Missing persistence**

- The clients do not keep the vault on disk. Unlocking needs the server.
  Changes that were not synced when a process ends are lost (the CLI syncs
  automatically after `add`, `edit` and `rm`).
- The extension keeps the account only in memory. After a browser restart or
  a reload of the extension you must sign in again.
- One-shot CLI commands sign in to the server every time unless a session
  runs (`passreach unlock`); with it the server keeps its default rate limits.
- Attachments: the extension sends files up to 40 MiB (the CLI up to 100 MiB).

**Not built yet** (all planned, see the [roadmap](../../../ROADMAP.md))

- Unlock with PIN or passkey; pairing in the extension and a QR code for the
  pairing link (the CLI pairs already); one-time codes (TOTP); sharing; import and export;
  key rotation; saving new logins from a web page; filling inside iframes and
  Shadow DOM; the admin tool (`passreach-admin` prints only its version);
  a printable emergency kit; `passreach doctor`; the Android app.

**Not re-tested**

- Firefox with the real client was not re-tested in the alpha run.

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
- To understand the design: [`docs/architecture/overview.md`](../../architecture/overview.md).
