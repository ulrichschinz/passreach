# PassReach user handbook

This handbook explains how to build, run and use PassReach as it exists
today: the **alpha 0.2.0-alpha.1**. It covers the server
(`passreachd`), the command-line client (`passreach`) and the browser
extension.

> **Alpha warning.** Project agents reviewed the code independently of its
> authors several times up to 2026-12-24; there was **no external audit**. Known gaps are listed in
> [what the alpha cannot do](01-introduction.md#what-the-alpha-cannot-do).
> Try it with test data first. If you then decide to store real passwords,
> follow [chapter 12](12-live-phase.md): keep your previous password manager
> up to date next to it, so that you can go back at any time.

This handbook is also available in German:
[Handbuch (Deutsch)](../de/index.md). The design documents (`docs/01`–`09`,
`docs/START.md`) are written in German and `docs/STATUS.md` in English; the
handbook links to them where they hold more detail.

## Contents

1. [Introduction](01-introduction.md): what PassReach is, the threat model
   in plain words, what the alpha can and cannot do
2. [Installation](02-installation.md): building from source on macOS and
   Linux, the install script (with a user service), the Homebrew draft, the
   server, the CLI, and the extension in Chrome/Chromium and Firefox
3. [Running the server](03-server.md): `passreachd` options, data directory,
   invitations, ports, running as a service, backups, upgrades, rate limits
4. [Your first account](04-first-account.md): invitation, `passreach init`,
   the Account Secret Key and the emergency kit
5. [Command-line client reference](05-cli.md): every command, with examples,
   exit codes and environment variables
6. [Browser extension](06-extension.md): sign-in, lock and unlock, popup,
   vault view, filling logins, shortcuts, settings, status words
7. [Sync and devices](07-sync-and-devices.md): how sync works, a second
   device, conflicts, offline use
8. [Security guide](08-security-guide.md): master password, kit storage,
   lock times, lost devices, what the server can and cannot see, alpha
   deviations
9. [Troubleshooting](09-troubleshooting.md): every message the CLI, the
   server and the extension can show, with cause and fix
10. [FAQ](10-faq.md)
11. [Glossary](11-glossary.md)
12. [Starting with real passwords](12-live-phase.md): install, keep the keys
    safe, first backup and trial restore, move from Bitwarden, lost devices,
    going back

## Quick start

If you only want to try it out on one machine (macOS or Linux, Rust
installed):

```sh
git clone <repository-url> passreach && cd passreach
cargo build --release -p pr-server -p pr-cli

# terminal 1: the server, with a fresh invitation
./target/release/passreachd --data ~/passreach-test/server --new-invite

# terminal 2: create an account with the invitation link printed above
./target/release/passreach --data-dir ~/passreach-test/cli init 'passreach:invite?u=...'
```

Then continue with [chapter 4](04-first-account.md). The same steps in German
are in [`docs/START.md`](../../START.md) (German).

## Conventions

- `$` lines and code blocks are commands for a POSIX shell (zsh or bash).
- `<repository-url>` stands for the address of the repository you build from.
- **Planned** marks a feature that is designed but not built. The
  [roadmap](../../../ROADMAP.md) says when it is expected.
- Output shown in this handbook was produced by the real binaries of the
  alpha with throwaway test data. Identifiers, keys and links in examples are
  shortened or replaced with `…`.

## Licence of this handbook

The handbook is documentation and is licensed under CC-BY-4.0, like all of
`docs/` (see [`REUSE.toml`](../../../REUSE.toml)). The software itself is
licensed per component; see [chapter 1](01-introduction.md#licences).
