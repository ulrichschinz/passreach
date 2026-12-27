# 8. Security guide

> **PassReach is an alpha.** Project agents reviewed the code independently of its
> authors several times up to 2026-12-26; there was no external audit. It deviates from the design in
> the ways listed [below](#alpha-deviations). Where this chapter describes the
> design, check that table for what holds today. If you decide to store real
> passwords anyway, follow [chapter 12](12-live-phase.md).

## A good master password

Your master password and your Account Secret Key together open your vault.
The Account Secret Key protects you as long as an attacker does not have it;
the master password is what protects you if they do (for example someone who
has both your server's database and your device's files).

- **Long beats complex.** Use a passphrase of five to seven random words,
  for example chosen with dice from a word list, rather than a short password
  with special characters.
- **Unique.** Never use your master password anywhere else.
- **Memorable.** Nobody can reset it, not even the server's operator. If you
  forget it, only a [recovery code](#the-recovery-code) that you created
  before gets you back in.
- **Typed only into PassReach.** Never into a web page, even one that looks
  like PassReach. The extension's own pages show your home seal; web pages
  cannot.
- Minimum length: 8 characters. That is a technical lower
  bound, not a recommendation.
- Umlauts and accents work on every system: PassReach brings the password
  into one form (NFKC) first. Spaces at the start or end count.

The key derivation is Argon2id with 256 MiB of memory on every guess, which
makes guessing slow, but no key derivation saves a password that is easy to
guess.

## Storing the emergency kit

See [chapter 4](04-first-account.md#how-to-store-the-kit). In short:

- Store the **whole kit link**, on paper or offline.
- Keep it **apart from your master password**.
- Do not store it in PassReach itself.
- Anyone with the kit link and your master password can add a device to your
  account. Anyone with the kit link alone has your Account Secret Key and is
  one guessed password away.

## The recovery code

A recovery code (Settings > Security in the extension, `passreach
recovery-code create` in the CLI) is your way back if you forget the master
password: with the code you set a new one, on a locked device directly
("Forgot the master password?" on the lock screen, `passreach recover`), on a
new device together with the kit link from the emergency kit. Creating,
replacing and removing it needs the master password. Treat the code like the
emergency kit: on paper, in a safe place, never in the vault itself. Code
and kit together open your vault, so keep them in **different** places. Replace the code if someone may have seen
it, or after a device that knew it was lost; a key rotation invalidates it, so create a new one after each rotation.
Without a recovery code, a forgotten master password can only be helped by
another device of the account that is still unlocked.

## Lock times

- **Extension:** locks after a period without activity, default 15 minutes
  (Settings → **Lock after inactivity**: 1, 5, 15, 30 or 60 minutes). It also
  locks when the browser closes, the extension reloads or the operating system
  locks the screen. A changed lock time stays after a restart of the browser.
  Choose a short time on shared or mobile computers.
- **CLI:** each one-shot command locks when it ends. A session started with
  `passreach unlock` locks after 15 minutes without a command
  (`passreach config set lock-minutes`). `passreach shell` stays
  unlocked until `lock`, `quit` or Ctrl-D; do not leave an unlocked shell
  unattended.
- Lock by hand when you step away: popup menu → **Lock**, `> lock`, or `lock`
  in the shell.

## Clipboard

- `passreach copy` clears the clipboard after 30 seconds if it still holds
  the copied value.
- The extension clears the clipboard after 30 seconds (Settings → **Clear the
  clipboard after**) and at once when the vault locks, also if you copied
  something else in the meantime.
- Clipboard managers and clipboard sync between devices may keep copies;
  prefer filling over copying.
- `passreach get --show` prints secrets into your terminal and its
  scrollback.

## Filling safely

- Fill with Enter only when the item is listed under **Here**.
- When the popup asks "Fill on a related site?" or warns that the site is
  not the one the item was saved for, read the addresses. A look-alike domain
  is the classic phishing trick.
- PassReach always asks before filling into a plain `http://` page.

## If a device is lost

Revoke it from another device (extension: **Devices → Revoke device**; CLI:
`passreach devices revoke <device>`). Unless you are sure that it was
locked, answer so: the keys are rotated, so the device cannot read data
written from then on, and you get a new emergency kit (see
[key rotation](07-sync-and-devices.md#key-rotation)). Change the passwords
listed afterwards: the device could have read them.

Before you confirm, look at the list of the devices that stay: each with the
date it was added and by whom. Remove every device you do not know. A thief
could have used your device to add one of his own; such devices have no tick
to begin with. Revoking **without** new keys only makes your server refuse the
device. It does not stop anyone who already took the keys from it.

After a key rotation, create a new recovery code; the old one no longer works.
The steps one by one are in [chapter 12](12-live-phase.md#8-if-a-device-is-lost).

What a lost device exposes:

| Lost | Exposure |
|---|---|
| a computer with a CLI data directory | the Account Secret Key (Linux: a plain file in `<data-dir>/slots/`; macOS: the login keychain, service `passreach-cli`) and the encrypted vault. Only your **master password** then protects the vault; a finder can try to guess it without your server. |
| a computer with the extension | while the vault is unlocked: everything. Locked, or with the browser closed: the same as above, because the Account Secret Key and the encrypted vault are in the browser profile. |
| the server, its disk or a backup | ciphertext and metadata (below). With a [seed key](03-server.md#the-seed-key) stored elsewhere the server's signing key stays encrypted; if the seed key lies on the same disk, or none is used, the finder can impersonate your server. |

This is why the disks of your computers should be encrypted (FileVault, LUKS,
BitLocker), and why a strong master password matters. A new master password does not
help afterwards: the lost files still open with the old one
([chapter 7](07-sync-and-devices.md#somebody-knows-the-old-master-password)).

## What the server can and cannot see

The design goal (`spec/threat-model.md`, goal Z1): the server learns no item
contents and as little metadata as possible.

**The server cannot see:**

- your master password or your Account Secret Key;
- the contents of your items: names, usernames, passwords, addresses, notes,
  tags, which sites you have accounts on;
- your vault keys.

**The server can see:**

- your account ID, device IDs, vault IDs and record IDs;
- how many records you have, their padded sizes, and when they were
  uploaded or fetched;
- when and from which address your devices connect;
- the account chain: the public keys of your devices and the **names and
  platforms of your devices** (for example "PassReach CLI on <host name>"),
  which are signed but not encrypted. Use `--device-name` to choose a
  neutral name;
- the invitation used to create the account.

**The server can try, and is designed to be caught:** changing, reordering,
withholding or replaying old data, or slipping in its own keys or devices.
Your devices check the signed account chain and the signed commits and reject
anything that does not verify ("Server not trusted").

**The server can always:** refuse service. A server that is down or
malicious can keep you from syncing; your devices keep an encrypted copy and
stay usable [offline](07-sync-and-devices.md#offline).

## Alpha deviations

These deviations from the design weaken the protections above. Checked against
the code on 2026-12-24 ([`docs/STATUS.md`](../../STATUS.md) has the working
log).

| Deviation | Consequence |
|---|---|
| `passreachd` has no TLS of its own and listens on loopback only. HTTPS comes from `tailscale serve` or another front end. | Without such a front end, use the server only on the same machine as your clients. |
| On **Linux** the **Account Secret Key** is a plain file (mode 0600) in `<data-dir>/slots/`, not in the Secret Service. On macOS it is in the login keychain (ADR 0695); an old slot file is moved there on first use. `PASSREACH_FILE_SLOTS=1` keeps the file on macOS too. | Anyone who can read your files gets the ASK (Linux, or with `PASSREACH_FILE_SLOTS`). On macOS, programs running as you can still read it through `/usr/bin/security`. |
| The **extension** keeps the Account Secret Key in plain form in the browser profile (`storage.local`), on every system. | Anyone who can read the browser profile gets the ASK; only the master password is left. |
| The server's **signing key** is unencrypted in `passreachd.sqlite3` (mode 0600) unless `passreachd` is started with a seed key ([chapter 3](03-server.md#the-seed-key), ADR 0694). Both install scripts create one. | Without a seed key, whoever copies the server's data directory can impersonate the server. |
| After a server **restore** an account waits until every device has connected and a person confirms that none is missing (SCR-18, SCR-20). | New changes stay on the devices until then ([chapter 3](03-server.md#what-a-restore-means-for-clients)). |
| The lists **Never ask to save on** and **Equivalent domains** are kept in memory only. | They are gone after the next browser restart. |
| The CLI session agent holds the unlocked keys in memory for up to 15 min after the last command. | Malware running as your user can ask the agent for secrets while it runs; end it with `passreach lock`. |
| `passreach`, `passreach-admin` and `passreachd` never leave a core file, and on Linux other programs without root rights cannot read their memory (ADR 0825). Not covered: a crash dump of the browser, which can hold what the extension has in memory, and swap and hibernation, which write memory to the disk. | Encrypt the disk, swap included. |
| A browser does not wipe data that the extension has replaced. After a change of the master password the old password envelope and the old sealed device keys stay in the files of the browser profile (ADR 0830). | The old master password goes on opening the vault from these files or a copy of them, also after new keys. [Chapter 7](07-sync-and-devices.md#somebody-knows-the-old-master-password) says what helps. |
| In the extension, Argon2id runs in a separate WebAssembly instance that is wiped and discarded after each derivation (ADR 0544, 0696). The password itself passes through JavaScript strings, which cannot be wiped. | Copies of the master password can stay in browser memory until garbage collection. |
| Project agents reviewed the code independently of its authors several times up to 2026-12-26; there was no external audit. The attack server (T-01) finds no open bug any more, but it tests the native client only. A 24-hour soak and long fuzzing ended without a finding in December 2026. | Unknown bugs are likely. |

## Reporting a security problem

Please do not open a public issue for a vulnerability. See
[`SECURITY.md`](../../../SECURITY.md) for how to report it.
