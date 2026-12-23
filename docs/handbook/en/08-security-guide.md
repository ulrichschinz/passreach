# 8. Security guide

> **The alpha is not secure enough for real data.** It has had no external
> audit and no security review of the alpha sprint code, and it deviates from
> the design in the ways listed [below](#alpha-deviations). Everything in this
> chapter about the design describes the goal; check the alpha deviations for
> what holds today. **Use test data only.**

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
  forget it, the vault cannot be opened.
- **Typed only into PassReach.** Never into a web page, even one that looks
  like PassReach. The extension's own pages show your home seal; web pages
  cannot.
- Minimum length in the alpha: 8 characters. That is a technical lower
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
and kit together open your vault. Replace the code if someone may have seen
it, or after a device that knew it was lost; a key rotation invalidates it.
Without a recovery code, a forgotten master password can only be helped by
another device of the account that is still unlocked.

## Lock times

- **Extension:** locks after a period without activity, default 15 minutes
  (Settings → **Lock after inactivity**: 1, 5, 15, 30 or 60 minutes). It also
  locks, and in the alpha forgets the account, when the browser closes or the
  extension reloads. Choose a short time on shared or mobile computers.
- **CLI:** each one-shot command locks when it ends. `passreach shell` stays
  unlocked until `lock`, `quit` or Ctrl-D; do not leave an unlocked shell
  unattended.
- Lock by hand when you step away: popup menu → **Lock**, `> lock`, or `lock`
  in the shell.

## Clipboard

- `passreach copy` clears the clipboard after 30 seconds if it still holds
  the copied value.
- **Alpha:** the extension does **not** clear the clipboard. After copying
  from the popup, copy something harmless afterwards. Clipboard managers and
  clipboard sync between devices may keep copies; prefer filling over
  copying.
- `passreach get --show` prints secrets into your terminal and its
  scrollback.

## Filling safely

- Fill with Enter only when the item is listed under **Here**.
- When the popup asks "Fill on a related site?" or warns that the site is
  not the one the item was saved for, read the addresses. A look-alike domain
  is the classic phishing trick.
- The alpha always asks before filling into a plain `http://` page.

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

What a lost alpha device exposes:

| Lost | Exposure |
|---|---|
| a computer with a CLI data directory | the Account Secret Key: on macOS in the login keychain (service `passreach-cli`), on Linux in `<data-dir>/slots/` (a plain file). Together with your master password, a finder can open the account. |
| a computer with the extension | while the browser runs and the vault is unlocked: everything. After the browser closed: nothing about the account remains. |
| the server, its disk or a backup | ciphertext, metadata (below), and the server's **signing key**, which lets the finder impersonate your server |

What you can do in the alpha: since it holds test data only, delete the
account's data on the server (stop the server and delete its data
directory) and start over with a new account. With real data this would not
be enough, which is one reason the alpha must not hold real data.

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
malicious can keep you from syncing; the planned local replica keeps your
vault readable in that case.

## Alpha deviations

These deviations from the design weaken the protections above. They are why
the alpha is for test data only ([`docs/STATUS.md`](../../STATUS.md),
"Alpha sprint").

| Deviation | Consequence |
|---|---|
| The **mock server** (`pr-mock-server`) signs with a fake signer; clients refuse it since H-4 (they verify every response signature, ADR 0691). Use `passreachd`. | None for `passreachd` users. |
| No TLS; HTTP on loopback only. | Use the server only on the same machine as your clients. |
| On **Linux** the **Account Secret Key** is a plain file (mode 0600) in `<data-dir>/slots/`, not in the Secret Service. On macOS it is in the login keychain (ADR 0695); an old slot file is moved there on first use. `PASSREACH_FILE_SLOTS=1` keeps the file on macOS too. | Anyone who can read your files gets the ASK (Linux, or with `PASSREACH_FILE_SLOTS`). On macOS, programs running as you can still read it through `/usr/bin/security`. |
| The server's **signing key** is unencrypted in `passreachd.sqlite3` (mode 0600) unless `passreachd` is started with a seed key ([chapter 3](03-server.md#the-seed-key), ADR 0694). | Whoever copies the server's data directory or a backup can impersonate the server. |
| Vault replicas are **not persisted**; the extension keeps the account in memory only. | No offline use; unsynced changes are lost; every browser restart means a new sign-in and a new device entry. |
| The CLI session agent holds the unlocked keys in memory for up to 15 min after the last command. | Malware running as your user can ask the agent for secrets while it runs; end it with `passreach lock`. |
| In the extension, Argon2id runs in a separate WebAssembly instance that is wiped and discarded after each derivation (ADR 0544, 0696). The password itself passes through JavaScript strings, which cannot be wiped. | Copies of the master password can stay in browser memory until garbage collection. |
| The extension does not clear the clipboard. | Copied secrets stay in the clipboard. |
| No security review, no critique rounds, no fuzzing or coverage run on the sprint code; no external audit. | Unknown bugs are likely. |

## Reporting a security problem

Please do not open a public issue for a vulnerability. See
[`SECURITY.md`](../../../SECURITY.md) for how to report it.
