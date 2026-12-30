<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

# Changelog

All notable changes to PassReach are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project intends to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0 the protocol, the storage formats and every API may still change. Since
2026-12-28 (checkpoint G0) the protocol and the stored formats change only through a
spec change request, and stored data is migrated. What comes next is in [ROADMAP.md](ROADMAP.md).

## [Unreleased]

Nothing released yet. Work on the priority list H-1 to H-6 in
[ROADMAP.md](ROADMAP.md#current-priority-from-2026-12-14) is partly merged; the
open points are in [docs/STATUS.md](docs/STATUS.md).

### Round of 2026-12-23: getting ready for real passwords

Merged, not released. The final review, the 24-hour soak test and long fuzzing
are done (2026-12-27). Update the server and PassReach on all devices together:
older versions refuse to sync after a device was renamed, show other words when
pairing, and cannot read new exports. Accounts and stores of earlier test versions
cannot be used any more: the client says so and changes nothing. Export with the
old version, create a new account and import (ADR 0804).

The specification and the contracts between the packages are frozen since 2026-12-28
(checkpoint G0, [docs/G0-freeze.md](docs/G0-freeze.md)).

Added
- If another device changes the master password or renews the keys, your unlocked devices show which one it was and when. If it was not you, the password you used until now still opens this device, also after a restart: you can read, export, set the password again and remove that device (ADR 0805, 0808).
- A person can end the restore phase, and a device that comes back late can bring its changes over to the restored account (SCR-20, ADR 0776).
- After `passreachd restore` an account takes no new changes until each of its devices has connected and sent back what the backup lacks. The devices do this by themselves and say so meanwhile. `passreach-admin accounts reopen ID|all --yes` ends the phase by hand, for example when a device is lost (SCR-18, ADR 0765).
- Conflicts can be viewed and resolved in the extension and with `passreach conflicts`; the status shows the number of items with open conflicts (ADR 0731).
- Rename this device: `passreach devices rename <name>`, or on the extension's Devices page (SCR-10).
- Import takes over whole items: password history, passkeys, dates, linked fields, collections, SSH keys, archive and trash. What cannot be taken over is named in the report. The extension also imports encrypted PassReach exports. A second import of the same file adds nothing twice (CLI: `--include-duplicates` to import anyway).
- Changing the master password asks whether somebody else may know the old one. With "yes" the keys are renewed right away and you get a new emergency kit; if that is interrupted, PassReach reminds you until it is done (ADR 0830).
- Handbook chapter 12: starting with real passwords, including a lost device and a lost server.
- Tests: an attack server between the real client and a real server (`just attack-test`), a soak test with random changes, network trouble and kills (`just soak`, `just soak-short`), fuzz targets for importers, matching, one-time codes, stored state and server requests (`just fuzz-long`).
- Tests: `just ext-first-day` runs sign-up, pairing, kit sign-in and recovery on the build people get, in both browsers and in CI (ADR 0822). Every single check of the server and the extension that the final review could remove unnoticed has a test of its own or a proof that a second check covers it.
- Tests: a random run with crashes, full disks, restored servers, password changes and new keys on several devices, which compares what was acknowledged with what is there at the end (`crates/pr-server/tests/final_loss.rs`).

Changed
- Vault keys come from the root key of the account; earlier ones travel in the key envelope, and the account chain vouches for them. The separate item with vault keys and its repair are gone (SCR-22, ADR 0800 to 0804).
- A new key rotation replaces an open one, also one that another device never finished. It goes on with an open one only if no device was removed since that began (ADR 0803, 0809).
- The reminder that the new emergency kit is not confirmed stays after "revoke only" and then asks for new keys (ADR 0817).
- If you add a device with the older master password that this device still takes, PassReach says that the newer one is needed (ADR 0808).
- After you changed the master password, each other device also takes the old one until the new one was entered there once. Enter it on every device soon if somebody else knows the old one (ADR 0808).
- Corrected: a new master password does not protect the files of a browser profile, or a copy of them, from somebody who knows the old one, not even with new keys. Handbook chapter 7 says what does help (ADR 0830).
- The emergency kit of the command line has no line for the master password any more.
- An unlocked device keeps working whatever the server does: an answer that is not genuine, or missing, changes nothing on the device and is shown in the status (ADR 0726).
- Before revoking a device or rotating the keys you see every device that stays, with date and origin, and confirm the list. CLI: `--revoke-only`, `--keep`, `--drop`; `--yes` now means revocation with key rotation (SCR-15).
- Locking takes effect at once, also when the server does not answer. The idle lock counts only what you do and notices when the computer slept. Lock time, clipboard time, timeout action and default match mode survive restarts.
- Items with "ask again" ask for the master password in the popup, the vault and the CLI.
- The encrypted export contains history, passkeys and trash, always asks for the master password and is read back before it is handed out. An import creates all items or none.
- PassReach warns before a second passkey for the same account replaces the stored one (SCR-17).
- Filling: a confirmation holds only for the page it names. Registration forms get no stored password, unclear forms are asked about, plain http pages always ask.
- Server backups may be of any size.
- The server keeps old record versions and commits for now; deleting them is implemented but off.
- Unlocking no longer gets slower with every change ever made: a device checks the signature of each change once and keeps a sealed note of it (ADR 0828). With 5000 changes an unlock in Chromium takes about 1.6 s instead of 20 s, in the CLI about 1.5 s instead of 7.5 s.
- After a server restore, a second window or program on a device whose disk had been full could overwrite newer stored changes with older ones; entries were then missing on that device. Devices already affected repair themselves at the next sync (ADR 0832).
- A device that never got the newest keys no longer waits forever after a server restore. It says that only the export is left (ADR 0833).
- After a restore that brings a removed device back, a blocked device can make the emergency kit valid again (SCR-23, ADR 0818).
- "Show emergency kit" hands out a kit only if the server takes the present master password with it. After a restore it sets the missing check value itself, or says that the kit would not work yet (ADR 0818).

Security
- A device of the account that knew your master password could anchor an envelope with a false key. Then this password opened nothing on your other devices after the next lock, and changing the password there made it final. Such an envelope now counts like a wrong password, everywhere (ADR 0816).
- After "revoke only" while a key rotation was open, the next key rotation went on with the open one, whose keys the removed device knew. It now makes new ones (ADR 0809).
- A device of the account could lock the others out of their own data by changing the master password or renewing the keys under a password only it knew (ADR 0808).
- A revoked device can no longer add a helper through the restore endpoint (SCR-14).
- The safety number for pairing has 66 bits instead of 36, with the same English words in every language (SCR-16).
- The master password is normalised (NFKC), so non-ASCII passwords work on every system. A test account whose password was not in that form no longer opens and must be created again.
- A new login never replaces a device that is already stored, so its unsent changes are safe (ADR 0727). A new device stores nothing until the vault heads are checked (ADR 0742).
- After a password change on another device, a key rotation no longer brings the old password back (ADR 0728).
- Device names can no longer contain control or text-direction characters. An address pattern can no longer match foreign pages by closing its own group. A page can no longer find out without a click whether the vault holds a passkey for it.
- Command line: passwords that were typed or shown no longer stay in the buffers of the standard library (ADR 0831). `passreach`, `passreach-admin` and `passreachd` never leave a core file; the systemd units and the compose file switch them off as well (ADR 0825).
- After a restore of the server, a device that no longer fits it could replace the check value of the emergency-kit login, and the newest kit was refused for good. The request now names the password envelope, and the server refuses any other one. Accounts that were hit are repaired the next time the master password is entered on a device that fits the server (SCR-23, ADR 0818).

Fixed
- Deleting an item now also applies if the other side only wrote the item in another way, for example without a list that was stored empty. Before, that counted as a change and the item stayed. Removing the last attachment no longer stores such an empty list. Nothing was lost either way.
- The vault page and a search in the popup stay quick with thousands of items: only the rows in sight draw their sigil. With 2000 items the page was busy for many seconds after opening.
- The last step of the extension's setup opens the import instead of saying that it is not built, and an invitation that was already used says so.
- After a server was restored twice with new keys or a removed device in between, a device the others had gone on without could block the account for everyone. It now keeps its changes to itself and brings them along when it joins. An emergency kit that opens nothing in this state is not shown; one that opens the account is shown as not confirmed, and if it needs another master password than the one just typed, with the time that password was set (ADR 0838).
- After a server restore, the list of devices says "not complete yet" for every device that has something the server lacks, also if it is connected, and where to look. Such a device says itself that it may be holding something back, which device to unlock first, and that you can go on without it: it keeps everything it has. The command line no longer suggests by name to remove a device you went on without (ADR 0838).
- A server that says in turn that it waits for the devices and that it does not can no longer make a sync repeat without end (ADR 0838).
- Ending the wait after a restore no longer reports success on a device that knows of newer keys nobody can bring back: PassReach says what to do instead. If the end was not confirmed after changes had been sent, the message says that they may already be on the server.
- An emergency kit could open nothing after another device had changed the kit login, and a device removed without new keys could still sign in with a value it had set. The kit login is now set again with every kit shown and after every removal; a kit the server has not confirmed says so (ADR 0836).
- With a full password history (20 entries), a change or the return to an old version could drop one of the newest former passwords instead of the oldest. The oldest goes now (ADR 0834). Bringing back an old version keeps every password it replaces in the history, not only the first.
- A device with a damaged local copy of one vault could take over a forked history of the other vault without asking. It now repairs itself only if the server has everything this device has seen, in both vaults; otherwise it warns as before, and "Bring changes over" is the way out. An unsent deletion or a password set back survives the repair (ADR 0835).
- After a password change with a full disk and a server restore, the program said "Restoring" until it was ended. It now goes on by itself or offers to bring the changes over (ADR 0835).
- A second program whose disk had been full could undo a deletion, or turn a new password into a conflict entry, after a server restore (ADR 0835).
- Extension: the page's own "show password" button no longer empties a form that PassReach filled, and nothing you typed is ever cleared. A page cannot offer a password of its own through a script's button. A password generated into a field is offered for saving there too. Server addresses with * or user info are refused, so a prepared link cannot ask for access to all sites (ADR 0837).
- The command line counts an emergency kit or recovery code as handed over only once it was written completely.
- Extension: locking no longer counts as a failed sync. After locking and unlocking a few times in a row, changes of other devices came late, and "offline" could be shown while the server only asked for a pause.
- Extension: a page that loads just while the vault locks shows the lock, not an error.
- Extension: a password that a page only shortens while it is entered (blanks at the ends removed, or cut to its longest length) is offered for saving when a button handled by a script sends it, also if the page changes the field only for a moment (ADR 0837).
- CLI: if the new emergency kit cannot be confirmed right after a key renewal, the message also says that the keys have changed, that the old kit no longer opens the account, and which commands finish the renewal.
- Emergency kit: if the server does not answer, the kit no longer waits for it a second time (ADR 0836).
- Handbook and threat model: after a restore, a device that was removed without new keys before may be able to sign in until one device was locked and unlocked with the master password (threat model no. 9, SCR-25).
- A device that never received the new keys of its account is told to export instead of being asked for a password that opens nothing (ADR 0819).
- After a restore, a device whose newest key rotation could not go back to the server failed at every sync with an internal error.
- The reminder to renew the keys after a password change was lost if another device had renewed them shortly before, and this device heard of it only during the change (ADR 0830).
- Extension: pairing a new browser asks for access to your server. Before, the installed extension never asked and said "offline". If the access is missing later, "Check connection" offers "Allow access" (ADR 0822).
- Extension: logins are offered for saving on many more pages: password made visible, forms in open shadow roots, buttons, links and boxes that a script handles, and sign-up forms with a repeat field, now with the user name (ADR 0824). Handbook chapter 6 lists what is still not noticed.
- Extension: a server that asks for a pause (429) has its own status text instead of "offline" (ADR 0823).
- Extension: the pairing link has its own field; empty invitation and pairing fields say what is missing. The server fingerprint is shown in four groups.
- Command line: a closed pipe (`passreach ls | head`) no longer aborts a command. If output cannot be written for another reason, the status is 1 and the message says so (ADR 0825).
- Command line: before every command a running session sees what other `passreach` commands on the device have changed, also without the server. If one of them renewed the keys, the session ends and the command asks for the master password (ADR 0827).
- Import: CSV files that escape quotes with backslashes (KeePass 1) are read correctly; rows with doubtful quotes are named (ADR 0826).
- Import: one-time codes from KeePass keep length, period and algorithm (KeePass, KeePassXC, KeeOtp, KeeTrayTOTP). What gives no code here, and references such as `{REF:...}`, are named for their entry (ADR 0826).
- Import: the report also names Bitwarden codes and address rules that work differently here, unreadable folders, CSV columns without a name and empty KeePass groups (ADR 0826).
- Server: after a restore, a commit that arrived with a wrong signature no longer blocks the same commit with the right one. Before, a lost device removal could keep an account waiting until the kept commits expired.
- A device that was removed while it still held changes of its own always stays readable, so they can be exported. A lost device removal comes back only together with the changes it refers to; an interrupted connection can no longer leave an account no new device can sign in to (SCR-20, ADR 0796, 0797).
- After a restore of the server, a device that was added after the backup waited for ever if the older ones were gone. A paired one now brings everything back by itself; one that signed in with the emergency kit says which password it needs, or how to export (SCR-20, ADR 0798).
- "Check connection" in the extension reliably shows the way back after a restore; the panel often never appeared.
- One item that has reached its last possible revision no longer stops sync or a key rotation; the security log names the device that wrote it (ADR 0806).
- A device that was removed, or that did not get the new keys, says so instead of blaming the server (ADR 0799, 0807).
- A saved change could be lost by a lost server answer, a key rotation or revocation elsewhere, a second PassReach process, or a slow write (ADR 0720, 0721).
- Saving an edit form that was open while a newer change arrived overwrote that change (ADR 0730).
- A device could be locked out for good if it was cut off during a key rotation or was closed while the keys were rotated elsewhere (ADR 0722).
- After a restore of the server, devices refused it. They now bring back what it lost (ADR 0725).
- A newly added device did not unlock offline before its first sync, and a stopped server behind a proxy blocked the unlock.
- The server handed a commit to other devices before it was stored.
- A captured password is no longer lost when saving fails; entries with a blank name are imported; ports and percent escapes with a sign are refused.

### Added

- Server: Docker deployment with its own Tailscale node, installed by one script (`deploy/docker/install.sh`), operated with `passreach-docker`.
- Extension: changes are sent to the server right after saving, with retries while offline, and a sync button in the status line (ADR 0700).
- Extension: a login without an address says so in the popup and the editor and can take over the current page's address.
- Extension: login forms whose password field is marked `new-password` are filled.
- Tests: a check under Valgrind that no branch and no address in the key derivation, `aead_open` and ML-KEM decapsulation depends on a secret (ADR 0702); the timing tests no longer mistake memory addresses for a leak (ADR 0545).
- Client: two syncs at the same time no longer cause a false "server not trusted".

Product push 2026-12-14 night, second round (w2; details and open points in docs/STATUS.md):
- Extension: clipboard cleared after the set time even with the popup closed; quick view Open in vault / Edit; `sync` and `add device` commands; Fill and remember for this site; one-time code setup from a QR code on the page; row buttons; right-click menu, field keyboard commands and the `pr` address-bar keyword; passkeys on websites (create and sign in through PassReach); generator history, user-name generator, Fill and save / Save for this site and fill; Health page with codes-available and without-address cards; item history with device and changes; key rotation and security log in Settings.
- Real client: health report, item history and restore, generator history, key rotation (rekey, grants, write-ahead record, adoption on other devices), security log, connection check.
- CLI: `type` (auto-type), `ssh-add`, `ssh-key`, `open`, `wifi-qr`, `add --type ssh_key --key-file`, `restore --revision`, `rotate`, `log`, rewritten `doctor`; the unlock session serves simple changes and `run --env`.
- Server/admin: `passreach-admin doctor`, `invite create --for`, `accounts quota|delete|export`; passreachd prints the fingerprint.
- Release: version 0.2.0-alpha.1, `just ext-package`, `just release-native`, `tools/release/install.sh` (`just install`) and a Homebrew formula draft.
- Follow-up (p3): `passreach log`, `rotate status`, `add --key-file` and `wifi-qr` go through the unlock session; `restore --revision` reports the revision after syncing; `add --key-file` no longer prompts for missing fields. Extension tests: passkeys spec runs on the real client build; Firefox real-core run with a generator check.

Product push 2026-12-14 night (details and open points in docs/STATUS.md):

- Autofill matching with the Public Suffix List, all match modes and
  equivalent domains; `passreach match <url>`; filling in shadow roots and
  same-origin frames, a confirmation for cross-origin frames, multi-step
  logins and a default fill shortcut.
- Vault page: Passkeys and Archive views, tags and folders, all 11 item types
  for new items, bulk actions, empty trash, duplicate, previous passwords.
- Search with typo tolerance, ranking and `#tag`, `type:` and `is:` filters.
- Encrypted file attachments (CLI `attach`, extension), stored by passreachd.
- Typed Bitwarden import of cards and identities; `add --type --field`.
- Passkey core: ES256/Ed25519 authenticator and real-client passkey calls.
- Recovery code, recovery on a new or locked device, master password change
  and emergency kit in CLI and extension.
- Live sync over the event stream (extension, `sync --watch`); server graceful
  shutdown, request log, expired-entry cleanup and security headers.
- Release chain (E-12, prepared, nothing published): version
  0.2.0-alpha.1 everywhere from the Cargo workspace; `just ext-package`
  writes reproducible Chromium/Firefox zips, Mozilla's source package,
  release notes from this file and checksums; `just release-native` and
  `just release-native-linux` build macOS arm64 and Linux x86_64 archives;
  signing steps in docs/release.md.
- Installer convenience: `tools/release/install.sh` (`just install`) installs
  CLI, server and admin tool with man page and completions into `~/.local`
  from a checksum-verified archive or a source build, optionally as a
  launchd/systemd user service with a seed key, and uninstalls exactly its
  files; Homebrew formula draft (`just release-homebrew`,
  `packaging/homebrew/passreach.rb`, not published).
- Setup wizard: emergency kit print/save, strength meter, passphrase
  suggestion, save-mode step; language setting; Firefox sidebar command.
- CLI: restore, archive, favourites, duplicate, tags, history, health, run,
  conflicts, doctor, security log, settings, config, `--json`, exit codes,
  completions and man page, Bitwarden export, `pick`, shell line editing.

Feature hour 2026-12-14 evening (details and open points in docs/STATUS.md):

- Offline work: changes go to a persistent outbox before a write returns and
  are sent at the next sync; the CLI and extension load and unlock from the
  stored, verified chain when the server is unreachable; `passreach status`
  and the extension describe sync in plain words.
- Encrypted export and import (PRX1, `passreach export --out`,
  `import --passreach`), CSV import (Bitwarden, Chrome/Edge, Firefox, generic
  `--map`), KeePass 2.x XML import; import in the extension settings.
- Password, passphrase and user-name generator (`passreach generate`,
  `add --generate`, extension generator); TOTP/HOTP/Steam codes
  (`passreach totp`, `get`), one-time codes filled on code pages.
- Device pairing between CLI devices (`passreach pair start|join`), device list
  and revoke (`passreach devices`).
- Extension offers to save or update a login after you sign in (toolbar badge
  only); vault editor match modes, trash, restore and delete for good; lock on
  system screen lock.
- `passreach-admin` (invitations, accounts, server info, backup),
  `deploy/install.sh` with systemd credentials, Tailscale serve notes; the native
  client speaks TLS (http only to loopback).
- Extension export of encrypted PRX1 files, with the key derived in the
  isolated KDF instance (`pr-import` `seal_derived` / `open_derived`).
- Extension device pairing: "Add a device" in the device list (one-time link,
  safety number, master password to confirm) and "Join with a pairing code"
  in setup.
- The last successful sync time is kept across restarts, and sync reports the
  number of merge conflicts it added (was always 0).

- The extension runs Argon2id in a fresh WebAssembly instance per derivation,
  zeroed and discarded afterwards (Chromium: in the service worker; Firefox: in
  a dedicated worker). The alpha-only feature `dev-inproc-kdf` is removed
  (ADR 0304, 0544, 0696).
- The extension locks the vault when the operating system locks the screen
  (new permission `idle`), and the lock screen says why the vault locked on
  its own: inactivity, screen lock or a restart.
- `passreach unlock` / `lock`: a CLI session agent (unix only, 15 minutes idle),
  so read commands need no new sign-in and `passreachd` runs with its default
  rate limits. Writes still sign in per command (H-5).
- `passreach import --bitwarden <file>`: Bitwarden JSON import, plain and
  password-protected. URI match rules and field roles are kept; cards and
  identities are imported as notes; a partial failure reports k of N; the
  import syncs before exit (H-2).
- `passreachd backup-key --out KEYFILE`, `passreachd backup` and
  `passreachd restore` (encrypted backups) and systemd units. A restore rolls
  the server back to the backup's state (H-3).
- `passreachd --seed-key FILE`: the server's signing seed is stored wrapped
  with a key from a file or systemd credential; a migrated data directory
  leaves a tombstone so older binaries fail closed instead of creating a new
  identity (H-4b).
- On macOS the CLI keeps the Account Secret Key in the keychain. The entry is
  bound to the data-directory path: moving or restoring the directory needs
  the kit link again (H-4b).
- Local persistence, step 1: the CLI keeps verified commit pages in
  `client.sqlite3` and replays them on unlock, fail closed (H-1).
- Versioned SQLite migrations with fixtures, and the G0 freeze guard
  (`just g0-freeze`, CI job `g0-freeze`) that refuses changes to frozen files
  without an SCR (H-6; see [docs/G0-freeze.md](docs/G0-freeze.md)).

### Changed

- The client checks the `PassReach-Server-Sig` header on every server response
  and refuses unsigned or wrongly signed responses (H-4a).
- Filling refuses forms that submit to a foreign origin or over `http` (H-4a).
- `--no-rate-limits` is no longer needed or recommended; it stays for tests.
- The time of the last successful sync is kept across restarts and shown in
  CLI and extension status; the conflict count in status and the sync report
  now counts the conflict entries the merge adds (it always showed 0).
- The device-rename proposal is renumbered SCR-10 (two proposals were numbered
  SCR-09).

## [0.1.0-alpha.1] - 2026-12-14

The first alpha: a local server, a command-line client and a browser extension that
work end to end **with test data**.

> **Warning.** This is an alpha. There has been no external audit and no security
> review of the code merged in the alpha sprint; it was merged without critique
> rounds and without the full test suite (`just ci`). Use test data only: no real
> passwords, no real accounts. See [Known gaps](#known-gaps) and
> [SECURITY.md](SECURITY.md).

How to try it: [`docs/START.md`](docs/START.md) (German quick start) and the
[handbook](docs/handbook/en/index.md).

### Added

**Server**

- `passreachd` (crate `pr-server`), a local server for the `/v1` API of
  `spec/api.md`, built on the request pipeline of the mock server
  (`tools/mock-server`). It has a real server identity (composite ML-DSA-87 +
  ECDSA P-384 signature key), signs its responses, verifies client signatures
  (account chains, device and emergency-kit logins, vault commits) and keeps its
  state in `<data>/passreachd.sqlite3` (file mode 0600).
- Options: `--data DIR` (required), `--port N` (default 8787), `--listen ADDR`
  (loopback only), `--new-invite` (prints a one-time invitation link
  `passreach:invite?...`), `--no-rate-limits`, `--test-control` (contract tests
  only; never with real data).

**Command-line client**

- `passreach` (crate `pr-cli`) on the real client. Account commands: `init`
  (create an account from an invitation link and print the emergency kit with the
  Account Secret Key and a kit link), `login [--kit-file PATH]` (join an existing
  account on another device with the emergency kit and the master password),
  `unlock`, `lock`, `status`, `sync`. Item commands: `ls` (with `--favorites`,
  `--archive`, `--trash`, `--codes`, `--tag`), `search`, `get [--show]`, `copy`
  (clipboard cleared after 30 s), `add`, `edit`, `rm [--forever]`, `generate`.
  `shell` keeps one session unlocked between commands. Global options:
  `--data-dir DIR` (default `$PASSREACH_DIR`, else `~/.passreach`), `--lang en|de`,
  and `--fake` for an in-memory demo vault.
- The CLI's `--help` text still says the real client is "not in this build yet";
  that line is out of date, the real client is the default.

**Browser extension** (`apps/extension`, Chromium and Firefox)

- Extension shell with every view (lock screen, popup, vault, setup, devices,
  settings, status) in both themes, first built on the fake client (E-00).
- Alpha build "PassReach (alpha)" on the real core via WASM (`just
  ext-build-alpha`): sign-in with server address, kit link and master password;
  in-memory key holding with idle lock; popup with matches for the current page and
  all items; basic fill of login forms in the top frame (shortcut
  Ctrl+Shift+L / ⌘⇧L, Enter on a match). Tested in Chromium.

**Core crates** (Rust, MPL-2.0)

- `pr-crypto`: cryptographic suite behind traits: ML-KEM (libcrux primary, RustCrypto
  `ml-kem` as test oracle), composite ML-DSA-87 + ECDSA P-384 signatures (RFC
  10073), `seal_to` via HPKE with a hybrid KEM, committing AEAD, Argon2id
  (m = 256 MiB, t = 3, p = 1), HKDF; zeroized key types; vector, differential,
  negative, timing and fuzz tests.
- `pr-format`: own strict deterministic CBOR codec and every wire structure of
  `spec/cddl`; fuzzers.
- `pr-account`: password envelope, Account Secret Key, key envelope, account chain
  with device signatures, devices, emergency kit.
- `pr-vault`: item model with templates (login, card, identity, note, SSH key,
  Wi-Fi, software licence, bank account, ID document, API access, custom), records,
  commits, `state_root`, merge.
- `pr-store`: local storage trait with SQLite (native) and IndexedDB (WASM).
- `pr-sync`: HTTP client for the server API: account creation, logins, chain reads
  and appends, verified commit pulls and commit pushes.
- `pr-client`: the public client API, a `FakeClient` with a sample vault and the
  alpha `RealClient`.
- `pr-wasm`: wasm-bindgen bindings for the extension (fake and real client).
- `pr-sigil`: computed sigils and the home seal (SVG and Braille output).
- `pr-i18n`: German and English user texts (Fluent), shared with the extension.
- Skeleton crates for later packages: `pr-admin`, `pr-match`, `pr-import`,
  `pr-gen`, `pr-totp`.

**Specification and decisions** (CC-BY-4.0)

- `spec/`: protocol, API, labels, errors and threat model, CDDL for every
  structure, and test vectors: **136 structures, 221 valid and 1065 invalid
  vectors**. Draft, not frozen yet (checkpoint G0). Spec change packages SCR-01 to
  SCR-04 and SCR-06 to SCR-08 applied; SCR-05 (passkey PRF unlock) deliberately
  not applied.
- 138 architecture decision records in `docs/adr/`.
- German design documents `docs/01` to `docs/09` (analysis, threat model, security
  architecture, system architecture, implementation plan, decisions, product scope
  and parity, protocol details, design system).

**Tooling and tests**

- `justfile` with the project's recipes (`just ci` and its parts), `docs/dev-setup.md`.
- Vector harness `just vectors`: one checker on native, Node WASM, Chromium and
  Firefox.
- Mock server with fault switches and API contract tests (`tests/api-contract`).
- Test sites (`tests/sites`): 81 form pages and 20 attack pages on `.test` hosts.
- Design tokens, fonts, icons and a pattern book (`design/`).
- Spikes F-03a to F-03h with their results (`spikes/`).
- Licences per [`REUSE.toml`](REUSE.toml) and `LICENSES/`: server crates
  (`pr-server`, `pr-admin`) AGPL-3.0-or-later; core crates, CLI, extension and
  tooling MPL-2.0; specification and documentation CC-BY-4.0; bundled fonts
  OFL-1.1; icons MIT; third-party test vectors under their own terms (Apache-2.0,
  NIST, IETF Trust).

### Known gaps

See [ROADMAP.md, Known alpha gaps](ROADMAP.md#known-alpha-gaps) for the full list.
In short:

- Vault data is not stored locally: unlocking needs the server, the extension
  forgets the account on restart, unsynced edits are lost.
- One-shot CLI commands log in every time; the server must run with
  `--no-rate-limits`.
- The client does not check the server's response signatures.
- Argon2id runs in the core WASM instance (deviation from ADR 0544).
- The Account Secret Key is a 0600 file, not in the keychain; the server key is
  stored unencrypted.
- Pairing and blobs are not persisted on the server; HTTP on loopback only, no TLS.
- Not available: PIN and passkey unlock, pairing, TOTP, attachments, sharing,
  import/export, key rotation, saving logins from a page, fill in iframes and
  Shadow DOM.
- Firefox not re-tested with the real client.
- The binaries and the extension still report version `0.0.0`.
- Deferred: the full `just ci` on `main`, critique and security critique of every
  sprint-merged package, the G0 phase critique, the attack server T-01, the soak
  run, fuzzing runs and the x86_64 bring-up.

[Unreleased]: <repository-url>/compare/v0.1.0-alpha.1...HEAD
[0.1.0-alpha.1]: <repository-url>/releases/tag/v0.1.0-alpha.1
