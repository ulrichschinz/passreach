# 5. Command-line client reference

`passreach` is the PassReach command-line client. It works on the same
account as the browser extension and talks to your `passreachd`.

> PassReach is an alpha. Read the [alpha warning](index.md) before you store
> real passwords.

## How the alpha CLI behaves

Read this first; it explains most surprises.

- **Every command is its own session.** A command that needs the vault
  (`ls`, `get`, `add`, …) asks for the master password, opens the vault,
  fetches what is new, does its work and forgets the keys when it ends. Use
  [`passreach unlock`](#unlock) or [`passreach shell`](#shell) to stay
  unlocked across several commands.
- **It works without the server.** The vault stays on this device, encrypted.
  With the server off, `status` says `offline`, and reading and changing
  items still work. Creating an account, signing in on a new device, pairing,
  and attachments need the server.
- **Changes are synced at once.** After `add`, `edit` and `rm` the CLI syncs
  before it exits. If that sync fails, the change is already stored on this
  device; the CLI prints a note, exits with status 0 and sends the change at
  the next sync (see [exit status](#exit-status)).
- **`passreach unlock` opens a session** for read commands and simple
  changes, so they do not sign in again and the server keeps its default rate limits
  ([unlock](#unlock)). Do not run the server with `--no-rate-limits`.
- Prompts (`Master password:` and the like) go to standard error; results go
  to standard output. Hidden prompts switch off terminal echo. When standard
  input is not a terminal (a pipe), each prompt reads one plain line and new
  passwords are asked only once, which makes scripted test runs possible
  (`recover` always asks for the new password twice).
- Some commands ask for the master password once more, although they have just
  opened the vault: `passwd`, `recovery-code create` and `remove`, `rotate` and
  `devices revoke`. The second time proves that it is you.

## Synopsis

```
passreach [global options] <command> [arguments]
```

### The built-in help

`passreach help`, `passreach --help` and `passreach <command> --help` all
print the same text. This is the output of the alpha binary:

```
Usage: passreach [--fake [--empty] [--seed N]] [--data-dir DIR] [--lang en|de] <command> [args]

Account
  init [<invite-link>] [--yes] [--device-name N]
                                  create an account (prints the emergency kit)
  login [--kit-file PATH]         join an existing account on this device
                                  (emergency kit + master password)
  pair start                      add a new device: shows a pairing link,
                                  then the safety number; approve with the
                                  master password
  pair join [--link-file PATH]    join an account from another device's
                                  pairing link (asks for it if no file)
  devices                         the account's devices (name, platform, last seen)
  devices rename <name>           give this device a new name, shown on all
                                  devices (update passreach on them first)
  devices revoke <device> [--yes] remove a device (name, id or id prefix);
                                  needs the master password. Rotates the keys
                                  unless the device was surely locked; --yes
                                  asks nothing and rotates (--out: the new kit
                                  as a file). Shows every device that stays;
                                  --keep / --drop <device> change that list.
                                  --revoke-only keeps the keys: this does not
                                  stop anyone who already has them
  rotate [--yes] [--out PATH]     rotate the account keys (lost device, or
                                  on demand): re-encrypts the vault, shows
                                  the new emergency kit (--out: as a file)
  rotate status                   whether a key rotation waits for its kit
  rotate confirm-kit              the new kit is printed or saved: finish
  recovery-code [status]          whether a recovery code is set up
  recovery-code create [--yes]    create (or replace) the recovery code; shown
                                  once; needs the master password
  recovery-code remove [--yes]    remove the recovery code (master password)
  passwd                          change the master password (asks for the
                                  current and the new one; other devices then
                                  unlock with the new one)
  kit [--out PATH]                show the emergency kit again (master
                                  password); --out writes it as a text file
                                  (mode 600) to print and then delete
  recover [--kit-file PATH]       forgot the master password: recovery code +
                                  new password (a new device also needs the kit)
  unlock                          start a CLI session (15 min idle): reads
                                  and simple changes then need no password
  lock                            end the session / lock the vault
  status                          account, lock, server trust, sync state
  sync [--watch]                  sync now; --watch follows changes live
  after-restore [status]          after the server was restored from a backup:
                                  which devices are missing
  after-restore confirm [--lost DEVICE]… [--yes]
                                  no device is missing: let them sync again
                                  (--lost: go on without this one)
  after-restore bring-over        on a device the others went on without:
                                  bring its changes over (master password)
  log [--limit N]                 security log: devices added/revoked, password,
                                  recovery code, key rotation, kit shown (alias security-log)
  doctor [<server-url>]           check the connection to the server step by step

Items
  ls [--favorites|--archive|--trash|--codes] [--tag T]
  search <terms…>                 full-text search (#tag, prefixes)
  match <url>                     items for a page address (autofill rules)
  get <item> [--show]             show fields; secrets only with --show
  totp <item>                     show the current one-time code and seconds left
  copy <item> [--field LABEL]     copy the password (or a field); cleared after 30 s
  type <item> [--field LABEL] [--enter] [--no-tab] [--delay S] [--yes] [--dry-run]
                                  type user name, Tab, password (or one field) into
                                  the window that has the focus after a countdown
                                  (osascript on macOS, xdotool/wtype on Linux)
  pick [<terms>] [--field LABEL] [--show]
                                  fuzzy-find an item, choose it from a numbered list,
                                  then copy it (or show it with --show)
  open <item> [--copy]            open the item's web address in the browser;
                                  --copy also copies the password (30 s)
  ssh-add <item> [--lifetime S] [--confirm]
                                  add an SSH key item to the running ssh-agent
                                  (through ssh-add's stdin, never a file)
  ssh-key <item>                  print the public key of an SSH key item
  add <name> --type ssh_key --key-file PATH
                                  store an SSH key from its file (and PATH.pub);
                                  asks nothing: other fields only from --field
  wifi-qr <item>                  show a Wi-Fi item as a QR code to join (needs qrencode)
  add <name> [--url U]… [--username U] [--generate [generator options]]
             [--tag T]… [--notes N] [--favorite] [--totp] [--reprompt]
                                  add a login; asks for the password, empty = generate;
                                  --totp asks for the one-time code secret or otpauth:// link
  add <name> --note --notes TEXT [--tag T]…
                                  add a secure note
  add <name> --type card|identity|… [--field Label=value]…
                                  add another item type (an unknown type lists
                                  them); hidden fields are asked for
  edit <item> [--name N] [--url U]… [--username U] [--password|--generate]
              [--tag T]… [--notes N] [--favorite|--no-favorite] [--totp]
              [--reprompt|--no-reprompt]
  rm <item> [--forever [--yes]]   move to the trash (or delete for good)
  attach ls <item>                list an item's attachments
  attach add <item> <file> [--name N]
                                  encrypt and upload a file (at most 100 MiB)
  attach get <item> <attachment> [--out PATH] [--force]
                                  download and decrypt (file mode 0600)
  attach rm <item> <attachment> [--yes]
                                  remove an attachment from the item
  restore <item>                  bring an item back from the trash
  restore <item> --revision N     bring back an old version (see history)
  empty-trash [--yes]             delete everything in the trash for good
  archive <item> / unarchive <item>
                                  move into / out of the archive
  fav <item> / unfav <item>       mark / unmark as favourite
  duplicate <item>                copy an item ("… (copy)")
  tags                            every tag with its item count
  conflicts [--show]              items changed on two devices, with both values
  conflicts resolve <item> [--number N] --keep|--use-other
                                  keep the values the item has now or take the
                                  other ones; --number: only this one
  health                          weak, reused and old passwords, logins without 2FA
                                  (and sites that offer it), logins without address;
                                  offline, nothing is sent
  run --env VAR=<item>[#field]… -- <command> [args]
                                  run a command with secrets in its environment
                                  (password unless #field names another field)
  history <item>                  revisions of an item (who, when, what)
  history restore <item> --revision N
                                  go back to an older revision (as a new one)
  import --bitwarden <file>       import a Bitwarden JSON export (plain or password-protected)
  import --passreach <file>       import an encrypted PassReach export (PRX1)
  import --csv <file> [--map M]   import a CSV (Bitwarden, Chrome/Edge, Firefox; others with
                                  --map title=Name,url=URL,username=User,password=Pass,...)
  import --keepass <file>         import a KeePass 2.x XML export
                                  every import leaves out what the vault already has and
                                  says so (--include-duplicates imports it anyway), and
                                  names everything it could not take over
  export --out <file>             encrypted export of all items with history, passkeys and
                                  trash (PRX1); asks for master and export password
  export --format bitwarden --out <file>
                                  password-protected Bitwarden JSON (for Bitwarden apps)
  generate [--length N] [--no-symbols] [--no-upper] [--no-lower] [--no-digits] [--easy]
                                  random password (default 20 characters, all classes;
                                  --easy leaves out 0 O 1 l I and quotes)
  generate --words N [--separator S] [--capitalize] [--number]
                                  passphrase from the EFF large word list (default 5 words, separator -)
  generate --user [--email ADDRESS | --domain DOMAIN]
                                  user name: random word, plus address or catch-all address

  shell                           interactive session: stays unlocked between commands;
                                  Tab completes commands and item names, up/down
                                  recalls earlier lines (kept in memory only)

Settings and tools
  settings                        account settings (shared with the extension)
  settings set default-match host|domain|exact|prefix|never
  settings set servers URL[,URL…] server endpoints (https://, 1 to 8)
  settings never-save add|rm HOST never offer to save logins on HOST
  config [list]                   show the CLI settings
  config set <key> <value>        server (URL), lock-minutes (1-480, session idle time)
  config get|unset <key>, config path
  completions bash|zsh|fish       print a shell completion script
  man                             print the man page (roff)
  help, version

Scripting
  --json                          JSON output for ls, search, get, totp, status,
                                  devices, tags, history, duplicate, health,
                                  attach ls, conflicts,
                                  log, recovery-code, doctor, settings, config
                                  (get --json shows hidden values only with --show)
  Exit codes: 0 ok, 1 error, 2 wrong usage, 3 locked / no account / wrong
  password, 4 no or ambiguous match, 5 cancelled

<item> is a name, an id, a unique id prefix (8 hex digits as `ls` shows) or a
search with one hit.

Backends: without --fake the real client (your account on passreachd) is used.
--fake runs pr-client's in-memory demo: sample vault, master password
"correct horse battery staple", nothing is kept after the process ends —
use `passreach --fake shell` for a session. --empty starts without account
(try `init` and `login`; demo kit key: see `passreach --fake demo-info`).
```

## Global options

Global options may appear anywhere on the command line, before or after the
command.

| Option | Meaning |
|---|---|
| `--data-dir DIR` | Where this device keeps its data. Default: `$PASSREACH_DIR`, else `~/.passreach`. Created with mode 0700 if missing. |
| `--lang en\|de` | Language of the messages that come from the client core (error texts). Default: from `LC_ALL`, `LC_MESSAGES` or `LANG`, else English. Most of the CLI's own texts are English only. |
| `--fake` | Use the built-in demo backend instead of your server: a sample vault of 200 items, master password `correct horse battery staple`, nothing is kept after the process ends. |
| `--empty` | With `--fake`: start without an account (to try `init` and `login`). |
| `--seed N` | With `--fake`: seed of the generated sample vault. |
| `--help` | Print the help text (same as `help`). |

Option syntax: `--key value` and `--key=value` are equivalent. `--` ends
the options; every word after it is an argument. Options that may be repeated
(`--url`, `--tag`) collect all values; for the others the last one wins.

Note: any command that opens the real backend creates the data directory if
it does not exist, even a mistyped command. Use `--data-dir` (or
`PASSREACH_DIR`) consistently.

Where the Account Secret Key is kept: on **macOS** in the login keychain
(service `passreach-cli`, account `<data-dir>/<slot>`; ADR 0695). A slot file
left in `<data-dir>/slots/` by an older version is moved into the keychain on
first use and then deleted. A data directory whose path contains spaces or
quotes is refused on macOS; choose another path or set
`PASSREACH_FILE_SLOTS=1`. On **Linux** it stays a plain file (mode 0600) in
`<data-dir>/slots/`.

## Naming items: `<item>`

Wherever a command takes `<item>`, you may give, tried in this order:

1. a full item ID (32 hex characters, as `get` shows);
2. the exact item name, case-insensitive;
3. a unique ID prefix of at least 4 hex characters (`ls` shows 8);
4. a search with exactly one hit.

Item names may be given without quotes; all words after the command are
joined with spaces (`passreach get Example Forum`). If a name matches more
than one item, the CLI lists them and asks for the ID:

```
error: "Bank" matches several items; use the id:
  68a24458  Bank
  945cddaa  Bank
```

## Account commands

### init

```
passreach init <invite-link> [--yes] [--device-name NAME]
```

Creates a new account on this device with an invitation link from your
server and prints the emergency kit. Interactive: it asks you to confirm the
server fingerprint (`--yes` skips this), asks for a new master password
(twice on a terminal, at least 8 characters), prints the kit and waits until
you type `saved`. Full walk-through: [chapter 4](04-first-account.md).

| Option | Meaning |
|---|---|
| `--yes` | Do not ask whether the fingerprint matches. |
| `--device-name NAME` | Name of this device (default `PassReach CLI on <host name>`, at most the client's maximum length). |

Without a link this version falls back to the demo backend's invitation
(`(no invitation given; using the fake server's demo invitation)`), which is
of no use with a real server. Always pass the link.

Fails if the device already has an account (`AccountExists`) or if a plain
`http(s)://` address is given instead of a link.

Server addresses in the link may be `https://` (for example
`https://<machine>.<tailnet>.ts.net` behind `tailscale serve`; the
certificate is checked against the Mozilla root store built into the CLI)
or plain `http://` on loopback (`127.0.0.1`, `localhost`, `::1`). Any other
`http://` address is refused before a connection is made. A failed TLS
handshake is reported as `TLS: …`, not as offline.

### login

```
passreach login [--kit-file PATH] [--device-name NAME]
```

Signs this device in to an existing account with the **kit link** and the
master password. Without `--kit-file` it asks for the kit (hidden input):

```
$ passreach --data-dir ~/passreach-test/cli-2 login --device-name second-test
Enter the kit link (passreach:kit?…) from your emergency kit; on a signed-in device `passreach kit` shows it.
Kit link:
Master password:
Signed in; this device has joined the account.
Account: de2025ec…3d4669  Device: 0879ea07…416e0c
```

| Option | Meaning |
|---|---|
| `--kit-file PATH` | Read the kit link from a file (surrounding white space is ignored). |
| `--device-name NAME` | Name of this device. |

Only the full kit link works; a bare Account Secret Key fails
with `InvalidInput: kit (Malformed)`. See
[chapter 7](07-sync-and-devices.md#adding-a-second-device).

The device is complete after that: it also opens without the server.

### pair

```
passreach pair start
passreach pair join [--link-file PATH] [--device-name NAME]
```

Adds a device by pairing (`spec/protocol.md` §9.1). `pair start` runs on a
signed-in device: it prints a pairing link (secret, 10 minutes), waits for
the new device, shows its name and the safety number and asks whether both
devices show the same words; approving needs the master password. `pair
join` runs on the new device: it reads the link (hidden prompt, or
`--link-file`), shows the safety number and asks the same question. The
keys leave the existing device only after both said yes. See
[chapter 7](07-sync-and-devices.md#pairing-a-cli-device).

### devices

```
passreach devices
passreach devices rename <name>
passreach devices revoke <device> [--yes] [--revoke-only]
                  [--keep <device>]... [--drop <device>]... [--out PATH]
```

`devices` lists the account's devices: id prefix, name, platform, when the
server last saw it, and which one is this device or revoked.
`devices rename` gives **this** device a new name (1 to 64 bytes, no
control characters; quote a name with spaces). The name is signed into the account's chain and every device
shows it after its next sync. A device can only rename itself. **Update
PassReach on all your devices first**: a version without this command refuses
to sync once a device was renamed.

`devices revoke` removes another device
(name, id or id prefix of at least 4 digits). It asks whether the device was
surely locked, shows every device that stays (date added, and by whom), and
asks for the master password. Devices that the removed one added are left out
unless you name them with `--keep`; `--drop` removes a further one.

Unless you say it was surely locked, the account keys are rotated as well (as
with `passreach rotate`, below): the new emergency kit is shown and you are
asked to confirm it; then the logins the device could have read are listed.
`--yes` asks no questions and takes this safe way; with `--out` the new kit
goes into a file and the rotation is finished. `--revoke-only` keeps the keys:
the server refuses the device from then on, but anyone who already has the
keys from it can still read what they copied. See
[chapter 7](07-sync-and-devices.md#your-device-list).

### after-restore

```sh
passreach after-restore [status]
passreach after-restore confirm [--lost DEVICE]… [--yes]
passreach after-restore bring-over
```

Only after a server backup was restored
([chapter 3](03-server.md#what-a-restore-means-for-clients)). Without a
subcommand it shows when the backup was made, which devices the server knows and
which are not complete yet. `confirm` asks for each of those whether to go on without
it, then whether a device was added after the backup, and after that lets them all
sync again. `--lost` answers the first question for one device (name or ID), `--yes`
the second; if a device is not complete yet that you did not name, the command changes
nothing. If the device you run it on is holding something back itself, it says so below the
list. `bring-over` brings back a device the others went on
without: it asks for the master password of the other devices and takes along
everything that only this device has.

### recovery-code

```
passreach recovery-code [status]
passreach recovery-code create [--yes]
passreach recovery-code remove [--yes]
```

A recovery code lets you set a new master password if you forget it
(together with your emergency kit on a new device). `status` says whether
one is set up. `create` asks for the master password and prints a new code
once, as `RC-` and 13 groups of 4 characters: write it down and keep it
**apart from** the emergency kit, because the two together open your vault. If a code was already set up, `create` replaces it (it
asks first; `--yes` skips the question) and the old code stops working.
`remove` asks for the master password and removes the code; a forgotten
master password can then no longer be reset. Anyone who has your recovery
code and your emergency kit can open your vault. A key rotation also
invalidates the code.

### passwd (alias: change-password)

```
passreach passwd
```

Changes the master password. It asks for the current master password and
the new one (twice on a terminal); the new one needs at least 8 characters.
A wrong current password changes nothing. Your other devices unlock with the
new password after their next sync, and until then they name the device that
changed it
([chapter 7](07-sync-and-devices.md#the-master-password-was-changed-on-another-device)).
The emergency kit and the recovery code stay valid.

Then it asks whether somebody else could know the old master password. Enter keeps
the default, no, and so does the end of a script's input. With `y` it goes on with
[`rotate`](#rotate-alias-rotate-keys) at once: check the devices that stay, and store
the new emergency kit. If that is interrupted, the password is changed all the same,
and PassReach says at every unlock and in `status` that the keys are not renewed yet;
`passreach rotate` makes up for it.

### kit (alias: emergency-kit)

```
passreach kit [--out PATH]
```

Shows your emergency kit again (account ID, servers, server fingerprint,
Account Secret Key and kit link) after asking for the master password.
With `--out` it writes the kit as a text file instead, readable only by you
(mode 600); an existing file is never overwritten. Print it, then delete the
file: it holds your Account Secret Key.

### rotate (alias: rotate-keys)

```
passreach rotate [--yes] [--keep <device>]... [--drop <device>]... [--out PATH]
passreach rotate status
passreach rotate confirm-kit [--yes]
```

Rotates the account keys (after a lost device, or on demand): asks first
(`--yes` skips the questions), shows every device that stays (as `devices
revoke` does), then asks for the master password; re-encrypts
every item, shows the new emergency kit (with `--out` written as a file,
mode 600) and asks whether it is printed or saved. Yes finishes the
rotation; no leaves it open until `passreach rotate confirm-kit`. The old
kit no longer opens the account, and a recovery code stops working. Destroy
the old kit once a new server backup is stored off the server; older backups
open only with it. `status` says whether a rotation is open and how many items
are re-encrypted. While a rotation is open, `rotate` finishes that one; with
`--keep` or `--drop` a new one for other devices replaces it. Other devices take the
new keys over at their next unlocked sync; see
[chapter 7](07-sync-and-devices.md#key-rotation).

### recover

```
passreach recover [--kit-file PATH] [--device-name NAME]
```

For a forgotten master password. On a device with a locked account it asks
for the recovery code and a new master password (twice); the device keeps
its place in the device list. On a device without an account it first asks
for the kit link from your emergency kit (or reads it from `--kit-file`);
the device then joins the account like `login` and the new master password
is set. Your other devices ask for the new password at their next unlock.
The recovery code keeps working; create a new one if someone may have seen
it.

### unlock

```
passreach unlock
```

Asks for the master password once and starts a **CLI session**: a small
background process (the agent) holds the unlocked keys and the server session
in memory only, never on disk. It listens on the socket
`<data-dir>/run/agent.sock` in a directory only you can open (mode 0700).

```
Unlocked. The session stays open for 15 min after the last command; `passreach lock` ends it.
```

Before every command the agent looks up what other `passreach` commands on this
device have changed meanwhile, also without the server. If the keys were renewed
on this device in the meantime (`rotate`, also as part of `passwd`), the session ends:
only the master password opens the new keys, so the command asks for it.

While the session runs, these commands go to the agent: no password prompt
and no new sign-in at the server, so the server's default rate limits stay on.

- read: `ls`, `search`, `match`, `get`, `copy`, `totp`, `status`, `sync`,
  `generate` (without the entropy estimate), `tags`, `history`, `health`,
  `devices`, `security-log`, `conflicts` (the list), `recovery-code status`,
  `rotate status`, `settings` (the list), `attach ls`, `ssh-key`, `wifi-qr`,
  and the values for `run --env`, `type` and `pick` (the command itself runs in your shell);
- change (then synced at once): `fav`/`unfav`, `archive`/`unarchive`, `rm`
  (to the trash), `restore`, `duplicate`, `edit` without `--password` and
  `--totp`, and `add` with `--generate`, `--note` or
  `--type … --key-file`.

Everything that needs an answer on the terminal (a new password, a one-time
code secret, a confirmation such as `rm --forever`), works with files
(`import`, `export`, `attach add/get`) or proves the master password again
(`kit`, `passwd`, `recovery-code create`, `devices revoke`) runs in your own
process and asks for the password. After 15 minutes
without a command the agent locks and ends; `passreach lock` ends it at once.
Without a session every command asks for the password, as before.
Items with "ask for the password again" cannot be shown through the session
(the agent has no terminal); the command then fails, it never shows the secret.
A change to such an item runs in your own process instead and asks there.
Without a session, about five commands per minute reach the server's sign-in
limit; the CLI then says "The server is limiting requests from this address
for a moment" (code `RateLimited`). Wait a minute or use `passreach unlock`.

`cannot open the session socket: path must be shorter than SUN_LEN` means that
the path of the data directory is too long for a socket (about 100 characters
with `/run/agent.sock`). Choose a shorter `--data-dir`.

Inside the shell it unlocks for the rest of the shell (`Unlocked.`).

### lock

```
passreach lock
```

Locks the vault (`Locked.`). The client first tries to push changes that are
not synced yet. Mainly useful inside the shell.

### status

```
passreach status
```

Shows the state of this device. Needs no password.

```
Vault:        locked
Account:      de2025ec…3d4669
This device:  aca3472e…7be093
Servers:      http://127.0.0.1:8787
Fingerprint:  TA5Y6QONHGE7TRLEIXXQJY5MXZXN6JCO43WMFZ4UPNNXZ6MKMP7Q
Server trust: ok
Connection:   online, connected to the server
```

`Connection` is `online, connected to the server`, `online, syncing now` or
`offline, changes will be sent later`. When the vault is unlocked (in the
shell or with a session), three more lines say in plain words what waits for the server, when
this device last synced and whether items need checking:

```
Pending:      2 changes waiting for the server
Last sync:    5 minutes ago
Conflicts:    none
```

`Last sync` is the last successful sync of this device; it is remembered when
the program ends.

| Field | Values |
|---|---|
| Vault | `no account`, `locked`, `unlocked` |
| Server trust | `ok`; `SERVER UNTRUSTED (<reason>)`; `SERVER IDENTITY MISMATCH`. After a restored server backup: `server behind (re-uploading)` or `restoring (waits for your devices: passreach after-restore)`. `removed from the account`: another device removed this one; `new keys are missing`: the account keys were changed and this device did not get the new ones; both come with what you can do. `status` does not check the vault, so it can say `ok` while `ls` and `sync` fail with `[ServerUntrusted]`; the error counts. |
| Connection | `online, connected to the server`, `online, syncing now`, `offline, changes will be sent later` |

What the trust states mean: [chapter 9](09-troubleshooting.md#server-trust-states).
Without an account only `Vault`, `Server trust` and `Connection` are shown.

### sync

```
passreach sync
```

Fetches the changes of other devices and sends this device's pending
changes:

```
Synced: 0 received, 0 sent, 0 new conflict(s).
```

Because every one-shot command fetches what is new when it unlocks, `sync` is
mostly useful in the shell, or to check the connection.

```
passreach sync --watch
```

Syncs once, then stays connected and fetches every change another device
makes, within about a second, until you press Ctrl-C:

```
Synced: 0 received, 0 sent, 0 new conflict(s). Watching for changes (Ctrl-C ends).
Changed: 1 received, 0 new conflict(s).
```

The server only sends a hint that something changed; the CLI then fetches
and checks the change like any other sync. If the connection drops, it says
`Connection lost (...)` and tries again after 1 s, then up to every 60 s.
Locking the vault or a server that fails its checks ends the command with
an error. `--watch` never runs inside the session agent. A server accepts at
most five such live connections per device.

## Item commands

The CLI creates **logins** (name, username, password, addresses, tags,
notes, favourite, one-time code), **secure notes** (`add --note`) and every
other item type (`add --type`, see [add](#add)). Files are attached with
[`attach`](#attach-alias-attachment).

### ls (alias: list)

```
passreach ls [--favorites | --archive | --trash | --codes] [--tag TAG]
```

Lists items, one per line:

```
68a24458  Bank           *    login      bob  bank.test
3cfbe54c  Example Forum       login      alice  community.forum.test
7c3fa29b  Mail                login      carol
3 item(s)
```

Columns: ID prefix, name, marks, type, subtitle (the username), host of the
first address. Marks: `*` favourite, `T` has a one-time code, `^` change not
yet synced, `!` has a conflict. An empty list prints `(no items)`.

| Option | Lists |
|---|---|
| (none) | all items that are not archived or in the trash |
| `--favorites` | favourites |
| `--archive` | archived items (see [`archive`](#more-item-commands)) |
| `--trash` | items in the trash |
| `--codes` | items with a one-time code |
| `--tag TAG` | only items with this tag; combines with the options above |

### search (alias: find)

```
passreach search <terms…>
```

Full-text search over the items; prints the same list as `ls`. Word prefixes
match (`search Exa` finds "Example Forum"); `#tag` searches by tag
(`search '#test'`; quote it, since `#` starts a comment in most shells).

### match (alias: for)

```
passreach match <url>
```

Lists the items for a page address by the same rules the extension fills
with: "Here" (a match) and "Related sites" (another host of the same site;
the extension fills those only after a confirmation). An address without
`https://` counts as `https`. Example: `passreach match login.shop.co.uk`.

#### Search terms and filters

All terms must match. Names, addresses, user names, notes, labels and the
other non-sensitive fields are searched; passwords and other hidden values
never are. From five characters on, one typo is tolerated (`search mialbox`
finds "Mailbox"). Hits are ranked: name before address before user name
before the rest. Filters can be mixed with words:

| Filter | Keeps |
|---|---|
| `#work` | items tagged `work` or `work/…` |
| `type:login` | items of one type (`login`, `card`, `note`, `identity`, …) |
| `is:fav` | favourites |
| `is:totp` | items with a one-time code |
| `is:passkey` | items with a passkey |

Example: `passreach search 'type:login is:fav #work mail'`.


### get (alias: show)

```
passreach get <item> [--show]
```

Shows an item. Secret fields are hidden unless `--show` is given:

```
Name:      Example Forum
ID:        3cfbe54c0df354ff6ced8c6decbe497b
Type:      login
URL:       https://community.forum.test
Tags:      test
Username:  alice
Password:  ******** (--show to reveal)
```

With `--show` the password is printed in clear text, so it can end up in your
terminal's scrollback. Prefer `copy`. Further lines appear when present:
`Notes:`, `Passkey: <site> (<account>)` for each stored passkey,
`Attachments: N`, `Conflicts: N (see: passreach conflicts)`,
`(in the trash)`.

A one-time code field (TOTP) shows its current code with the seconds left even
without `--show`, for example `Totp:      492039 (17 s left)`; the secret
behind it is never printed.

### totp (alias: code)

```
passreach totp <item>
```

Prints the item's current one-time code and how long it stays valid:
`492039  (17 s left of 30 s)`. Supported: TOTP (RFC 6238) and HOTP (RFC 4226)
with SHA-1, SHA-256 or SHA-512, 6 to 10 digits, any period, and Steam Guard
codes (5 characters). The secret may be an `otpauth://totp/…`,
`otpauth://hotp/…` or `steam://…` URI or a bare base32 secret. A secret with
unknown parameters is rejected, never guessed.

### copy (alias: cp)

```
passreach copy <item> [--field LABEL]
```

Copies the item's password, or the field with the given label
(case-insensitive), to the clipboard and prints for example
`Password of "Bank" copied; the clipboard is cleared in 30 s.` A small helper
process clears the clipboard after 30 seconds if it still holds the copied
value.

Clipboard tools: `pbcopy`/`pbpaste` on macOS; on Linux `wl-copy`/`wl-paste`
when `WAYLAND_DISPLAY` is set, otherwise `xclip`. The value is passed to the
tool on standard input, never as a command-line argument.

### type

```
passreach type <item> [--field LABEL] [--enter] [--no-tab] [--delay SECONDS] [--yes] [--dry-run]
```

Types the login into the window that has the keyboard focus, for desktop
apps, system dialogs, remote desktops and anything else the browser
extension cannot fill. By default it types the user name, presses Tab and
types the password (only the one that exists, if the item has just one).
`--field LABEL` types one field instead: a field label (case-insensitive) or
one of the words `username`, `password` and `totp` (the current one-time
code). `--enter` presses Return at the end, `--no-tab` types only the user
name (for sign-in forms that ask for one value per page).

Before anything is typed, `type` names what it will type, without values
(for example `Username (5 characters), Tab, Password (20 characters)`), and
asks for confirmation. After `y` a countdown runs (`--delay`, 3 seconds by
default, at most 30); switch to the target window and click into the first
input during it. `--yes` skips the question (the countdown still runs),
`--dry-run` only prints the plan and types nothing. Without a terminal to
answer the question and without `--yes`, nothing is typed. With a CLI
session (`passreach unlock`) the item is read through the session, so no
master password is asked; an item with reprompt asks for it again.

Tools: `osascript` (System Events, built into macOS), `xdotool` on X11 and
`wtype` on Wayland (wlroots compositors such as Sway; GNOME and KDE do not
offer it). Values go to the tool on standard input, never as a
command-line argument; the error output of the tool is never shown, as it
could quote the value.

Limits:

- PassReach cannot see which window has the focus when the countdown ends:
  whatever window is in front receives the keystrokes, also a chat window.
  Check before confirming; `--dry-run` shows what would be typed.
- On macOS the terminal app (Terminal, iTerm2, …) needs the Accessibility
  permission: System Settings › Privacy & Security › Accessibility.
  Without it `type` stops with a message that says so.
- Characters outside ASCII may come out differently, depending on the
  keyboard layout and the target app. Secure input fields that block
  synthetic keystrokes (some games, some password prompts with secure
  input) do not receive anything.
- Values with a line break, tab or other control character are refused
  (they would press keys you did not ask for); use `copy` for them.
- Windows is not supported yet.

### pick

```
passreach pick [<terms>] [--field LABEL] [--show]
```

Fuzzy search over item names: the letters of `<terms>` must appear in the
name in this order, not necessarily next to each other (`pick gh` finds
`GitHub`). Matches at word starts and runs of letters rank first. With one
match the item is taken at once; otherwise up to 15 matches are listed with
numbers and `Number (1-N, empty cancels):` asks which one. The chosen item is
then copied like `copy` (password, or the field given with `--field`;
cleared after 30 s), or printed like `get` with `--show` (secrets still
hidden). An empty answer cancels (exit code 5); without `<terms>` every item
is a candidate. With a CLI session (`passreach unlock`) `pick` lists and
copies through the session, so no master password is asked.

### SSH keys, web addresses and Wi-Fi

```
passreach add <name> --type ssh_key --key-file PATH [--field Comment=TEXT]
passreach ssh-add <item> [--lifetime SECONDS] [--confirm]
passreach ssh-key <item>
passreach open <item> [--copy]
passreach wifi-qr <item>
```

- `add --type ssh_key --key-file ~/.ssh/id_ed25519` stores the private key
  from the file and, if `~/.ssh/id_ed25519.pub` exists, the public key. The
  key file can then be deleted from the disk.
- `ssh-add <item>` hands the private key to `ssh-add -` on its standard
  input, so the running ssh-agent (`SSH_AUTH_SOCK`) holds it; the key is
  never written to a file. `--lifetime 3600` removes it from the agent after
  an hour (`ssh-add -t`), `--confirm` makes the agent ask before each use
  (`ssh-add -c`). A key with a passphrase makes ssh-add ask for it. Without
  a running agent the command stops with a hint (`eval "$(ssh-agent)"`).
- `ssh-key <item>` prints the public key, for example for
  `~/.ssh/authorized_keys` or a Git host (`--json` gives name and key). It
  also works through a CLI session.
- `open <item>` opens the first web address of the item in the default
  browser (`open` on macOS, `xdg-open` on Linux). Only `http://` and
  `https://` addresses (or a bare host name, opened as `https://`) are
  opened, never `file:`, `javascript:` or app links. `--copy` also copies the
  password; it is cleared after 30 s.
- `wifi-qr <item>` shows a Wi-Fi item (fields `Network name`, `Password`,
  `Security`) as a QR code in the terminal; phones join the network by
  scanning it. It needs `qrencode` (`brew install qrencode`,
  `apt install qrencode`). The code contains the password: show it only to
  people who may join.

### add

```
passreach add <name> [--type TYPE [--field LABEL=VALUE]…] [--url URL]… [--username NAME] [--generate [--length N] [--no-symbols]]
                     [--tag TAG]… [--notes TEXT] [--favorite]
```

Adds a login. Without `--generate` it asks for the item's password (twice
on a terminal); an empty answer generates one.

```
$ passreach add Bank --url https://bank.test --username bob --generate --length 24 --no-symbols --favorite
Master password:
Added "Bank" (68a24458).
A password was generated; `passreach copy 68a24458` copies it.
```

| Option | Meaning |
|---|---|
| `--url URL` | An address of the site; repeat for more. The host decides where the extension offers the login. |
| `--username NAME` | The username. |
| `--generate` | Generate the password instead of asking. |
| `--length N` | Length of a generated password, 8 to 128 (default 20). |
| `--no-symbols` | Generated password without symbols. |
| `--words N` … | A passphrase instead; all options of [generate](#generate-alias-gen) apply. |
| `--tag TAG` | A tag; repeat for more. |
| `--notes TEXT` | Notes. |
| `--favorite` | Mark as favourite. |
| `--type TYPE` | Another item type: `card`, `identity`, `note`, `ssh-key`, `wifi`, `software-license`, `bank-account`, `id-document`, `api-access`, `custom`. |
| `--field LABEL=VALUE` | With `--type`: a value for the field with this label or kind (for example `email`); repeat for more. Unknown labels become custom fields. |

With `--type`, the command asks for every field of the type you did not give
with `--field`; an empty answer leaves the field empty. Hidden fields (card
number, security code, PIN, private key, password) are always asked for
without echo and are refused on the command line, where the shell history
would keep them.

```
$ passreach add "Visa" --type card --field "Cardholder name=Ada Lovelace"
Card number (hidden, empty to skip):
Expiry date (empty to skip): 12/2030
Security code (hidden, empty to skip):
PIN (hidden, empty to skip):
Added Card "Visa" (3f0c19aa).
```

Further options of `add`:

- `--note` creates a secure note instead of a login: no username, password or
  one-time code; the text comes from `--notes`, for example
  `passreach add Door --note --notes "code 1234"`.
- `--totp` asks (hidden, so it stays out of the shell history) for a one-time
  code secret in base32 or an `otpauth://` link and stores it as a one-time
  code field; `passreach totp <item>` then shows the code.
- `--reprompt` makes the item ask for the master password again before a
  secret is shown or copied.

### edit

```
passreach edit <item> [--name NAME] [--url URL]… [--username NAME] [--password | --generate [--length N] [--no-symbols]]
                      [--tag TAG]… [--notes TEXT] [--favorite | --no-favorite]
```

Changes an item. Only the given parts change; secret fields you do not touch
are kept without being revealed.

- `--url` and `--tag` **replace** the whole list of addresses or tags with
  the values given.
- `--password` asks for a new password (empty = generate); `--generate`
  generates one directly.
- `--notes` replaces the notes.

```
$ passreach edit Bank --username bob2 --notes "test note"
Master password:
Updated "Bank".
```

Without any change option it fails with `nothing to change; see `passreach help``.

`edit` also takes `--totp` (asks for a new one-time code secret, hidden) and
`--reprompt` or `--no-reprompt`. `--no-reprompt` asks for the master password,
as does restoring a revision from before `--reprompt`.

### rm (aliases: remove, delete)

```
passreach rm <item> [--forever [--yes]]
```

Moves the item to the trash:
`Moved "Mail" to the trash (kept 30 days).`
With `--forever` it asks `Delete "Mail" for good? [y/N]` and deletes the
item for good (also an item already in the trash); `--yes` skips the
question. `passreach restore <item>` brings it back (see "More item commands").
An item that `ls` shows as `(damaged)` without a name has no version this
device can read. It cannot go to the trash; `rm <id> --forever` deletes it.

### attach (alias: attachment)

```
passreach attach ls <item>
passreach attach add <item> <file> [--name N]
passreach attach get <item> <attachment> [--out PATH] [--force]
passreach attach rm <item> <attachment> [--yes]
```

Files attached to an item, up to 100 MiB each. `add` encrypts the file on
this device with its own random key (kept inside the encrypted item) and
uploads only the ciphertext:
`Attached "passport.pdf" (183204 bytes, encrypted) to "Bank".`
`--name` stores another file name. `ls` prints one line per attachment: id
prefix, size in bytes and name. `<attachment>` is the name
(case-insensitive) or at least 4 characters of the id.

`get` downloads, checks and decrypts the attachment and writes it to the
file name it was stored under in the current directory, or to `--out PATH`.
The file is created with mode 0600 and never replaces an existing file unless
you give `--force`. A download that was changed or cut short is refused:
`AttachmentDamaged`.

`rm` asks `Remove "passport.pdf" from "Bank"? [y/N]` (`--yes` skips it) and
removes the attachment from the item. The encrypted file stays on the server
for now (another device may still refer to it); it is never readable there.

`attach` is not served by a running `unlock` session; it asks for the master
password unless the shell runs.

### import

```
passreach import --bitwarden <file>
```

Imports a Bitwarden JSON export (in Bitwarden: *Tools → Export vault*,
format `.json` or `.json (Encrypted)` with *Password protected*). For a
password-protected export the CLI asks for the export password. A wrong
password or a damaged file stops the import before anything is written.
An export encrypted with the Bitwarden *account* key cannot be read outside
Bitwarden; export again as password-protected or unencrypted.

All item types are taken over: logins (username, password, TOTP, all URIs
with their match rule, passkeys), secure notes, cards, identities and SSH
keys, with custom fields of every kind (hidden fields stay hidden, linked
ones stay linked), the password history with its dates, creation and change
dates, folders and collections as tags, the favourite mark, the
master-password re-prompt, archive and trash. Cards and identities become
typed items (card number, security code, expiry as month/year, address
joined into one field), so the extension fills them like items created here.

What PassReach cannot take over is listed in the report at the end (titles and
names only, never values), for example data PassReach does not know. It also
names what is taken over but works differently here: one-time codes that are not
readable or counted by use, and addresses with a regular expression, which has
to match the whole address here. What Bitwarden leaves out of its export without
a word, the report cannot name: attachments, the trash (restore there first what
you need) and items that belong to an organization (export its vault as well).
Read the report before you give up Bitwarden. Delete the unencrypted export file
afterwards; it holds every password in clear text.

The same import a second time creates nothing twice: entries that are in the
vault with the same content are counted as "already in the vault".
`--include-duplicates` imports them anyway. If there is an item with the same
name, user name and addresses but other content (another password, say), both
are kept and the report names them. If an import fails, no item is created.

```
passreach import --csv <file> [--map title=Name,url=URL,username=User,password=Pass]
passreach import --keepass <file>
```

`--csv` reads a CSV export and recognises the layout from its header row:
Bitwarden CSV, Chrome/Edge/Brave (*Settings → Passwords → Export*) and
Firefox (*about:logins → Export logins*). Any other CSV needs `--map`, which
names the column for each of `title`, `url`, `username`, `password`,
`notes`, `totp` and `folder` (column names ignore case). Rows without a
title get the website's host name. Columns that are not mapped are listed in
the report by name. Files that escape quotes with a backslash (`\"`), as
KeePass 1 writes them, are recognised and read that way. A row with quotes that
fit neither form is imported and named: compare it with the source.

`--keepass` reads a KeePass 2.x XML export (*File → Export → KeePass XML
(2.x)*). Groups become a tag (`Work/Shop`), KeePass tags stay tags, title,
user name, password, URL and notes map to their fields, other
strings become custom fields (protected ones stay hidden). One-time codes keep
their length, period and algorithm; read are the settings of KeePass itself
(`TimeOtp-…`), of KeePassXC and KeeOtp (`otp`) and of KeeTrayTOTP (`TOTP Seed`).
A setting that gives no code here, such as one counted by use (`HmacOtp-…`),
stays in hidden fields, and the report names it. So does a reference to another
entry (`{REF:…}`): it is taken over as this text, so enter the real value.
Entries in the recycle bin, older versions, expiry dates, attachments, URL
overrides, auto-type sequences, plugin data and the notes of groups are not
taken over; the report lists them by entry or group.

A Bitwarden CSV separates several addresses with commas and does not mark a
comma inside an address. If it is not clear which one is meant, the report
names the entry; the JSON export does not have this problem.

CSV and KeePass XML files hold every password in clear text; the CLI reminds
you to delete the file after the import.

### export

```
passreach export --out <file>
passreach import --passreach <file>
```

`export` writes every item, archive and trash included, into one encrypted
file: fields with their values, addresses with their match rule, tags, notes,
marks, dates, the password history and passkeys. Of attachments it holds only
name and size; the CLI names this and anything else that is missing at the
end. It always asks for the master password, even if the vault is unlocked,
and twice for an export password (at least 8 characters). The file is sealed
with Argon2id (256 MiB) and XChaCha20-Poly1305 (format PRX1,
`spec/cddl/50-local.cddl`), opened once as a check before it is written,
created new (never overwritten) and readable only by you. Keep the export
password: the file cannot be opened without it.

`import --passreach` reads such a file into the open vault, also into that of
another, empty account, and restores every item completely. A wrong password
or any change to the file stops the import before anything is written. Items
that are already there are skipped as described above. Attachments have to be
added again by hand. Files of older versions can still be read. The extension
reads and writes the same file (*Settings → Data*).

### export --format bitwarden

```
passreach export --format bitwarden --out <file>
```

For using Bitwarden apps in parallel (for example on the phone), this writes
Bitwarden's **password-protected** JSON export: Argon2id (3 passes, 64 MiB,
4 lanes) with a random salt, AES-256-CBC with HMAC-SHA256. In a Bitwarden
app, choose *Import data*, format *Bitwarden (json)*, and enter the export
password. Logins keep username, password, one-time code, addresses with their
match rule and password history, and cards stay cards; all other items become
secure notes. Further fields become custom fields (hidden ones stay hidden).
The first tag becomes the folder, further ones a last line `Tags: …` of the
notes. Passkeys, attachments and the trash are not included. Item types,
section headings, your own names for user name, password or code, field types
such as date or email, and match rules outside logins do not exist in
Bitwarden. The CLI names each of these for every item it concerns. An
unencrypted export is not offered.

### generate (alias: gen)

```
passreach generate [--length N] [--no-symbols] [--no-upper] [--no-lower] [--no-digits] [--easy]
passreach generate --words N [--separator S] [--capitalize] [--number]
passreach generate --user [--email ADDRESS | --domain DOMAIN]
```

Prints a random password or passphrase on stdout and an entropy estimate on
stderr, for example `about 129 bits of entropy (very strong)`. Needs no
password and stores nothing.

- **Password** (default): 20 characters from upper- and lower-case letters,
  digits and symbols; each chosen class occurs at least once. `--length`
  accepts 8 to 128; `--no-…` leaves a class out; `--easy` leaves out the
  easily confused `0 O 1 l I` and quotes.
- **Passphrase**: any of `--words` (3 to 20, default 5), `--separator`
  (up to 8 characters, default `-`), `--capitalize`, `--number` (one digit
  after one word) asks for words from the EFF large word list (7776 words,
  about 12.9 bits each).

Password and passphrase options cannot be mixed. Every character and word is
drawn uniformly from the operating system's random source (no modulo bias).
`passreach generate --user` prints a user name instead: a random word with
two digits (`favorable66`); with `--email me@example.org` a plus address
(`me+lark@example.org`), with `--domain example.org` an address for a
catch-all domain.

The same options work for `add --generate` and `edit --generate`:

```
$ passreach generate --words 6 --capitalize --number --separator ' '
Savior Bakeshop8 Mumbo Abstract Conclude Discern
about 83 bits of entropy (strong)
```

## More item commands

These commands do what the extension's item menu does.

| Command | What it does |
|---|---|
| `restore <item>` (alias `untrash`) | Brings an item back from the trash. `<item>` is looked up in the trash. Prints `Restored 1a2b3c4d from the trash.` |
| `empty-trash [--yes]` | Deletes every item in the trash for good after the question `Delete every item in the trash for good? [y/N]`; `--yes` skips it. Answering no ends with exit status 5. |
| `archive <item>` / `unarchive <item>` | Moves an item into the archive (hidden from `ls`, still searchable) or back out; `unarchive` looks the item up in the archive. |
| `fav <item>` / `unfav <item>` | Marks an item as favourite (`ls --favorites`) or removes the mark. |
| `duplicate <item>` (alias `dup`) | Creates a copy of the item and prints its short id and name. |
| `tags` | Lists every tag with the number of items carrying it. |
| `history <item>` | Lists the revisions of an item, newest first: number, time (UTC), device and what changed (key names or field labels, never values); the current revision is marked `(current)`. The device keeps the last 10 synced revisions; a change not yet synced is listed on top as the current one. |
| `restore <item> --revision N` (also `history restore <item> --revision N`) | Goes back to revision `N`. The old content (name, fields, addresses, tags, notes) becomes a new revision; trash or archive state, attachments, passkeys and the password history stay as they are, and a password the restore replaces goes into the password history, so nothing is lost. Output: `Restored revision 3 of Mail; it is now revision 5.` |
| `health` | Password health like the extension's report, computed offline (nothing is sent): score, weak passwords, groups of reused passwords, old passwords (unchanged for over a year), logins without a second factor, those of them whose site offers one-time codes (built-in list) and logins without an address. `--json` for scripts (keys `score`, `checked`, `weak`, `reused`, `old`, `no_second_factor`, `totp_offered`, `no_url`). Fix a finding with `passreach edit <id> --generate`. |
| `attach ls <item>` | Lists the attachments of an item (size and name; `--json`). |
| `attach add <item> <file> [--name N]` | Adds a file as an encrypted attachment (at most 100 MiB); the name defaults to the file name. |
| `attach get <item> <attachment> [--out PATH] [--force]` | Saves an attachment to a **new** file with mode 0600 (an existing file is overwritten only with `--force`). `<attachment>` is its name or the start of its id. |
| `attach rm <item> <attachment> [--yes]` | Removes an attachment after a question; `--yes` skips it. |
| `run --env VAR=<item>[#field]… -- <command> [args]` | Runs a command with secrets in its environment, for example `passreach run --env PGPASSWORD=db-prod -- psql -h db`. Without `#field` the password is used; `#Token` picks the field labelled `Token` (a one-time code field gives the current code). Secrets never appear on the command line or on disk. If the command fails, `passreach` reports its status and exits with 1. |

Changes made with these commands are saved on this device first and sent to
the server right after, like `add` and `edit`.

### emergency-kit (alias: kit)

```
passreach emergency-kit [--out PATH]
```

Asks for the master password and shows the emergency kit again: account,
servers, fingerprint, genesis hash and the Account Secret Key. With
`--out` it is written to a new file with mode 0600 instead of the terminal.
Print it and delete the file.

## Account security and diagnosis

| Command | What it does |
|---|---|
| `change-password` (alias `passwd`) | Asks for the current master password and twice for the new one, then changes it. The emergency kit stays valid. |
| `recovery-code [status]` | Says whether a recovery code is set (`--json`: `{"recovery_code": true}`). |
| `recovery-code create` | After the master password, creates a recovery code and shows it **once**. Write it down and keep it apart from the emergency kit. |
| `recovery-code remove` | After the master password, removes the recovery code. |
| `log` (alias `security-log`) | The security log, newest first: devices added and revoked, master password changed, recovery code created, used or removed, keys rotated (these come from the verified account chain, so every device shows the same), and on this device emergency kit shown, secrets revealed, attachments opened and faulty account data found (with the device that wrote it). Each line shows the time (UTC), the event and the device by name; `--limit N` shows the newest N, `--json` adds `kind`, `label`, `time`, `device_id`, `device_name`, `item_id`. |
| `conflicts [--show]` | Items changed in two places: each conflict with its number, the value the item has now, the other value, its device and time. Hidden values only with `--show`. `--json` gives `number`, `label`, `current`, `other`, `device_name` and `time`. |
| `conflicts resolve <item> [--number N] --keep\|--use-other` | Resolves every conflict of the item, or only number `N`: `--keep` keeps the values the item has now, `--use-other` takes the other ones (a replaced password goes to the password history) and prints each visible value it replaced. If one value has several other values, `--use-other` needs `--number`. |
| `doctor [<server-url>]` | Checks the connection to a server step by step and prints each step: name, connection, secure connection, server identity (against the fingerprint your account trusts; for a server no account uses, only that it signs its answers consistently), sign-in (when unlocked) and the local vault copy (when unlocked). Then this device: local store, changes not yet synced, conflicts. Every failed step has a `fix:` line; the exit status is non-zero if a step fails. The clock is not checked (the protocol carries no server time). Without a URL it uses the account's server, else `config server`. `--json` gives `steps` (`step`, `outcome` `ok`/`failed`/`skipped`/`not_checked`, `error`, `remedy`) and `problems`. |

## Account settings: settings

`passreach settings` shows and changes the settings that the extension's
settings page shows too.

> The default match mode is kept on this device. The never-save list and the
> equivalent domains are kept in memory only: a change made with the CLI is gone
> when the command ends (inside `passreach shell`: when the shell ends). No
> setting reaches your other devices yet.

```
passreach settings                                  # list (also --json)
passreach settings set default-match domain         # match mode for new addresses
passreach settings set servers https://a.example,https://b.example
passreach settings never-save add bank.example      # never offer to save there
passreach settings never-save rm bank.example
```

`servers` takes 1 to 8 `https://` endpoints in the order they are tried;
each must present the pinned server identity or it is not used.

## Settings: config

`passreach config` keeps a few CLI settings in `<data-dir>/config` (plain
`key = value` lines, no secrets). It needs no unlocked vault.

```
passreach config                      # list all keys with their values
passreach config set lock-minutes 30  # session locks after 30 idle minutes
passreach config set server https://vault.example.net
passreach config get lock-minutes
passreach config unset server
passreach config path                 # where the file is
```

| Key | Meaning |
|---|---|
| `lock-minutes` | Idle minutes until a CLI session (`unlock`) locks; 1 to 480, default 15. `PASSREACH_AGENT_IDLE_SECS` overrides it. |
| `server` | A server URL that `passreach doctor` checks when there is no account yet. It must be `https://` (`http://` only for `localhost`). It does not redirect an account: an account stays with the server address it was created with. |

Invalid values are refused and nothing is written.

## Scripting: --json

The read commands accept `--json` and print one JSON document on standard
output: `ls`, `search`, `get`, `totp`, `status`, `devices`, `tags`,
`history`, `duplicate`, `health`, `attach ls`, `conflicts`, `log`, `recovery-code`, `doctor`, `settings` and `config`. Lists are arrays of objects with `id`,
`name`, `type`, `subtitle`, `host`, `tags`, `favorite`, `has_totp`,
`pending` and `conflict`.

`get --json` adds `revision`, `urls`, `notes`, `attachments` (a count) and
`fields`. A hidden field's `value` is `null` unless `--show` is given, the
same rule as for the text output.

```
passreach ls --json | jq -r '.[] | select(.favorite) | .name'
passreach get Mail --json --show | jq -r '.fields[] | select(.kind=="Password") | .value'
passreach status --json | jq .lock
```

## Shell completions and man page

```
passreach completions bash > ~/.local/share/bash-completion/completions/passreach
passreach completions zsh  > "${fpath[1]}/_passreach"
passreach completions fish > ~/.config/fish/completions/passreach.fish
passreach man > passreach.1 && man ./passreach.1
```

In a source checkout, `just cli-docs` writes the man page to
`dist/passreach.1` and the three completion scripts to `dist/completions/`.

## Shell

```
passreach shell
```

An interactive session with one client: unlock once, run many commands.

```
passreach 0.2.0-alpha.1 shell — `help` lists commands, Tab completes, up/down recalls, `quit` ends.
passreach (locked)> unlock
Master password:
Unlocked.
passreach (unlocked)> ls
…
passreach (unlocked)> quit
```

- The prompt shows the state: `(no account)`, `(locked)` or `(unlocked)`.
- Every command above works without the `passreach` prefix; global options
  are not needed again.
- Words are split at spaces; use single or double quotes for values with
  spaces (`add "My Bank" --username "a b"`).
- Commands that need the vault unlock it on first use.
- Line editing on a terminal: Left/Right, Home/End (Ctrl-A/Ctrl-E),
  Backspace, Ctrl-U (delete to the line start), Ctrl-W (delete a word),
  Ctrl-C (drop the line).
- Up/Down recall earlier lines of this shell. The history stays in memory
  and is never written to disk; lines with `--show`, `run` lines and lines
  starting with a space are not kept.
- Tab completes the command name as the first word and, after an item
  command (`get`, `copy`, `pick`, `edit`, `rm`, `totp`, `history`, ...), the
  item name, quoted when it contains spaces. Item names are offered only
  while the vault is unlocked. Several candidates are listed below the line.
- `quit`, `exit` or Ctrl-D end the shell; it locks the vault when it ends.
- Errors are printed as `error: …` and the shell continues.
- In the shell, `add`, `edit` and `rm` do not sync automatically; run `sync`
  (or `lock`, which pushes pending changes). A change is stored on the device
  (signed and encrypted) before the command reports success, so changes not
  synced when the shell ends are kept and sent at the next sync.

## Other commands

| Command | Meaning |
|---|---|
| `help` | Print the help text. |
| `version` | Print `passreach <version>`. |
| `demo-info` | With `--fake`: print the demo master password, invitation and kit (demo values, not secrets). |

`passreach doctor` checks the server connection; see "Account security and diagnosis".

## Exit status

| Status | When |
|---|---|
| 0 | success; also `help`, `version` and a normal end of `shell` |
| 1 | any other error: server not reachable, store or file error, invalid `config` value |
| 2 | wrong usage: unknown command or option, missing argument |
| 3 | the vault is locked, there is no account, or the password was wrong |
| 4 | no item or device matches, or the match is ambiguous |
| 5 | a confirmation was answered with no |

If the reader of the output goes away (`passreach ls | head`), the command
finishes its work and the status is that of the work. If the output cannot be
written for another reason, such as a full disk, the status is 1 and the message
says that the command was carried out but its output is not complete.

The message is printed on standard error as `error: …`. If a change
succeeded but the following sync failed, the status is 0 and the note
`note: the change is saved on this device and goes to the server at the next sync (…)`
is printed on standard error.

Error messages from the client core end with a stable code in brackets, for
example `error: That does not match. [WrongPassword]`. The codes are listed in
[chapter 9](09-troubleshooting.md).

## Environment variables

| Variable | Effect |
|---|---|
| `PASSREACH_DIR` | Default data directory when `--data-dir` is not given. |
| `PASSREACH_FILE_SLOTS` | If set (macOS): keep the Account Secret Key in a 0600 file in `<data-dir>/slots/` instead of the keychain. Weaker; for headless machines and tests. |
| `PASSREACH_DEBUG` | If set (to any value), errors from the client core also print a developer line on standard error, for example `debug: Server { code: "RateLimited" }`. Contains no secrets. |
| `PASSREACH_BACKEND` | `fake` selects the demo backend, like `--fake`. |
| `LC_ALL`, `LC_MESSAGES`, `LANG` | Language of core messages when `--lang` is not given (`de_DE.UTF-8` counts as German; `C` and `POSIX` are ignored). |
| `HOME` | Used for the default data directory `~/.passreach`. |
| `WAYLAND_DISPLAY` | On Linux, selects `wl-copy` for the clipboard. |

## Examples

Create a test account, add items and read them back:

```sh
p() { passreach --data-dir ~/passreach-test/cli "$@"; }   # a shell function; works in zsh and bash
p init 'passreach:invite?u=…&f=…&t=…'
p add "Example Forum" --url https://community.forum.test --username alice --tag test
p ls --tag test
p get Example Forum
p copy Example Forum
```

Work in one session:

```sh
passreach --data-dir ~/passreach-test/cli shell
```

Script a test run (passwords from a pipe; test data only):

```sh
printf 'test-master-pw\n' | passreach --data-dir ~/passreach-test/cli ls
```

Try the CLI without a server, on demo data:

```sh
passreach --fake shell        # master password: correct horse battery staple
```
