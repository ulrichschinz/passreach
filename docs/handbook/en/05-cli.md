# 5. Command-line client reference

`passreach` is the PassReach command-line client. It works on the same
account as the browser extension and talks to your `passreachd`.

> Use test data only. See the [alpha warning](index.md).

## How the alpha CLI behaves

Read this first; it explains most surprises.

- **Every command is its own session.** A command that needs the vault
  (`ls`, `get`, `add`, …) asks for the master password, signs in to the
  server, fetches the vault, does its work and forgets everything when it
  ends. Use [`passreach shell`](#shell) to stay unlocked across several
  commands.
- **The server must be running**, even for `status`: the CLI loads the
  stored account at start and checks the server.
- **Changes are synced at once.** After `add`, `edit` and `rm` the CLI syncs
  before it exits, because the alpha keeps no local copy of the vault. If
  that sync fails, it says so and exits with status 1 (see
  [exit status](#exit-status)).
- **`passreach unlock` opens a session** for read commands, so they do not
  sign in again and the server keeps its default rate limits
  ([unlock](#unlock)). Do not run the server with `--no-rate-limits`.
- Prompts (`Master password:` and the like) go to standard error; results go
  to standard output. Hidden prompts switch off terminal echo. When standard
  input is not a terminal (a pipe), each prompt reads one plain line and new
  passwords are asked only once, which makes scripted test runs possible.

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
  init [<invite-link>] [--yes]    create an account (prints the emergency kit)
  login [--kit-file PATH]         join an existing account on this device
                                  (emergency kit + master password)
  unlock                          start a CLI session (15 min idle): read
                                  commands then need no password
  lock                            end the session / lock the vault
  status                          account, lock, server trust, sync state
  sync [--watch]                  sync now; --watch follows changes live

Items
  ls [--favorites|--archive|--trash|--codes] [--tag T]
  search <terms…>                 full-text search (#tag, prefixes)
  match <url>                     items for a page address (autofill rules)
  get <item> [--show]             show fields; secrets only with --show
  totp <item>                     show the current one-time code and seconds left
  copy <item> [--field LABEL]     copy the password (or a field); cleared after 30 s
  add <name> [--url U]… [--username U] [--generate [--length N] [--no-symbols]]
             [--tag T]… [--notes N] [--favorite]
                                  add a login; asks for the password, empty = generate
  edit <item> [--name N] [--url U]… [--username U] [--password|--generate]
              [--tag T]… [--notes N] [--favorite|--no-favorite]
  rm <item> [--forever [--yes]]   move to the trash (or delete for good)
  generate [--length N] [--no-symbols] [--no-upper] [--no-lower] [--no-digits] [--easy]
  generate --words N [--separator S] [--capitalize] [--number]

  shell                           interactive session: stays unlocked between commands
  help, version

<item> is a name, an id, a unique id prefix (8 hex digits as `ls` shows) or a
search with one hit.

Backends: without --fake the real client is used (not in this build yet).
--fake runs pr-client's in-memory demo: sample vault, master password
"correct horse battery staple", nothing is kept after the process ends —
use `passreach --fake shell` for a session. --empty starts without account
(try `init` and `login`; demo kit key: see `passreach --fake demo-info`).
```

One line of this text is outdated: "the real client is used (not in this
build yet)". In the alpha, the real client **is** used whenever `--fake` is
not given.

## Global options

Global options may appear anywhere on the command line, before or after the
command.

| Option | Meaning |
|---|---|
| `--data-dir DIR` | Where this device keeps its data. Default: `$PASSREACH_DIR`, else `~/.passreach`. Created with mode 0700 if missing. |
| `--lang en\|de` | Language of the messages that come from the client core (error texts). Default: from `LC_ALL`, `LC_MESSAGES` or `LANG`, else English. The CLI's own texts are English in the alpha. |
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

Without a link the alpha build falls back to the demo backend's invitation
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
Enter the kit link (passreach:kit?…, contains server and account) or the Account Secret Key from your emergency kit.
Emergency kit:
Master password:
Signed in; this device has joined the account.
Account: de2025ec…3d4669  Device: 0879ea07…416e0c
```

| Option | Meaning |
|---|---|
| `--kit-file PATH` | Read the kit link from a file (surrounding white space is ignored). |
| `--device-name NAME` | Name of this device. |

In the alpha only the full kit link works; a bare Account Secret Key fails
with `InvalidInput: kit (Malformed)`. See
[chapter 7](07-sync-and-devices.md#adding-a-second-device).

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
passreach devices revoke <device> [--yes]
```

`devices` lists the account's devices: id prefix, name, platform, when the
server last saw it, and which one is this device or revoked. `devices revoke` removes another device
(name, id or id prefix of at least 4 digits): it asks whether the device was
surely locked (`--yes` answers yes) and then for the master password. The
revoked device loses access at its next sync. A device that may have been
unlocked needs a key rotation, which this build cannot do yet: the command
refuses and changes nothing. See
[chapter 7](07-sync-and-devices.md#your-device-list).

### recovery-code

```
passreach recovery-code [status]
passreach recovery-code create [--yes]
passreach recovery-code remove [--yes]
```

A recovery code lets you set a new master password if you forget it
(together with your emergency kit on a new device). `status` says whether
one is set up. `create` asks for the master password and prints a new code
once, as `RC-` and 13 groups of 4 characters: write it down and keep it with
the emergency kit. If a code was already set up, `create` replaces it (it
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
new password after their next sync. The emergency kit and the recovery code
stay valid.

### kit (alias: emergency-kit)

```
passreach kit [--out PATH]
```

Shows your emergency kit again (account ID, servers, server fingerprint,
Account Secret Key and kit link) after asking for the master password.
With `--out` it writes the kit as a text file instead, readable only by you
(mode 600); an existing file is never overwritten. Print it, then delete the
file: it holds your Account Secret Key.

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

While the session runs, the read commands `ls`, `search`, `get`, `copy`,
`status`, `sync` and `generate` go to the agent: no password prompt and no new
sign-in at the server, so the server's default rate limits stay on. `add`,
`edit` and `rm` still ask for the password and sign in. After 15 minutes
without a command the agent locks and ends; `passreach lock` ends it at once.
Without a session every command asks for the password, as before.
Items with "ask for the password again" cannot be shown through the session
(the agent has no terminal); the command then fails, it never shows the secret.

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
shell), three more lines say in plain words what waits for the server, when
this device last synced and whether items need checking:

```
Pending:      2 changes waiting for the server
Last sync:    5 minutes ago
Conflicts:    none
```

`Last sync` counts from the last successful sync since the CLI or agent
started (`not yet on this device (since the last start)` before the first).

| Field | Values |
|---|---|
| Vault | `no account`, `locked`, `unlocked` |
| Server trust | `ok`; `server behind (re-uploading)`; `restoring`; `SERVER UNTRUSTED (<reason>)`; `SERVER IDENTITY MISMATCH`; `key grant rejected` |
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

Because every one-shot command fetches the vault when it unlocks, `sync` is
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

The alpha CLI creates **logins** (name, username, password, addresses, tags,
notes, favourite) and adds **attachments** to any item (`attach`). Other
item types are planned; one-time codes of imported items work (`totp`, `get`).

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
| `--archive` | archived items (the alpha CLI cannot archive items) |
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
`Attachments: N`, `Conflicts: N (resolve in the app)`,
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

### rm (aliases: remove, delete)

```
passreach rm <item> [--forever [--yes]]
```

Moves the item to the trash:
`Moved "Mail" to the trash (kept 30 days).`
With `--forever` it asks `Delete "Mail" for good? [y/N]` and deletes the
item for good (also an item already in the trash); `--yes` skips the
question. The alpha CLI has no command to restore an item from the trash.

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

Taken over: logins (username, password, TOTP, all URIs with their match
rule), secure notes, notes, custom fields (hidden fields stay hidden), the
folder as a tag, the favourite mark and the master-password re-prompt. Cards
and identities become typed card and identity items (card number, security
code, expiry as month/year, address joined into one field), so the extension
fills them like items created here. Not taken over, and listed in the
report printed at the end (titles and field names only, never values):
linked custom fields, password history, passkeys, SSH
keys, organisation collections. Delete the unencrypted export file
afterwards; it holds every password in clear text.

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
the report by name.

`--keepass` reads a KeePass 2.x XML export (*File → Export → KeePass XML
(2.x)*). Groups become a tag (`Work/Shop`), KeePass tags stay tags, title,
user name, password, URL, notes and TOTP (`otp`) map to their fields, other
strings become custom fields (protected ones stay hidden). The recycle bin
and entry history are skipped; attachments are listed in the report.

CSV and KeePass XML files hold every password in clear text; the CLI reminds
you to delete the file after the import.

### export

```
passreach export --out <file>
passreach import --passreach <file>
```

`export` writes every item outside the trash (fields with their values,
addresses with their match rule, tags, notes, favourite, re-prompt and
archive state, the password history, and the names and sizes of
attachments) into one encrypted file. It asks for an export password twice
(at least 8 characters) and, if any item asks for the master password again,
for the master password once. The file is sealed with Argon2id (256 MiB) and
XChaCha20-Poly1305 (format PRX1, `spec/cddl/50-local.cddl`), created new
(never overwritten) and readable only by you. Keep the export password: the
file cannot be opened without it.

`import --passreach` reads such a file back into the open vault and prints a
report. A wrong password or any change to the file stops the import before
anything is written. Not restored, and listed in the report: the password
history (kept in the file), attachment content (only the names are in the
file), linked fields. Importing twice creates the items twice.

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

## Shell

```
passreach shell
```

An interactive session with one client: unlock once, run many commands.

```
passreach 0.0.0 shell — `help` lists commands, `quit` ends.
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

`passreach doctor`, which the extension's diagnosis page mentions, is
**planned** and does not exist in the alpha.

## Exit status

| Status | When |
|---|---|
| 0 | success; also `help`, `version` and a normal end of `shell` |
| 1 | any error: wrong arguments, unknown command, wrong password, server not reachable, item not found, aborted confirmation. The message is printed on standard error as `error: …`. If `add`, `edit` or `rm` succeeded but the following sync failed, the status is 0 and the note `note: the change is saved on this device and goes to the server at the next sync (…)` is printed on standard error. |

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
