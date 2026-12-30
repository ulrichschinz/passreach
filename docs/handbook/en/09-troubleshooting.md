# 9. Troubleshooting

This chapter lists the messages the alpha's server, CLI and extension can
show, with their cause and a fix. The texts are quoted from the code and from
the message catalogue in [`i18n/en/`](../../../i18n/en/). Where a message
contains a value, it is written in angle brackets, for example `<host>`.

## Getting more detail

- **CLI:** set `PASSREACH_DEBUG=1`. Errors from the client core then also
  print a developer line, for example:

  ```
  $ PASSREACH_DEBUG=1 passreach sync
  Master password:
  debug: Server { code: "RateLimited" }
  error: The server is limiting requests from this address for a moment. Wait a minute and try again; `passreach unlock` avoids signing in for every command. [RateLimited]
  ```

  The line contains no secrets.
- Errors from the client core end with a **code in brackets**, such as
  `[WrongPassword]`. When the catalogue has no text for an error, the CLI
  prints the code alone, sometimes with details:
  `error: InviteUsed`, `error: InvalidInput: kit (Malformed)`.
- **Language:** core messages follow `--lang` or your locale. If you see
  `Das passt nicht.` instead of `That does not match.`, your locale is German;
  add `--lang en`.
- In a terminal, numbers in core messages may appear between invisible
  direction marks (`⁨8⁩`). That is a side effect of the message library and
  harmless.

## Common problems

| Symptom | Cause | Fix |
|---|---|---|
| A CLI command fails with `cannot load the stored account: Offline` | the server is not reachable and this device has no stored copy of the account yet (an account created with a very old version) | start the server once with the same `--data` and port; after that, loading works offline |
| After a few CLI commands: `The server is limiting requests from this address for a moment. … [RateLimited]` | each one-shot command signs in; the server's sign-in limit (10 auth requests per minute, about five commands) is reached | run `passreach unlock` first (CLI session) or use `passreach shell`; otherwise wait: the lock-out lasts 60 s and doubles on repeated hits, up to 15 minutes |
| The extension asks to set up again after a browser restart | the extension was removed (a temporary add-on in Firefox disappears at each restart), or the browser deletes extension data when it closes | sign in again with the kit link ([chapter 6](06-extension.md#sign-in)) |
| The status says that the server was restored and waits for your devices | a backup was restored on the server; the account takes new changes once every device has connected and you confirm it | unlock every device once with a connection, then confirm in the extension under **Check connection** or with `passreach after-restore confirm`. If one is lost or stays "not complete yet", follow [chapter 3](03-server.md#what-a-restore-means-for-clients). Delete nothing on any device |
| An unlock takes several seconds longer than usual, once | this device checks the signature of every change it has not checked before: after signing in, after new keys and after many changes. It takes about 1 to 2 ms per change in the CLI and about 4 ms in the extension | wait; the next unlock is fast again. What stays is about 0.2 s for every 1000 changes ever made |
| Items changed on another device do not show in the extension | the vault is locked, or the connection to the server is lost | unlock; press **Sync now** |
| Items changed in the extension are missing on other devices | the server was not reachable (status "offline" or "N pending") | they are sent by themselves; **Sync now** tries at once |
| Ctrl+Shift+L does nothing | the shortcut is taken by the browser or another extension | assign another key ([chapter 6](06-extension.md#keyboard-shortcuts)) |
| Enter in the popup does not fill | the item is not a Match for the page (see the [fill rules](06-extension.md#the-fill-rules)), or the form is in a sandboxed iframe | check the item's address; use **Fill anyway** only if you are sure; copy instead for such forms |
| A new data directory appeared in your home folder | any `passreach` command without `--data-dir` opens `~/.passreach` and creates it | always pass the same `--data-dir`, or set `PASSREACH_DIR` |
| `passreach login` with your Account Secret Key fails with `InvalidInput: kit (Malformed)` | the full kit link is needed | paste the line starting with `passreach:kit?` |

## Server (`passreachd`)

| Message | Cause | Fix |
|---|---|---|
| `usage: passreachd --data DIR [--port N] [--listen ADDR] [--new-invite] [--trusted-proxy] [--no-rate-limits] [--no-request-log] [--seed-key FILE]` | `--help` was given | (exit status 2 by design) |
| `--data is required` | no data directory given | add `--data DIR` |
| `unknown argument <arg>` | a misspelled or unknown option | check the options in [chapter 3](03-server.md#options) |
| `<option> needs a value` | `--data`, `--port` or `--listen` at the end without value | give the value |
| `--port: invalid digit found in string`, `--port: number too large to fit in target type` | the port is not a number from 1 to 65535 | give a valid port |
| `--listen: invalid socket address syntax` | the address is not `IP:port` | for example `127.0.0.1:8787` or `[::1]:8787` |
| `--listen <addr>: passreachd listens on loopback only (…)` | a non-loopback address such as `0.0.0.0` | use `127.0.0.1` or `::1` and put `tailscale serve` in front ([chapter 3](03-server.md)) |
| `passreachd: cannot start: Address already in use (os error 48)` (the number differs on Linux) | another program, or another `passreachd`, uses the port | stop it or use `--port` |
| `passreachd: <dir>: <reason>` or `passreachd: sqlite: <reason>` | the data directory cannot be created or the database cannot be opened | check the path and permissions; check that no second server uses the same directory |
| `passreachd: stored server key has the wrong length`, `passreachd: server key: …` | the database is damaged or from an incompatible version | restore a backup |
| `passreachd: database schema <n> is newer than this passreachd (<m>)` | the data directory was used by a newer version | start the newer version again, or restore the backup made before the upgrade |
| `passreachd: the database is not a passreachd database` | `--data` points at a directory whose `passreachd.sqlite3` belongs to something else | check the path; the file is left unchanged |
| `cannot store the state: <reason>` | writing the state to SQLite failed (disk full, permissions) | free disk space, check permissions; nothing was confirmed that was not saved, and the clients send the change again |
| `passreachd: signing failed: …` | the server could not sign a response; clients will reject it | restart; report it if it repeats |
| `passreachd: the OS random generator failed; stopping` | no randomness from the operating system | the server aborts on purpose; check the system |

## CLI: starting and arguments

| Message | Cause | Fix |
|---|---|---|
| `error: unknown command "<x>"; see `passreach help`` | misspelled command | `passreach help` |
| `error: unknown option --<x>` | the command does not know this flag | see the command in [chapter 5](05-cli.md) |
| `error: option --<x> does not apply here` | a valid option for another command | remove it |
| `error: option --<x> needs a value` | a valued option at the end of the line | give the value |
| `error: option --<x> takes no value` | `--flag=value` for a flag | drop `=value` |
| `error: --length: not a number: <x>` | `--length` is not a number | give a number from 8 to 128 |
| `error: InvalidInput: length (OutOfRange)` | `--length` below 8 or above 128 | 8 to 128 |
| `error: --seed: not a number: <x>` | `--seed` (demo backend) is not a number | give a number |
| `error: usage: passreach <command> …` | a required argument is missing (item name, search terms) | add it |
| `error: cannot create data dir <dir>: <reason>` | the data directory cannot be created | check the path and permissions |
| `error: cannot open the local store in <dir>: …` | `client.sqlite3` cannot be opened | check permissions; another program may hold it |
| `error: cannot load the stored account: Offline` | the server is not reachable and this device has no stored copy yet | start the server once |
| `error: cannot load the stored account: <other>` | the stored account could not be loaded | run with `PASSREACH_DEBUG=1`; keep the old data directory and sign in with the kit link in a new one |
| `error: No input for “<prompt>”: standard input ended or is not a terminal. …` | the input ended where a password was expected | type it in a terminal; or run `passreach unlock` in a terminal first. If a session is already open, the item asks for the master password again: run `passreach lock`, then the command |
| `error: input/output error: the two entries do not match` | the repeated password differs | type it again |
| `this build has no fake backend (feature `fake`)` | `--fake` with a build without the demo feature | use a normal build |

## CLI: account and unlock

| Message | Cause | Fix |
|---|---|---|
| `error: no account on this device: run `passreach init` or `passreach login` first` | the data directory has no account | check `--data-dir`; create or join an account |
| `Wrong password, try again.` | wrong master password (attempts 1 and 2) | type it again |
| `error: That does not match. [WrongPassword]` | wrong master password on the third attempt, or at `login`; also on a device that was revoked with a key rotation; also at `login` after a server restore, if the backup is older than your last password change or key rotation | check the password and the keyboard layout; check the device list on another device; after a restore use the kit and the password from the time of the backup ([chapter 12](12-live-phase.md#if-the-server-is-lost)) |
| `error: unlock failed` | three wrong attempts | run the command again |
| `error: PassReach accounts are created with an invitation link from your server (passreach:invite?u=…&f=…&t=…), not a plain URL. Ask your server admin for one (`passreach-admin invite`).` | `init` got an `http(s)://` address | use the invitation link from `passreach-admin invite create` or `passreachd --new-invite` |
| `error: PassReach cannot use this link. Copy it again in full. [InviteInvalid]` | the link is damaged, incomplete, or unknown to the server | copy the whole link, in single quotes |
| `error: InviteUsed` | the invitation was already used for an account | ask for a new invitation (`passreachd --new-invite`) |
| `error: aborted: fingerprint not confirmed` | you did not answer `y` to "Does it match?" | compare the fingerprint; if it does not match, do not continue and tell the server's operator |
| `error: Your master password needs at least 8 characters. [PasswordTooShort]` | master password shorter than 8 characters | choose a longer one ([chapter 8](08-security-guide.md#a-good-master-password)) |
| `error: AccountExists` | `init` or `login` in a data directory that already has an account | use another `--data-dir` |
| `error: InvalidInput: kit (Malformed)` | `login` got something other than a complete kit link | paste the full `passreach:kit?…` line |
| `Kit not confirmed. The account works; `passreach kit` shows the kit again.` | input ended before you typed `saved` | the account exists; run `passreach kit` (asks for the master password) and store the kit |
| `(no invitation given; using the fake server's demo invitation)` | `init` without a link | pass your invitation link |

## CLI: items and clipboard

| Message | Cause | Fix |
|---|---|---|
| `error: no item matches "<x>"` | no item has this name, ID prefix or a single search hit | `passreach ls` or `search` |
| `error: "<x>" matches several items; use the id:` followed by a list | the name or search is ambiguous | use the 8-character ID from the list |
| `error: nothing to change; see `passreach help`` | `edit` without any change option | add for example `--username` |
| `error: aborted` | you did not confirm `rm --forever` or `attach rm` (exit status 5) | answer `y`, or add `--yes` |
| `error: the item has no field "<label>"` | `copy --field` with an unknown label | `passreach get <item>` shows the labels |
| `error: the item has no password field; use --field <label>` | `copy` on an item without password | name a field with `--field` |
| `error: cannot copy a linked field` | the field refers to another field | copy the original field |
| `error: input/output error: no clipboard tool found (pbcopy, wl-copy or xclip)` | Linux without `wl-copy` or `xclip` | install one of them |
| `error: input/output error: the clipboard tool failed` | the clipboard tool returned an error | check your display session (`WAYLAND_DISPLAY`, `DISPLAY`) |
| `note: the change is saved on this device and goes to the server at the next sync (<error>)` | `add`, `edit` or `rm` worked and is stored on the device, but the sync right after it failed (exit status 0) | fix the cause (server, rate limit) and run `passreach sync`; the change is not lost |

## CLI: shell

| Message | Cause | Fix |
|---|---|---|
| `error: unterminated quote` | an opening quote without closing quote | close the quote |
| `error: already in the shell` | `shell` typed inside the shell | nothing to do |

## Client core messages (CLI and extension)

These come from the client core and appear in the CLI as
`error: <text> [<Code>]` and in the extension as the text alone. Errors
without a text appear in the CLI as the code, and in the extension as "That
did not work. Try again."

| Code | Text | Cause | Fix |
|---|---|---|---|
| `WrongPassword` | That does not match. | wrong master password | type it again |
| `Locked` | Your vault is locked. | the vault must be unlocked first | unlock |
| `TooManyAttempts`, `RateLimited` | Try again in `<n>` seconds. | too many attempts | wait |
| `PasswordTooShort` | Your master password needs at least `<min>` characters. | master password too short | choose a longer one |
| `InviteInvalid` | PassReach cannot use this link. Copy it again in full. | damaged or unknown invitation | copy it again |
| `SessionExpired` | Your sign-in has expired. Unlock your vault, and this device signs in again. | the server dropped the session | unlock again |
| `UnknownDevice`, `DeviceRevoked` | This device no longer has access to your vault. To keep using it, add it again from another device. | the server does not know this device, or it was revoked | sign in again with the current kit link |
| `GrantRejected` | The keys of your account were changed, and this device did not get the new ones. What is on it stays readable, but it no longer syncs. Export your vault here first, because changes that were not sent are only on this device. Then sign in again with the newest emergency kit and import the file. If nobody has such a kit, create a new account and import the file there. | another device rotated the keys and left this one out | [chapter 7](07-sync-and-devices.md#key-rotation) |
| `AccountFormatOld` | This account was made by an old test version and cannot be used any more. Nothing was changed. Export the vault with that version. Then remove the PassReach data from this device, create a new account and import the file. | the account comes from a test version whose data format is no longer read | follow the text |
| `Offline` | This device is offline. | the server cannot be reached | start the server, check the address |
| `Server` (server restored) | Your server was restored from a backup and waits until all your devices have connected. … | a backup was restored on the server | unlock every device once ([chapter 3](03-server.md#what-a-restore-means-for-clients)) |
| `Server` | The server reported an error. | the server answered with an error the client does not handle itself | run with `PASSREACH_DEBUG=1` to see the code |
| `ServerUntrusted` | see [server trust states](#server-trust-states) | data from the server failed a check | do not change anything; tell the server's operator |
| `ServerIdentityMismatch` | The server responds, but it is not yours. | the server's key is not the one pinned for your account, or a response did not carry a valid `PassReach-Server-Sig` (tampered, replayed, or from the mock server) | see below |
| `PinUnavailable` | PIN unlock is off for now. Unlock with your master password. | PIN unlock does not exist yet | use the master password |
| `PairingMismatch`, `PairingAlreadyAnswered` | pairing texts | a device said "no" to the safety number, or another device answered the link first | start again with `passreach pair start`; if you did not answer the link yourself, someone else has it |
| `DevicesChanged` | Your devices have changed in the meantime. Check the list again, then confirm. | a device was added or removed while you looked at the list; nothing was changed | check the new list and confirm |
| `PairingExpired` | (no text) | the pairing link is older than 10 minutes, or the existing device locked or ended the pairing | start again with `passreach pair start` |
| `QuotaExceeded` | (no text) | the storage of your account on the server is full | delete attachments you do not need, or ask the server's operator for more (`passreach-admin accounts quota`) |
| `TooLarge` | (no text) | the item or file is over the size limit | make it smaller; attachments: 100 MiB in the CLI, 40 MiB in the extension |
| `AttachmentDamaged` | (no text) | the attachment on the server is incomplete or was changed; nothing is saved | attach the file again from your original |
| `WrongFilePassword` | (no text; the CLI says `wrong password or damaged file`) | the export password does not open the file | check the password; nothing was imported |
| `InvalidState: <reason>` | (no text) | the action does not fit the current state, for example restoring an item that is not in the trash | read the reason; check with `passreach status` |
| `KdfTooWeak` | (no text) | the server sent key-derivation values that are too weak; the device refuses them | do not go on; tell the server's operator |
| `InviteUsed` | (no text) | invitation already used | new invitation |
| `AccountExists` | (no text) | the device already has an account | other data directory |
| `NoAccount` | (no text) | no account on this device | `init` or `login` |
| `BadCredentials` | (no text) | the server rejected the kit or password | check kit link and password |
| `InvalidInput: <argument> (<reason>)` | (no text) | an input was malformed, empty or out of range, for example `kit (Malformed)` or `length (OutOfRange)` | correct the input |
| `NotFound: <what>` | (no text) | the item or other object does not exist | check the name or ID |
| `Unsupported` | This function is not available in this build yet (`<feature>`). | the feature is not built, for example reading a Bitwarden export that is encrypted with the Bitwarden account key | see the [roadmap](../../../ROADMAP.md) |
| `Internal: <detail>` | (no text) | an unexpected internal error; the detail contains no secrets | report it with the detail |

### Server trust states

`passreach status` shows `Server trust:`; the extension shows "Server not
trusted" and a red banner. A single `passreach status` does not check the vault: it
can say `ok` although the server is refused. What counts is the error of
`passreach ls` or `passreach sync`; if it ends in `[ServerUntrusted]`, the row
`SERVER UNTRUSTED` applies.

| State | Meaning | What to do |
|---|---|---|
| `ok` | everything checked | nothing |
| `server behind (re-uploading)`, `restoring` | a backup was restored on the server. This device sends back what is missing, or waits for the other devices and your confirmation | unlock every device once, then `passreach after-restore` ([chapter 3](03-server.md#what-a-restore-means-for-clients)). If no backup was restored, the server shows an older state than it should: ask its operator |
| `SERVER UNTRUSTED (<reason>)` | data from the server failed a check, for example a broken signature or an older state than one already verified (`Rollback`). The device takes nothing over. The extension explains: "A response from the server does not carry a genuine signature. Someone may have changed it." or "The server shows a state of your vault that does not fit what this device already knows for certain. This is a warning sign: someone may have tampered with the server." | if the server's data was copied back without `passreachd restore`, or the other devices went on without this one after a restore: `passreach after-restore bring-over`, see [chapter 3](03-server.md#what-a-restore-means-for-clients). Otherwise change nothing and tell the server's operator |
| `SERVER IDENTITY MISMATCH` | "The server responds, but it is not yours. Its fingerprint does not match the one you confirmed during setup." | change nothing. If the server's data directory was deleted, the server has a new identity: restore a backup |
| `removed from the account` | another device removed this one while the two were not in step; the server is not at fault | export, add the device again, import ([chapter 7](07-sync-and-devices.md#a-removed-device)) |
| `new keys are missing` | the keys of the account were changed, and this device got no valid new ones | export, sign in again with the newest emergency kit, import |

## Connection messages in the catalogue

The catalogue has detailed texts for connection problems (DNS, timeouts,
refused connections, VPN, captive portals, TLS certificate problems). An
unreachable server usually shows up as `Offline` ("This device is offline."),
and the vault stays usable. `passreach doctor` and **Check connection** in the
extension name the step that fails:

| Text (title) | Meaning |
|---|---|
| The server cannot be reached from here. | probably reachable only from your home network; turn on your VPN |
| This network wants you to sign in. | a hotel or train Wi-Fi wants a sign-in first |
| The server name cannot be found. | DNS does not know the server name |
| The server is not responding. | timeout |
| The server does not accept connections. | the host answers, but nothing listens on the port |
| The server reported an error. | the server answered with an error |
| The server asks for a pause. | the server is there but got too many requests in a short time; PassReach tries again by itself |
| The connection is not secure. | a TLS problem: expired certificate, wrong name, untrusted issuer, interception, outdated encryption |

## Extension: sign-in and setup

| Message | Cause | Fix |
|---|---|---|
| This server needs the full kit link from your emergency kit (it starts with passreach:kit?). | only the Account Secret Key was entered | paste the full kit link |
| Enter a server address starting with https://. | the server address is not an `http(s)://` address | enter `http://127.0.0.1:8787` (the text names https; local http works) |
| PassReach needs your permission to reach this server. | the browser's permission request was declined, or the access was taken back in the browser's settings | sign in or pair again and allow access; on a device that is set up, open **Check connection** and click **Allow access** |
| That does not match. | wrong master password | type it again |
| That did not work. Try again. | an error without its own text, for example the server is not reachable or the kit was rejected | check that the server runs and the kit link is complete |
| This invitation has expired. Invitations are valid for seven days. Ask the person who runs the server for a new one. | the invitation link was not accepted. This text also appears for a damaged link. Invitations are valid for 7 days; `passreach-admin invite create --expires-days` sets another time. | copy the link again in full; or ask for a new one |
| This invitation was already used to create an account. … | each invitation is for one account | if the account is yours: back, then **I already have an account** and the kit link; otherwise ask for a new invitation |
| Paste the invitation link first. / Paste the pairing link first. | the field is empty | paste the link; an invitation and a pairing link have a field of their own each |
| PassReach cannot use this link. Copy it again in full. | the link is malformed | copy it again |
| Your master password needs at least 8 characters. | too short | choose a longer one |
| The passwords do not match. | the two entries differ | type them again |
| First confirm that you have stored the emergency kit. | the checkbox in the kit step is not ticked | store the kit, tick the box |
| This pre-release build cannot do that yet. | the feature is not built (in the last setup step: PIN and passkey) | see the [roadmap](../../../ROADMAP.md) |
| This device is not set up yet. | no account in this browser | **Set up** → sign in |

## Extension: lock screen

| Message | Cause | Fix |
|---|---|---|
| Enter your master password first. | empty field | type it |
| That does not match. / One attempt so far. / `<n>` attempts so far. | wrong master password | type it again |
| Try again in `<n>` seconds. | too many attempts | wait |
| Caps Lock is on. | Caps Lock | switch it off |

## Extension: popup and vault

| Message | Cause | Fix |
|---|---|---|
| This tab is not a website. | the current tab is a browser page or new tab | open the site first |
| Nothing is saved for this site. | no item for this page | **Create login**, or search |
| No results for "`<query>`". | the search found nothing | Esc clears the search |
| Select an item first. | Enter or Alt+key without a selection | select an item with ↑/↓ |
| This item has no username. / This item has no password. | the item lacks the field | edit the item |
| This item has no code. | the item has no one-time code | add one: **Edit** → **Add field** → One-time code |
| Not filled: this page does not safely match the item, or it is not encrypted (http). | the fill needed a confirmation | confirm in the popup, if you are sure |
| No login field found on this page. Nothing was filled. | no username or password field in the page or its frames of the same site, or the browser blocks the page | copy and paste instead |
| That did not work. Try again. | on Check connection: the server answered, but not as a PassReach server; elsewhere: an error without its own text | check the URL; run `passreach doctor` |
| For a detailed diagnosis, run "passreach doctor" in a terminal. | hint on the diagnosis page | run `passreach doctor`; on the server `passreach-admin --data DIR doctor` |
| no account on this device yet | the extension is not set up | sign in on the setup page |
