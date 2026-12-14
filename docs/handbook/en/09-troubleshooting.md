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
  error: The server reported an error. [Server]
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
| A CLI command fails with `cannot load the stored account: Offline` | the server is not reachable and no chain is stored yet (an account from before the F round) | start the server once with the same `--data` and port; after that, loading works offline |
| After a few CLI commands: `The server reported an error. [Server]`; with `PASSREACH_DEBUG=1`: `RateLimited` | each one-shot command signs in; the server's sign-in limit (10 auth requests per minute, about five commands) is reached | run `passreach unlock` first (CLI session) or use `passreach shell`; otherwise wait: the lock-out lasts 60 s and doubles on repeated hits, up to 15 minutes |
| The extension asks to set up again after a browser restart | the alpha extension keeps the account only in memory | sign in again with the kit link ([chapter 6](06-extension.md#sign-in)) |
| Items changed in the CLI do not show in the extension | the extension does not sync in the background | type `> sync` in the popup, or lock and unlock |
| Items changed in the extension are missing on other devices | the extension sends changes only on `> sync` or lock | `> sync` in the popup |
| Ctrl+Shift+L does nothing | the shortcut is taken by the browser or another extension | assign another key ([chapter 6](06-extension.md#keyboard-shortcuts)) |
| Enter in the popup does not fill | the item is not a Match for the page (see the [alpha fill rules](06-extension.md#the-alphas-fill-rules)), or the form is in a sandboxed iframe | check the item's address; use **Fill anyway** only if you are sure; copy instead for such forms |
| A new data directory appeared in your home folder | any `passreach` command without `--data-dir` opens `~/.passreach` and creates it | always pass the same `--data-dir`, or set `PASSREACH_DIR` |
| `passreach login` with your Account Secret Key fails with `InvalidInput: kit (Malformed)` | the alpha needs the full kit link | paste the line starting with `passreach:kit?` |

## Server (`passreachd`)

| Message | Cause | Fix |
|---|---|---|
| `usage: passreachd --data DIR [--port N] [--listen ADDR] [--new-invite] [--no-rate-limits] [--test-control] [--seed-key FILE]` | `--help` was given | (exit status 2 by design) |
| `--data is required` | no data directory given | add `--data DIR` |
| `unknown argument <arg>` | a misspelled or unknown option | check the options in [chapter 3](03-server.md#options) |
| `<option> needs a value` | `--data`, `--port` or `--listen` at the end without value | give the value |
| `--port: invalid digit found in string`, `--port: number too large to fit in target type` | the port is not a number from 1 to 65535 | give a valid port |
| `--listen: invalid socket address syntax` | the address is not `IP:port` | for example `127.0.0.1:8787` or `[::1]:8787` |
| `--listen <addr>: the alpha listens on loopback only (no TLS, client signatures not yet verified)` | a non-loopback address such as `0.0.0.0` | use `127.0.0.1` or `::1`; the alpha must not be exposed to a network |
| `passreachd: cannot start: Address already in use (os error 48)` (the number differs on Linux) | another program, or another `passreachd`, uses the port | stop it or use `--port` |
| `passreachd: <dir>: <reason>` or `passreachd: sqlite: <reason>` | the data directory cannot be created or the database cannot be opened | check the path and permissions; check that no second server uses the same directory |
| `passreachd: stored server key has the wrong length`, `passreachd: server key: …` | the database is damaged or from an incompatible version | restore a backup |
| `passreachd: database schema <n> is newer than this passreachd (<m>)` | the data directory was used by a newer version | start the newer version again, or restore the backup made before the upgrade |
| `passreachd: the database is not a passreachd database` | `--data` points at a directory whose `passreachd.sqlite3` belongs to something else | check the path; the file is left unchanged |
| `passreachd: cannot persist state: <reason>` | writing the state to SQLite failed (disk full, permissions) | free disk space, check permissions; the last change may not be saved |
| `passreachd: signing failed: …` | the server could not sign a response; clients will reject it | restart; report it if it repeats |
| `passreachd: the OS random generator failed; stopping` | no randomness from the operating system | the server aborts on purpose; check the system |
| `WARNING    --test-control: /mock/* control endpoints are open; contract tests only, never real data` | started with `--test-control` | stop it and start without that flag |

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
| `error: cannot load the stored account: Offline` | the server is not reachable and no chain is stored yet | start the server once |
| `error: cannot load the stored account: <other>` | the stored account could not be loaded | run with `PASSREACH_DEBUG=1`; for test data, start over with a new data directory |
| `error: input/output error: no input` | the input ended where a password or answer was expected | type it, or supply it on standard input |
| `error: input/output error: the two entries do not match` | the repeated password differs | type it again |
| `this build has no fake backend (feature `fake`)` | `--fake` with a build without the demo feature | use a normal build |

## CLI: account and unlock

| Message | Cause | Fix |
|---|---|---|
| `error: no account on this device: run `passreach init` or `passreach login` first` | the data directory has no account | check `--data-dir`; create or join an account |
| `Wrong password, try again.` | wrong master password (attempts 1 and 2) | type it again |
| `error: That does not match. [WrongPassword]` | wrong master password on the third attempt, or at `login` | check the password and the keyboard layout |
| `error: unlock failed` | three wrong attempts | run the command again |
| `error: PassReach accounts are created with an invitation link from your server (passreach:invite?u=…&f=…&t=…), not a plain URL. Ask your server admin for one (`passreach-admin invite`).` | `init` got an `http(s)://` address | use the invitation link; in the alpha it comes from `passreachd --new-invite` (`passreach-admin invite` is planned) |
| `error: PassReach cannot use this link. Copy it again in full. [InviteInvalid]` | the link is damaged, incomplete, or unknown to the server | copy the whole link, in single quotes |
| `error: InviteUsed` | the invitation was already used for an account | ask for a new invitation (`passreachd --new-invite`) |
| `error: aborted: fingerprint not confirmed` | you did not answer `y` to "Does it match?" | compare the fingerprint; if it does not match, do not continue and tell the server's operator |
| `error: Your master password needs at least 8 characters. [PasswordTooShort]` | master password shorter than 8 characters | choose a longer one ([chapter 8](08-security-guide.md#a-good-master-password)) |
| `error: AccountExists` | `init` or `login` in a data directory that already has an account | use another `--data-dir` |
| `error: InvalidInput: kit (Malformed)` | `login` got something other than a complete kit link | paste the full `passreach:kit?…` line |
| `Kit not confirmed; `passreach status` keeps working, confirm later.` | input ended before you typed `saved` | the account exists; make sure you stored the kit |
| `(no invitation given; using the fake server's demo invitation)` | `init` without a link | pass your invitation link |

## CLI: items and clipboard

| Message | Cause | Fix |
|---|---|---|
| `error: no item matches "<x>"` | no item has this name, ID prefix or a single search hit | `passreach ls` or `search` |
| `error: "<x>" matches several items; use the id:` followed by a list | the name or search is ambiguous | use the 8-character ID from the list |
| `error: nothing to change; see `passreach help`` | `edit` without any change option | add for example `--username` |
| `error: aborted` | you did not confirm `rm --forever` | answer `y`, or add `--yes` |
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
| `UnknownDevice`, `DeviceRevoked` | This device no longer has access to your vault. To keep using it, add it again from another device. | the server does not know this device | in the alpha: sign in again with the kit link |
| `Offline` | This device is offline. | the server cannot be reached | start the server, check the address |
| `Server` | The server reported an error. | the server answered with an error the client does not handle itself, for example `RateLimited` | run with `PASSREACH_DEBUG=1` to see the code |
| `ServerUntrusted` | see [server trust states](#server-trust-states) | data from the server failed a check | do not change anything; tell the server's operator |
| `ServerIdentityMismatch` | The server responds, but it is not yours. | the server's key is not the one pinned for your account, or a response did not carry a valid `PassReach-Server-Sig` (tampered, replayed, or from the mock server) | see below |
| `PinUnavailable` | PIN unlock is off for now. Unlock with your master password. | PIN unlock does not exist in the alpha | use the master password |
| `PairingMismatch`, `PairingAlreadyAnswered` | pairing texts | a device said "no" to the safety number, or another device answered the link first | start again with `passreach pair start`; if you did not answer the link yourself, someone else has it |
| `InviteUsed` | (no text) | invitation already used | new invitation |
| `AccountExists` | (no text) | the device already has an account | other data directory |
| `NoAccount` | (no text) | no account on this device | `init` or `login` |
| `BadCredentials` | (no text) | the server rejected the kit or password | check kit link and password |
| `InvalidInput: <argument> (<reason>)` | (no text) | an input was malformed, empty or out of range, for example `kit (Malformed)` or `length (OutOfRange)` | correct the input |
| `NotFound: <what>` | (no text) | the item or other object does not exist | check the name or ID |
| `Unsupported: <feature>` | (no text) | the feature is not in the alpha (TOTP, import, …) | see the [roadmap](../../../ROADMAP.md) |
| `Internal: <detail>` | (no text) | an unexpected internal error; the detail contains no secrets | report it with the detail |

### Server trust states

`passreach status` shows `Server trust:`; the extension shows "Server not
trusted" and a red banner.

| State | Meaning | What to do |
|---|---|---|
| `ok` | everything checked | nothing |
| `server behind (re-uploading)` | the server lacks changes this device already has, for example after a backup was restored; the device sends them again | nothing |
| `restoring` | the device is restoring the server's state | wait |
| `SERVER UNTRUSTED (<reason>)` | data from the server failed a check, for example a broken signature or an older state than one already verified (`Rollback`). The device takes nothing over. The extension explains: "A response from the server does not carry a genuine signature. Someone may have changed it." or "The server shows a state of your vault that does not fit what this device already knows for certain. This is a warning sign: someone may have tampered with the server." | change nothing; tell the server's operator. With test data: start over |
| `SERVER IDENTITY MISMATCH` | "The server responds, but it is not yours. Its fingerprint does not match the one you confirmed during setup." | change nothing. If the server's data directory was deleted, the server has a new identity; for test data create a new account |
| `key grant rejected` | a key-rotation grant failed its checks (rotation does not exist in the alpha) | — |

## Connection messages in the catalogue

The catalogue has detailed texts for connection problems (DNS, timeouts,
refused connections, VPN, captive portals, TLS certificate problems). In
the alpha, the server is local and plain HTTP, and an unreachable server
shows up as `Offline` ("This device is offline."). The other texts belong to
the planned TLS and remote-access setup:

| Text (title) | Meaning |
|---|---|
| The server cannot be reached from here. | probably reachable only from your home network; turn on your VPN |
| This network wants you to sign in. | a hotel or train Wi-Fi wants a sign-in first |
| The server name cannot be found. | DNS does not know the server name |
| The server is not responding. | timeout |
| The server does not accept connections. | the host answers, but nothing listens on the port |
| The server reported an error. | the server answered with an error |
| The connection is not secure. | a TLS problem: expired certificate, wrong name, untrusted issuer, interception, outdated encryption |

## Extension: sign-in and setup

| Message | Cause | Fix |
|---|---|---|
| This server needs the full kit link from your emergency kit (it starts with passreach:kit?). | only the Account Secret Key was entered | paste the full kit link |
| Enter a server address starting with https://. | the server address is not an `http(s)://` address | enter `http://127.0.0.1:8787` (the text names https; local http works) |
| PassReach needs your permission to reach this server. | the browser's permission request was declined | sign in again and allow access |
| That does not match. | wrong master password | type it again |
| That did not work. Try again. | an error without its own text, for example the server is not reachable or the kit was rejected | check that the server runs and the kit link is complete |
| This invitation has expired. Invitations are valid for seven days. Ask the person who runs the server for a new one. | the invitation link was not accepted. In the alpha this text also appears for a damaged link; `passreachd` invitations do not expire. | copy the link again in full; or ask for a new one |
| PassReach cannot use this link. Copy it again in full. | the link is malformed | copy it again |
| Your master password needs at least 8 characters. | too short | choose a longer one |
| The passwords do not match. | the two entries differ | type them again |
| First confirm that you have stored the emergency kit. | the checkbox in the kit step is not ticked | store the kit, tick the box |
| This pre-release build cannot do that yet. | the feature is not built (print or save the kit, PIN, passkey, import, some popup commands) | see the [roadmap](../../../ROADMAP.md) |
| This device is not set up yet. | no account (also after every browser restart in the alpha) | **Set up** → sign in |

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
| This item has no code. | no one-time code (none in the alpha) | — |
| Not filled: this page does not safely match the item, or it is not encrypted (http). | the fill needed a confirmation | confirm in the popup, if you are sure |
| No login field found on this page. Nothing was filled. | no username or password field in the page's top frame, or the browser blocks the page | copy and paste instead |
| Copied. This pre-release build does not clear the clipboard yet. | a value was copied | clear the clipboard yourself afterwards |
| That did not work. Try again. | on the Health page: not available in the alpha; on Check connection: the server answered, but not as a PassReach server; elsewhere: an error without its own text | check the URL; run `passreach doctor` |
| For a detailed diagnosis, run "passreach doctor" in a terminal. | hint on the diagnosis page | run `passreach doctor`; on the server `passreach-admin --data DIR doctor` |
| `status-no-account` | a missing text in the alpha (no account) | sign in |
