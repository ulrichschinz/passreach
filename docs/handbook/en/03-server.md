# 3. Running the server

`passreachd` is the PassReach server. It stores the encrypted vaults and the
signed account logs of every account on it, signs each of its responses, and
hands out invitations. It never sees a key that opens a vault.

> **Alpha limits.** `passreachd` listens on loopback only and has no TLS of
> its own; other devices reach it through `tailscale serve`. It keeps its
> signing key unencrypted on disk unless you give it a seed key (see
> [the seed key](#the-seed-key)). Project agents reviewed the code independently
> of its authors several times up to 2026-12-24; there was no external audit.

## Starting the server

```sh
passreachd --data ~/passreach-test/server --new-invite
```

Output of a first start (identifiers shortened):

```
passreachd 0.2.0-alpha.1
data       /path/to/passreach-test/server
base URL   http://127.0.0.1:8787
server_id  983b8f41…98a63ff
fingerprint TA5Y6QONHGE7TRLEIXXQJY5MXZXN6JCO43WMFZ4UPNNXZ6MKMP7Q
invite     a37edb42…da64573
valid      7 days, for one account
link       passreach:invite?u=http%3A%2F%2F127.0.0.1%3A8787&f=TA5Y6QON…MKMP7Q&t=UN7NWQTQ…DNGIVZQ
Ctrl-C or SIGTERM stops the server (in-flight requests finish first).
```

| Line | Meaning |
|---|---|
| `data` | the data directory in use |
| `base URL` | the address clients connect to |
| `server_id` | the server's identity: the hash of its public signing key, in hex. It stays the same as long as the data directory is kept. |
| `fingerprint` | the same identity as the users see it at `passreach init` (base32, the `f=` value of the link). Give it to them through a second channel. |
| `invite` | the invitation token (only with `--new-invite`) |
| `valid` | how long the invitation can be used (only with `--new-invite`) |
| `link` | the invitation link to give to the person who creates an account (only with `--new-invite`) |

The server runs in the foreground. **Ctrl-C** or `SIGTERM` (what systemd and launchd send on stop) stops it gracefully (exit status 0): it stops accepting connections, lets requests in flight finish for up to 3 seconds and closes idle connections. Every change is written to the database before it is answered, so a finished request is never lost. If it cannot be written (disk full), the client gets an error, the server forgets the change, and the client sends it again later. Open live-sync streams are cut; the clients reconnect on their own. Every response carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` and a `Content-Security-Policy` that allows nothing, so a browser or proxy never caches or renders server answers. Expired sessions, enroll tokens and challenges are removed from the database at the next login; an open recovery login (enroll token) survives a restart.

## Options

`passreachd` has no configuration file; everything is set on the
command line.

| Option | Default | Meaning |
|---|---|---|
| `--data DIR` | (required) | Data directory. Created if missing (mode 0700). |
| `--port N` | `8787` | TCP port on 127.0.0.1. |
| `--listen ADDR` | `127.0.0.1:8787` | Address and port, for example `127.0.0.1:9000` or `[::1]:8787`. **Must be a loopback address**; anything else is refused. |
| `--new-invite` | off | Create one new invitation at start and print its link. |
| `--no-request-log` | off | Switch the request log off. By default passreachd writes one line per request to stderr, for example `ts=1765700000 event=request method=PUT path=/v1/pairing/{id}/hello status=200 ms=2 source=127.0.0.1`. It carries no secrets: no headers, tokens, bodies or query strings, and identifiers in the path (pairing mailboxes, vaults, blobs) appear as `{id}`. |
| `--no-rate-limits` | off | Switch the rate limits off. Testing only, not recommended: `passreach unlock` makes it unnecessary; see [rate limits](#rate-limits). |
| `--seed-key FILE` | none | Key file that wraps the server's signing key in the database; see [the seed key](#the-seed-key). Also read from the systemd credential `passreachd-seed-key`. |
| `--trusted-proxy` | off | The program that connects from loopback is a reverse proxy that sets `X-Forwarded-For` (`tailscale serve` does). Rate limits, request log and security events then use the client's address (the last entry of the header) instead of `127.0.0.1`. The installers set it. Do not use it if other programs connect directly: they could claim any address. |
| `-h`, `--help` | | Print the usage line and exit with status 2. |

`--port` and `--listen` both set the port; the one given last wins.

Subcommands for backups (see [Backups](#backups)):

```
passreachd backup-key --out KEYFILE
passreachd backup --data DIR --key KEYFILE --out FILE [--seed-key FILE]
passreachd restore --from FILE --key KEYFILE --data DIR [--seed-key FILE]
```

Example of a refused address:

```
$ passreachd --data ~/passreach-test/server --listen 0.0.0.0:8787
--listen 0.0.0.0:8787: passreachd listens on loopback only (it has no TLS; put a reverse proxy in front of it)
```

### Exit status

| Status | When |
|---|---|
| 0 | stopped with Ctrl-C or SIGTERM |
| 1 | the server could not start or failed while running, for example `passreachd: cannot start: Address already in use (os error 48)` |
| 2 | a command-line error, including `--help` |

## The data directory

```
<data>/
  passreachd.sqlite3        the database (mode 0600)
  passreachd.sqlite3-wal    SQLite write-ahead log
  passreachd.sqlite3-shm    SQLite shared memory
  passreachd.lock           held while passreachd runs
  passreachd-backup.lock    held during a backup or export
  passreachd-before-v3.sqlite3  copy from before an upgrade, deleted after 14 days
```

The database holds:

- the server's **signing key** (a hybrid ML-DSA-87 + ECDSA P-384 key),
  created on the first start. With a [seed key](#the-seed-key) it is stored
  encrypted; without one it is stored unencrypted, protected only by the file
  permissions, and whoever copies this file can impersonate your server.
- the server state: accounts, their signed account chains, the encrypted
  vault records, devices, sessions and invitations. Before a change is
  answered, the whole state is written as one snapshot. Invitation tokens are
  kept as hashes only. Security events are deleted after 400 days. Older
  versions of a record and old commits are kept for now, and they count
  against the account's quota: a new device still needs them to sign in.
- **attachments**: the encrypted files clients upload, one row each, written
  when the upload completes and counted against the account's quota (1 GiB
  per account for vault data and attachments together; above it uploads get
  `QuotaExceeded`). The server never has their keys.

The database contains no item contents in readable form, but treat it as
sensitive anyway (see [chapter 8](08-security-guide.md#what-the-server-can-and-cannot-see)).

Keep the data directory as long as you want to keep the accounts. If you
delete it, the server gets a new identity on the next start, and every
client that knew the old one refuses to talk to it.

## Invitations

An account can only be created with an invitation from the server.

- Start the server with `--new-invite` to create **one** invitation. Start
  it again with `--new-invite` for the next one; each start with the flag
  adds one invitation.
- Each invitation is good for **exactly one account**. Using it a second
  time fails with `InviteUsed`.
- Invitations expire after **7 days** (`passreach-admin invite create
  --expires-days N` sets another time). Unused invitations survive restarts.
- The link has the form
  `passreach:invite?u=<server address>&f=<server fingerprint>&t=<token>`.
  The `f` part is the server fingerprint the client shows and asks you to
  confirm.

Give the invitation link only to the person it is for, over a channel you
trust. To let them check the fingerprint independently, tell them the `f`
value through a second channel (for example in person); the client shows the
same value during `init`.

### Managing invitations with passreach-admin

`passreach-admin` works on the data directory directly. Commands that
change something refuse while `passreachd` runs on that directory (it holds
`passreachd.lock`): stop the server, run them, start it again. Listing works
while the server runs.

```sh
passreach-admin --data DIR invite create [--for NAME] [--expires-days N] [--url URL] [--seed-key FILE]
passreach-admin --data DIR invite list
passreach-admin --data DIR invite revoke ID
passreach-admin --data DIR accounts list
passreach-admin --data DIR accounts quota ID MIB
passreach-admin --data DIR accounts delete ID [--yes]
passreach-admin --data DIR accounts export ID --key KEYFILE --out FILE [--seed-key FILE]
passreach-admin --data DIR accounts reopen ID|all [--yes]
passreach-admin --data DIR server info [--seed-key FILE]
passreach-admin --data DIR backup --key KEYFILE --out FILE [--seed-key FILE]
passreach-admin --data DIR doctor [--seed-key FILE] [--backups DIR] [--upstream ADDR] [--no-tailscale]
```

- `invite create` prints the invitation's id, the token and the link **once**.
  `--url` puts your real server address into the link (for example
  `--url https://<machine>.<tailnet>.ts.net`); default `http://127.0.0.1:8787`.
  It expires after 7 days; `--expires-days` sets 1 to 3650. `--for NAME` notes whom the invitation
  is for (at most 64 characters; only the admin tool shows it, clients never
  see it). One invitation creates one account, so give every person their
  own invitation: several people can have their own accounts on one server.
- `invite list` shows id, expiry, state (`open`, `expired`, `used`), whom it
  is for and the account that used it; never the token.
- `invite revoke ID` removes an unused invitation (the id or its first 4+
  hex digits). Used invitations stay.
- `accounts list` shows account id, creation time (as the client stated it),
  devices (active/all), vaults and whom its invitation was for; no keys or
  envelopes.
- `accounts quota ID MIB` sets an account's storage quota in MiB (1 to
  1048576); `accounts list` shows it. Beyond it, new commits and attachments
  are refused with `QuotaExceeded`; nothing stored is removed.
- `accounts delete ID` shows what would be deleted (devices, vaults, whom it
  was for). With `--yes` it deletes the account (ID or its first 4+ hex
  digits) and **all** its data: chain, envelopes, devices, vaults with all
  commits and records, attachments, sessions, audit events and the
  invitation that created it. The database file is then rewritten without it. This cannot be undone except by restoring a backup made before; such backups still hold the account until they are deleted. Stop the
  server first.
- `accounts reopen ID|all --yes` ends the restore phase of one or all accounts
  after a `passreachd restore`; without `--yes` it shows when the backup was made
  and which devices are still missing (see [Backups](#backups)); `accounts list` shows
  it as `restoring`.
- `accounts export ID --key KEYFILE --out FILE` moves one person to a server
  of their own: it writes an encrypted copy of this server that holds only
  that account (same server identity, its vaults and attachments). Create
  the key with `passreachd backup-key --out KEYFILE`; on the new machine run
  `passreachd restore --from FILE --key KEYFILE --data NEWDIR` and start
  `passreachd` there. The account's devices keep working once their server
  address points to the new machine; the fingerprint stays the same. The
  vault content stays end-to-end encrypted in the file, which is also
  sealed with the key: keep FILE and KEYFILE apart. Works while the server
  runs. After a successful move you can delete the account on the old
  server with `accounts delete`.
- `server info` shows the server id (the fingerprint the clients pin), the
  version and the database schema version.
- `backup` is the same as `passreachd backup` (see [Backups](#backups)).
- `doctor` checks the server and prints one line per check, with a `fix:`
  line for every problem (see below). It only reads and runs beside the server.
- `passreach-admin COMMAND --help` explains each command.

#### Checking the server: passreach-admin doctor

```sh
sudo passreach-admin --data /var/lib/passreach/data doctor --seed-key /etc/passreach/seed-key
```

| Check | `ok` when | Otherwise |
|---|---|---|
| `permissions` | the data directory and the database are closed to group and others | FAIL; fix: `chmod 700 DIR && chmod 600 DIR/passreachd.sqlite3*` |
| `database` | SQLite's integrity check passes | FAIL; fix: stop the server and restore the newest backup |
| `schema` | the schema version is the one of this release | older: WARN (passreachd migrates on its next start); newer: FAIL (install the matching `passreach-admin`) |
| `state` | the stored server state loads (shows accounts and invitations) | FAIL; restore a backup |
| `server key` | stored wrapped and `--seed-key` opens it | unwrapped: WARN (start passreachd with a seed key, it wraps on start); wrapped without `--seed-key`: not checked; a wrong key: FAIL |
| `old copy`, `leftovers` | shown only if there is one: the copy from before an upgrade (deleted after 14 days), or files of a backup that was killed: plaintext in the data directory, an unfinished `*.tmp-*` in the backup directory (it never counts as a backup) | leftovers: WARN; fix: make a backup; it deletes both |
| `backups` | the newest backup in `--backups DIR` (default `/var/backups/passreach`) is at most 2 days old | older than 2 days: WARN, older than 7 days or none: FAIL; fix: check `passreachd-backup.timer` |
| `disk space` | at least 1 GiB free | below 1 GiB: WARN, below 100 MiB: FAIL |
| `passreachd` | something listens on `--upstream` (default `127.0.0.1:8787`) | FAIL; fix: `systemctl status passreachd` |
| `tailscale serve` | `tailscale serve status` forwards to the upstream | no answer: WARN; no rule: FAIL with the `tailscale serve` command to run. `--no-tailscale` skips it. |

On a server installed with `deploy/install.sh`, `sudo passreach-admin-svc doctor`
runs it as the service user with the seed key handed in, so the server key
check runs without `--seed-key`.

Backups are recognised by their content (`PRDBAK2` header, `PRDBAK1` for older ones), not by their
name. The exit status is 1 if any check fails; warnings do not count. The
plaintext server key is never read: for an unwrapped key only its length is
checked.

## Ports and network

- `passreachd` binds only to a loopback address, by default `127.0.0.1:8787`.
- `passreachd` itself has no TLS. To reach it from other devices, put
  `tailscale serve` in front of it (HTTPS by Tailscale, tailnet only; see
  [Running as a service](#running-as-a-service)). The hybrid TLS of the
  design is still planned (see the [roadmap](../../../ROADMAP.md)).
- The extension and the CLI speak plain HTTP only to `localhost`/`127.0.0.1`.
  Without `tailscale serve` (or another HTTPS front end) they must run on the
  same machine as the server.

To run two servers side by side (for example for tests), give each its own
`--data` directory and `--port`.

## Rate limits

By default the server enforces the rate limits of `spec/api.md` §1.6:

| Limit | Value |
|---|---|
| unauthenticated requests per source address | 30 per minute |
| sign-in (`auth/*`) and restore requests per device or account and source | 10 per minute; after that a lock-out that doubles from 60 s up to 15 minutes |
| requests per signed-in device | 600 per minute |
| failed token authentications per source | 30 per minute |
| `POST /v1/pairing` | 10 per device and hour (always on) |

All sources together get at most 1200 signed answers per minute before sign-in.
The server also holds at most 512 connections, closes silent ones, and bounds
the memory for requests that are being received.

**Keep the limits on.** Each one-shot CLI command without a session signs in
again; with the default limits the server locks you out after about five
such commands within a minute (`RateLimited` with `PASSREACH_DEBUG=1`). Run
`passreach unlock` first: it opens a CLI session ([chapter 5](05-cli.md#unlock)),
and read commands then reuse it without signing in again (tested: 30 commands
in a row against a server with default limits). `--no-rate-limits` is no longer
needed and not recommended; it removes the protection against password guessing.

## The seed key

With a seed key, the signing key is stored encrypted (ADR 0694). Create one
once, keep it **outside** the data directory, and back it up separately:

```sh
head -c 32 /dev/urandom > ~/.config/passreachd-seed-key
chmod 600 ~/.config/passreachd-seed-key
passreachd --data ~/passreach/server --seed-key ~/.config/passreachd-seed-key
```

- The file must not be readable by group or others; otherwise the server
  refuses to start. 32 raw bytes or 64 hex digits are accepted.
- Under systemd, use `LoadCredential=passreachd-seed-key:/etc/passreach/seed-key`
  (or `LoadCredentialEncrypted=`); the server finds it without `--seed-key`.
- An existing unencrypted key is encrypted on the first start with a seed
  key. The `server_id` stays the same. Older backups still contain the
  unencrypted key.
- Once encrypted, the server does not start without the right seed key. **If
  you lose the seed key, the server identity is lost** and clients refuse
  the new one.
- Without a seed key the server prints a warning on every start.

## Running as a service

There are two ways. **With Docker**, one script does everything: it builds the
image, joins your tailnet as a device of its own, sets up the nightly backup
and prints the first invitation:

```sh
sudo deploy/docker/install.sh
```

What to prepare in Tailscale and how to operate it:
[`deploy/docker/README.md`](../../../deploy/docker/README.md). **Without
Docker**, follow the rest of this section. Use only one of the two on a
machine.

`deploy/` holds an install script for a Linux home server with systemd
(`deploy/install.sh`), a hardened unit (`passreachd.service`, sandboxed
after the deployment hardening in [`docs/04`](../../04-systemarchitektur.md)
§9.5), a daily backup job (`passreachd-backup.service` + `.timer`) and the
Tailscale setup (`deploy/tailscale/`). `passreachd` stays on loopback;
[Tailscale](https://tailscale.com/kb/1312/serve) puts HTTPS in front of it,
so only devices in your tailnet reach it.

1. Build on the server and install:

   ```sh
   cargo build --release --locked -p pr-server -p pr-admin
   sudo deploy/install.sh            # --dry-run shows the steps first
   ```

   The script creates the system user `passreach`, the data directory
   `/var/lib/passreach/data` (0700), `/etc/passreach/seed-key` (the
   [seed key](#the-seed-key)) and `/etc/passreach/backup.key` (both root,
   0600, created once and never overwritten), installs the units, enables
   the service and the backup timer and starts `passreachd` on
   `127.0.0.1:8787`. The keys reach the service only as systemd credentials
   (`LoadCredential=`), so the service user cannot read them otherwise.
   **Copy both key files off the machine**: without the seed key the server
   identity is lost, without the backup key no backup opens. Running the
   script again updates binary and units and keeps keys and data.

2. Make an invitation (the service must be stopped; `passreach-admin-svc`
   runs `passreach-admin` as the service user with the seed key as a
   credential):

   ```sh
   sudo systemctl stop passreachd
   sudo passreach-admin-svc invite create --url https://<machine>.<tailnet>.ts.net
   sudo systemctl start passreachd
   ```

3. Publish it in your tailnet only (this does not open it to the internet;
   do **not** use `tailscale funnel`). `install.sh` leaves Tailscale alone;
   see `deploy/tailscale/README.md` (command line or `serve.json`):

   ```sh
   sudo tailscale serve --bg --https=443 http://127.0.0.1:8787
   tailscale serve status
   ```

   Clients then use `https://<machine>.<tailnet>.ts.net` as server address.
   `tailscale serve` tells `passreachd` the address of each client
   (`--trusted-proxy`), so the rate limits count every device by itself. The CLI speaks TLS itself
   (rustls with the Mozilla root store; the Let's Encrypt certificate of
   `tailscale serve` verifies) and refuses plain `http://` to anything but
   loopback. The extension asks the browser for access to the `ts.net`
   host when you connect or sign in. Tested in December 2026 with the Docker
   deployment: sign-in, sync and filling with the extension in Chrome over
   the tailnet address.

Firewall: nothing needs to be open on the LAN; `passreachd` listens on
127.0.0.1 only and the unit denies all other IP traffic.

### What was tested

On an x86_64 Arch Linux machine with systemd 262 (2026-12-14),
`just deploy-test` (`deploy/test-user-unit.sh`) ran the units of `deploy/systemd/`
as transient **user** units (without root; `User=`, `Group=` and
`StateDirectory=` removed, paths moved to a temporary directory):
`systemd-analyze verify` of the real units passed; the service started with
the seed key as `LoadCredential`, answered signed responses on loopback and
stored the seed wrapped (no warning); after a restart the `server_id` was the
same; without the credential `passreachd` refused to start; the backup unit
wrote a `.prbak` while the server ran. Not tested: `install.sh` as root on a
real system (only `--dry-run`), the user and directory ownership, and
`IPAddressDeny=` (a user manager cannot apply IP firewalls; systemd logs a
warning and skips it).

## Backups

`passreachd` makes encrypted backups while it runs (ADR 0688).

A backup may be of any size; it is written in sealed parts of 4 MiB, and a
missing, moved or damaged part is noticed. Backups of older versions
(`PRDBAK1`) can still be restored. While it works, `backup` needs room for a
second copy of the database in the data directory.

1. Once, create a backup key and keep a copy **off the machine** (password
   manager of last resort, paper, a USB stick in a drawer). Without the key
   no backup opens; with it, anyone holding a backup file has the server's
   data (vault contents stay end-to-end encrypted, but the server signing
   key is in it).

   ```sh
   sudo install -d -m 0700 /etc/passreach
   sudo passreachd backup-key --out /etc/passreach/backup.key
   ```

   `deploy/install.sh` already did this; with it, the backup job also gets
   the seed key as a credential.

2. Back up (any time, the server keeps running). The backup job reads the
   key as a systemd credential:

   ```sh
   sudo systemctl start passreachd-backup.service      # one backup now
   sudo systemctl enable --now passreachd-backup.timer # daily, 03:15
   ls -l /var/backups/passreach
   ```

   By hand: `passreachd backup --data DIR --key KEYFILE --out FILE` (as a
   user that can read both). The job keeps 30 days in
   `/var/backups/passreach`. Copy the files off the machine too (for example
   `rsync` to a NAS); a backup on the same disk does not survive a dead
   disk. The files are encrypted, so they may sit on a less trusted disk.

3. Restore into a missing or **empty** data directory (any other is refused
   and left alone), then start the server on it. `--seed-key` is the seed key
   of the server that was backed up; both installers create one:

   ```sh
   sudo systemctl stop passreachd
   sudo mv /var/lib/passreach/data /var/lib/passreach/data.old
   sudo passreachd restore --from /var/backups/passreach/<file>.prbak \
       --key /etc/passreach/backup.key --seed-key /etc/passreach/seed-key \
       --data /var/lib/passreach/data
   sudo chown -R passreach:passreach /var/lib/passreach/data
   sudo systemctl start passreachd
   ```

   `restore` checks the key, the file, the database and that the server key
   matches the `server_id` in the file; it prints that `server_id`. Clients
   pinned to this server accept it because the identity is the same.
   **A restore brings the server back to the time of the backup.** Changes
   made after that are missing on the server until the devices that hold them
   send them again; read
   [what a restore means for clients](#what-a-restore-means-for-clients)
   **before** you start the server. Invitations used after the backup are
   valid again: revoke them. For a server without a seed key leave
   `--seed-key` out. With the Docker deployment, use the commands in
   [`deploy/docker/README.md`](../../../deploy/docker/README.md).

   Restore the newest file **that contains your account**. On a newly installed
   server the newest file may be a backup of that empty server. Check with
   `passreach-admin --data DIR accounts list` (with `--seed-key FILE` if you use
   one) before you start the server: your account must be in the list.

Test a restore now and then on another machine (or another directory and
port): a backup you never restored is a hope, not a backup.
[Chapter 12](12-live-phase.md#5-try-a-restore) has the steps for the Docker
deployment.

With a [seed key](#the-seed-key) the signing key is wrapped in the backup as
well; keep the seed key file backed up separately, or the restored server will
not start.

### What a restore means for clients

A restored backup is an older state. The devices still hold what is missing in
it, and only they can bring it back. So that no device writes something else
first, `passreachd restore` puts every account into a **restore phase**:

- Devices sign in and read as always, and each one sends back what the server
  lost: items, entries of the device list, password changes.
- New changes stay stored on the device and wait. Devices show them as pending.
- The phase does not end by itself. When all devices have connected, you confirm
  once that none is missing.

What to do:

1. Soon unlock **every** device once, with a connection and with the master
   password. Start with devices you added **after** the backup: the server does not
   know them and cannot name them.
2. On one device open **Check connection** in the extension (the notice at the top
   of the vault leads there), or run `passreach after-restore`. You see when the
   backup was made, which devices the server knows and which one is not complete yet.
3. If all are connected, confirm it there or with `passreach after-restore confirm`.
   After that all devices sync again.

After the restore, lock and unlock the device on which you ended the phase once with the
master password: until then, a device you had removed without new keys may still be able to
sign in. If you ended the phase on the server, show the emergency kit on a device instead.

**A device stays "not complete yet" although you have unlocked it?** Then it has something
the server lacks. Look on that device under **Check connection** or with
`passreach after-restore` at what it says:

- **It has fallen behind:** bring its changes over there (see below); after that it counts
  as connected. If that is not possible, go on without it as described below.
- **It sends nothing and may be holding something back:** it waits for devices that may have gone on without it.
  Unlock the device you used last. If you no longer have that one, go on without it. If two
  devices are holding something back, each names the other: confirm on one of them, and go on
  without the other one there as well.
- **It lacks new keys:** export there, go on without it, sign it in again and import the file.

A device that has fallen behind or is holding something back keeps everything it has, also if
you go on without it. Unlock it once more after you
have confirmed: it syncs again or says what to do. Do not remove it from the device list, or
it can no longer bring its changes over.

What no device holds any more is lost.

**A device in the list is gone** (lost, broken, or an enrolment that broke off)?
Tick it when you confirm, or name it with `--lost`. If it is gone for good, then
remove it from the device list: until you do, it keeps its access. If it could still
turn up, leave it in the list. A removed device stays readable if it has something the
others do not, but it can no longer bring its changes over, only export them.

**Your only device was added after the backup** (a new phone that replaced the old
one)? The restored server does not know it. If the new device was paired, it brings
everything back by itself when you unlock it; then confirm that the old one is
missing. If you signed it in with the emergency kit and changed the master password
since the backup, it asks for the password **from the time of the backup**: **Check
connection → Bring everything back from this device**, or `passreach after-restore bring-over`. Your
present password stays the valid one. If the keys were changed as well, this is not
possible: export on that device and use the file as described below. That needs the
emergency kit and the password from the time of the backup, or a new account.

Whoever runs the server can end the phase there as well. The command shows the same
facts and changes nothing without `--yes`:

```sh
sudo systemctl stop passreachd
sudo passreach-admin --data /var/lib/passreach/data accounts reopen all
sudo passreach-admin --data /var/lib/passreach/data accounts reopen all --yes
sudo systemctl start passreachd
```

**With the emergency kit alone** (no device left) you need this command, because the
server takes no new device during the phase.

What else changes:

- The emergency kit and the master password **from the time of the backup** are
  valid for signing in until a device that knows newer ones has unlocked with
  the master password. A recovery code made after the backup has to be made
  again; `passreach recovery-code status` says so.
- If the master password was changed after the backup, there is a time in which the kit
  signs in with neither password. So after the restore phase lock and unlock one device
  with the **newest** master password, then test the kit by signing in with it. PassReach
  shows no emergency kit that would not work yet; it says so instead.
- A device that was revoked after the backup has access again until a device that
  knows about it has connected. Check `passreach devices` afterwards.
- Attachments uploaded after the backup do not come back by themselves.
- A device that had not taken over a key rotation made after the backup may not
  be able to follow. Its status then says that new keys are missing, and
  its unsent changes are only on this device: **export first**, then sign in
  again with the new emergency kit and import the file (steps 1 to 5 below).

**Always use `passreachd restore`.** Copying the data directory or going back to
a snapshot of the machine starts no such phase. If a device that lacks the newest
changes then saves something first, the account has two histories, and the devices
with the lost changes refuse the server. The same happens to a device that turns up
only after you have confirmed.

**A device has fallen behind.** It stays readable and keeps what you save on it, but
nothing of it reaches another device. Bring it back:

- in the extension **Check connection → Bring changes over**, or
- `passreach after-restore bring-over`.

You enter the master password your other devices use. The device joins them again and
takes along what only it has. If an item was changed on both sides, PassReach shows
both values.

**The kit of a device that has fallen behind** may need another password than the present
one, because the server still has the one from the time of the backup. PassReach then writes
next to the kit when that password was set. It does not show a kit that opens nothing.

PassReach may name devices that you had removed and that the server lets in again,
because the removal was lost with the backup. Remove them once more on another device,
then try again. If such a device has already written something on the restored server,
this one does not join: check the items on another device, remove the named devices and
[change the keys](07-sync-and-devices.md#key-rotation), then use a file as below.

If that is not possible, for example because the keys of the account were renewed
meanwhile or this device was removed, PassReach says so. Then the way is a file:

1. `passreach export --out FILE`, or in the extension **Settings → Data → Export
   encrypted**. This works while the server is refused.
2. `passreach --data-dir NEWDIR login` with the emergency kit and the master
   password.
3. `passreach --data-dir NEWDIR import --passreach FILE`. Items that are already
   there with the same content are skipped; an item that differs is added beside
   the other one, and the report names both.
4. Add attachments by hand; the export contains only their names.
5. Revoke the old device, and delete its data directory once everything is there.

#### If you restore a second time

Each restore sets the server back again. What you did between the two is then only on
your devices, and the same steps apply as after the first one. The order matters more now:

1. **Before** the second restore, if the server still runs: bring every device over that
   has fallen behind (above), and let all devices sync.
2. After it, first unlock the device you used **last**, the one that has renewed the keys,
   changed the password or removed a device. Wait until **Check connection** or
   `passreach after-restore` shows it as connected.
3. Then unlock the others, and confirm at the end that none is missing.

A device you went on without after the first restore keeps what only it has. It waits, and
says that it has fallen behind once the others are back. Until then the others call it "not
complete yet". Then bring its changes over.

**The device you used last is gone for good, and you had renewed the keys on it.** The others
can then wait for keys that nobody can bring back. PassReach says so when you confirm without
that device. Restoring once more does not help here. Export on every device you still have,
then sign in with the emergency kit and the master password **from the time of the backup**
and import the files (steps 1 to 5 above). If you no longer have that kit, import them into a
new account. If you had not renewed the keys, just confirm without that device: the others
then go on with what they have.

**The confirmation failed.** If PassReach says that changes may already be on the server, the
device had sent them before the connection broke. Look at the list again and confirm once
more, on the same device.

**No device gets on, and the newest emergency kit does not sign in.** This happens if you
renewed the keys after the first restore and, after the second one, a device came first that
did not know it. The devices with the new keys then say that the keys of the account differ.
They stay readable, and nothing on them is lost. PassReach does not show a kit there that
would open nothing. To get out of it:

1. Export on **every** device, as a precaution (step 1 above).
2. Keep all devices locked, or their programs closed, and restore the backup once more after
   which you renewed the keys. If you restored a different one later, do not take that one: no
   device gets on with it.
3. Unlock the device with the newest state **first**, wait until it is connected, and confirm
   the end of the phase there. Name the others as missing.
4. Unlock the others. Bring their changes over, or, if they say that new keys are missing,
   take the way with the file.
5. Show the emergency kit again and try it out by signing in with it.

If the device that came first works and you would rather go on there, you need no further
restore: show the emergency kit **on that device**, and take the items of the others over
with a file. Then change the keys again.

## Upgrading

1. Stop the server.
2. Back up (see above). The server also keeps a copy of its own from before
   the upgrade, see below.
3. Build the new version (`git pull`, then
   `cargo build --release -p pr-server`).
4. Start the new binary with the same `--data` directory.

The database carries a schema version. On start the server upgrades an
older database in place, in one transaction: if the upgrade fails, the file
stays at its old version and the server does not start. Before that it copies
the old database to `passreachd-before-v<n>.sqlite3` in the data directory and
deletes this copy after 14 days; without room for the copy it does not upgrade. A database from a
**newer** version, or a file that is not a `passreachd` database, is refused
and left unchanged; downgrading means restoring the backup from step 2.
Every change to a stored format ships with a tested migration (ADR 0699),
starting with databases of the alpha. Keep the backup anyway until the new
version has run for a while.

## What the server logs

`passreachd` prints the start-up lines above, one line per request on standard
error (method, path without identifiers, status, duration and source address;
`--no-request-log` switches it off, see [options](#options)), a line when it
deletes old data and, on failure, a line starting with `passreachd:` or
`cannot store the state:`.
