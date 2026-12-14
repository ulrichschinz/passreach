# 3. Running the server

`passreachd` is the PassReach server. It stores the encrypted vaults and the
signed account logs of every account on it, signs each of its responses, and
hands out invitations. It never sees a key that opens a vault.

> **Alpha limits.** The alpha server listens on loopback only (no TLS), keeps
> its signing key unencrypted on disk, and has had no security review. Run
> it only on your own machine with test data.

## Starting the server

```sh
passreachd --data ~/passreach-test/server --new-invite
```

Output of a first start (identifiers shortened):

```
passreachd 0.0.0
data       /path/to/passreach-test/server
base URL   http://127.0.0.1:8787
server_id  983b8f41…98a63ff
invite     a37edb42…da64573
link       passreach:invite?u=http%3A%2F%2F127.0.0.1%3A8787&f=TA5Y6QON…MKMP7Q&t=UN7NWQTQ…DNGIVZQ
Ctrl-C stops the server.
```

| Line | Meaning |
|---|---|
| `data` | the data directory in use |
| `base URL` | the address clients connect to |
| `server_id` | the server's identity: the hash of its public signing key, in hex. It stays the same as long as the data directory is kept. |
| `invite` | the invitation token (only with `--new-invite`) |
| `link` | the invitation link to give to the person who creates an account (only with `--new-invite`) |

The server runs in the foreground. **Ctrl-C** stops it (exit status 0).

## Options

`passreachd` has no configuration file in the alpha; everything is set on the
command line.

| Option | Default | Meaning |
|---|---|---|
| `--data DIR` | (required) | Data directory. Created if missing (mode 0700). |
| `--port N` | `8787` | TCP port on 127.0.0.1. |
| `--listen ADDR` | `127.0.0.1:8787` | Address and port, for example `127.0.0.1:9000` or `[::1]:8787`. **Must be a loopback address** in the alpha; anything else is refused. |
| `--new-invite` | off | Create one new invitation at start and print its link. |
| `--no-rate-limits` | off | Switch the rate limits off. For local testing only; see [rate limits](#rate-limits). |
| `--test-control` | off | **Never use this.** It opens unauthenticated control endpoints and accepts fake client signatures. It exists for the contract tests only. |
| `-h`, `--help` | | Print the usage line and exit with status 2. |

`--port` and `--listen` both set the port; the one given last wins.

Subcommands for backups (see [Backups](#backups)):

```
passreachd backup-key --out KEYFILE
passreachd backup --data DIR --key KEYFILE --out FILE
passreachd restore --from FILE --key KEYFILE --data DIR
```

Example of a refused address:

```
$ passreachd --data ~/passreach-test/server --listen 0.0.0.0:8787
--listen 0.0.0.0:8787: the alpha listens on loopback only (no TLS, client signatures not yet verified)
```

The message text says "client signatures not yet verified"; that part is
outdated: the alpha server does verify client signatures (unless
`--test-control` is given). The missing TLS is the reason that still holds.

### Exit status

| Status | When |
|---|---|
| 0 | stopped with Ctrl-C |
| 1 | the server could not start or failed while running, for example `passreachd: cannot start: Address already in use (os error 48)` |
| 2 | a command-line error, including `--help` |

## The data directory

```
<data>/
  passreachd.sqlite3        the database (mode 0600)
  passreachd.sqlite3-wal    SQLite write-ahead log
  passreachd.sqlite3-shm    SQLite shared memory
```

The database holds:

- the server's **signing key** (a hybrid ML-DSA-87 + ECDSA P-384 key),
  created on the first start. **Alpha:** it is stored unencrypted, protected
  only by the file permissions. Whoever copies this file can impersonate your
  server.
- the server state: accounts, their signed account chains, the encrypted
  vault records, devices, sessions and invitations. After every request that
  changes something, the whole state is written as one snapshot.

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
- Invitations created by `passreachd --new-invite` do **not expire**.
  Unused invitations survive restarts.
- The link has the form
  `passreach:invite?u=<server address>&f=<server fingerprint>&t=<token>`.
  The `f` part is the server fingerprint the client shows and asks you to
  confirm.

Give the invitation link only to the person it is for, over a channel you
trust. To let them check the fingerprint independently, tell them the `f`
value through a second channel (for example in person); the client shows the
same value during `init`.

A command to manage invitations (`passreach-admin invite`) is planned; the
`passreach-admin` binary of the alpha only prints its version.

## Ports and network

- The alpha binds only to a loopback address, by default `127.0.0.1:8787`.
- `passreachd` itself has no TLS. To reach it from other devices, put
  `tailscale serve` in front of it (HTTPS by Tailscale, tailnet only; see
  [Running as a service](#running-as-a-service)). The hybrid TLS of the
  design is still planned (see the [roadmap](../../../ROADMAP.md)).
- Because the extension only talks plain HTTP to `localhost`/`127.0.0.1`, the
  browser, the CLI and the server must run on the same machine in the alpha.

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

**Why `--no-rate-limits` in the alpha.** The alpha CLI does not keep a
session between commands: every command such as `ls` or `sync` signs in
again. With the default limits the server locks you out after a few commands.
In a test run, the fifth one-shot command within a minute already failed:

```
$ passreach sync
Master password:
error: The server reported an error. [Server]
```

With `PASSREACH_DEBUG=1` the real cause is shown: `Server { code: "RateLimited" }`.
Either start the server with `--no-rate-limits`, or use `passreach shell`,
which signs in once. Switch the limits off only for a server on your own
machine with test data. Keeping CLI sessions so that the limits can stay on is
planned.

## Running as a service

`deploy/systemd/` holds a hardened unit for a Linux home server
(`passreachd.service`, sandboxed after the deployment hardening in
[`docs/04`](../../04-systemarchitektur.md) §9.5) and a daily backup job
(`passreachd-backup.service` + `.timer`). `passreachd` stays on loopback;
[Tailscale](https://tailscale.com/kb/1312/serve) puts HTTPS in front of it,
so only devices in your tailnet reach it. These files were written for this
release but not yet run on a real system: check `systemctl status` and the
journal after installing.

1. Build on the server (`cargo build --release -p pr-server`) and install:

   ```sh
   sudo install -m 0755 target/release/passreachd /usr/local/bin/
   sudo useradd --system --home-dir /var/lib/passreach --shell /usr/sbin/nologin passreach
   sudo install -d -m 0700 -o passreach -g passreach /var/backups/passreach
   sudo install -m 0644 deploy/systemd/passreachd*.service deploy/systemd/passreachd-backup.timer /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now passreachd.service
   ```

   The data directory is `/var/lib/passreach/data`. Rate limits are on (the
   unit has no `--no-rate-limits`); the alpha CLI logs in per command, so
   expect `RateLimited` if you run many CLI commands within a minute.

2. Make an invitation: stop the service, run once as the service user with
   `--new-invite`, then start the service again:

   ```sh
   sudo systemctl stop passreachd
   sudo -u passreach /usr/local/bin/passreachd --data /var/lib/passreach/data --new-invite   # Ctrl-C after the link
   sudo systemctl start passreachd
   ```

3. Publish it in your tailnet only (this does not open it to the internet;
   do **not** use `tailscale funnel`):

   ```sh
   sudo tailscale serve --bg --https=443 http://127.0.0.1:8787
   tailscale serve status
   ```

   Clients then use `https://<machine>.<tailnet>.ts.net` as server address.
   The invitation link printed in step 2 names `http://127.0.0.1:8787`;
   replace its `u=` part with the tailnet address (URL-encoded). Whether
   every alpha client accepts the HTTPS address was not tested in this
   release.

Firewall: nothing needs to be open on the LAN; `passreachd` listens on
127.0.0.1 only and the unit denies all other IP traffic.

## Backups

`passreachd` makes encrypted backups while it runs (ADR 0688).

1. Once, create a backup key and keep a copy **off the machine** (password
   manager of last resort, paper, a USB stick in a drawer). Without the key
   no backup opens; with it, anyone holding a backup file has the server's
   data (vault contents stay end-to-end encrypted, but the server signing
   key is in it).

   ```sh
   sudo install -d -m 0700 /etc/passreach
   sudo passreachd backup-key --out /etc/passreach/backup.key
   ```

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

3. Restore into an **empty** data directory (it refuses to overwrite an
   existing database), then start the server on it:

   ```sh
   sudo systemctl stop passreachd
   sudo mv /var/lib/passreach/data /var/lib/passreach/data.old
   sudo passreachd restore --from /var/backups/passreach/<file>.prbak \
       --key /etc/passreach/backup.key --data /var/lib/passreach/data
   sudo chown -R passreach:passreach /var/lib/passreach/data
   sudo systemctl start passreachd
   ```

   `restore` checks the key, the file, the database and that the server key
   matches the `server_id` in the file; it prints that `server_id`. Clients
   pinned to this server accept it because the identity is the same.

Test a restore now and then on another machine (or another directory and
port): a backup you never restored is a hope, not a backup.

**What a restore means for clients.** A restored backup is an older state.
The design lets devices notice that the server is "behind" and send the
changes it is missing again (`diag-vault-behind` in the extension). Whether
the alpha clients handle every such case was not tested; with no local vault
copy, changes made after the backup that no device still holds are lost.

## Upgrading

1. Stop the server.
2. Back up the data directory (see above).
3. Build the new version (`git pull`, then
   `cargo build --release -p pr-server`).
4. Start the new binary with the same `--data` directory.

The alpha makes **no compatibility promise** for its data format: a later
version may not read an alpha data directory. Do not keep anything in an
alpha server that you cannot recreate.

## What the server logs

`passreachd` prints only the start-up lines above and, on failure, a line
starting with `passreachd:` on standard error (for example
`passreachd: cannot persist state: …`). It does not log requests. Structured
logs are planned.
