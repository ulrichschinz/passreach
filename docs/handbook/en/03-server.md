# 3. Running the server

`passreachd` is the PassReach server. It stores the encrypted vaults and the
signed account logs of every account on it, signs each of its responses, and
hands out invitations. It never sees a key that opens a vault.

> **Alpha limits.** The alpha server listens on loopback only (no TLS), keeps
> its signing key unencrypted on disk unless you give it a seed key (see
> [the seed key](#the-seed-key)), and has had no security review. Run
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
| `--no-rate-limits` | off | Switch the rate limits off. Testing only, not recommended: `passreach unlock` makes it unnecessary; see [rate limits](#rate-limits). |
| `--seed-key FILE` | none | Key file that wraps the server's signing key in the database; see [the seed key](#the-seed-key). Also read from the systemd credential `passreachd-seed-key`. |
| `--test-control` | off | **Never use this.** It opens unauthenticated control endpoints and accepts fake client signatures. It exists for the contract tests only. |
| `-h`, `--help` | | Print the usage line and exit with status 2. |

`--port` and `--listen` both set the port; the one given last wins.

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
  created on the first start. With a [seed key](#the-seed-key) it is stored
  encrypted; without one it is stored unencrypted, protected only by the file
  permissions, and whoever copies this file can impersonate your server.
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
- There is no TLS. The design puts TLS 1.3 with hybrid key exchange in front
  of the server and reaches it through a private network such as Tailscale
  (planned, work package O-01; see the [roadmap](../../../ROADMAP.md)).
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

PassReach does not ship a service definition yet. A systemd unit with a
sandbox profile, a guide for `tailscale serve`, and backup scripts are
**planned** (work package O-01 in [`docs/05-implementierungsplan.md`](../../05-implementierungsplan.md),
German; see the [roadmap](../../../ROADMAP.md)). The `deploy/` directory is
still empty.

Until then, run `passreachd` in a terminal or under a terminal multiplexer
while you test. If you write your own unit, keep in mind that the alpha
listens on loopback only and must not be exposed to a network.

## Backups

The whole server state is in the data directory. To back it up:

1. Stop the server (Ctrl-C), so that the database and its write-ahead log are
   consistent.
2. Copy the complete data directory, including the `-wal` and `-shm` files
   if present:

   ```sh
   cp -a ~/passreach-test/server ~/passreach-test/server-backup-2026-12-14
   ```

3. Start the server again.

To restore, stop the server, replace the data directory with the copy and
start it again.

Keep backups as safe as the data directory itself: without a seed key they
contain the server's unencrypted signing key. With a seed key, back the key
file up separately from the data directory.

**What a restore means for clients.** A restored backup is an older state.
The design lets devices notice that the server is "behind" and send the
changes it is missing again (`diag-vault-behind` in the extension). Whether
the alpha clients handle every such case was not tested; with no local vault
copy, changes made after the backup that no device still holds are lost.
Automated backups (Litestream template, scripts) are planned.

## Upgrading

1. Stop the server.
2. Back up the data directory (see above).
3. Build the new version (`git pull`, then
   `cargo build --release -p pr-server`).
4. Start the new binary with the same `--data` directory.

The database carries a schema version. On start the server upgrades an
older database in place, in one transaction: if the upgrade fails, the file
stays at its old version and the server does not start. A database from a
**newer** version, or a file that is not a `passreachd` database, is refused
and left unchanged; downgrading means restoring the backup from step 2.
Every change to a stored format ships with a tested migration (ADR 0699),
starting with databases of the alpha. Keep the backup anyway until the new
version has run for a while.

## What the server logs

`passreachd` prints only the start-up lines above and, on failure, a line
starting with `passreachd:` on standard error (for example
`passreachd: cannot persist state: …`). It does not log requests. Structured
logs are planned.
