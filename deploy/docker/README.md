<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

# Deployment: Docker Compose with its own Tailscale node

An alternative to the systemd install (`deploy/install.sh`). Two containers:

| Container | What |
|---|---|
| `tailscale` | Official image, pinned by digest. Joins the tailnet as its own device `passreach` (tag `tag:passreach`) and runs `tailscale serve` from [`../tailscale/serve.json`](../tailscale/serve.json): HTTPS with the tailnet certificate for `https://passreach.<tailnet>.ts.net`, proxied to `127.0.0.1:8787`. Userspace networking, no capabilities. |
| `passreachd` | Built from this repository ([`Dockerfile`](Dockerfile)), runs as uid 10001, read-only root filesystem, no capabilities. Shares the network namespace of `tailscale`, so it keeps listening on loopback only (the server refuses anything else). |

A third service, `backup`, never runs on its own: `passreach-docker` starts it
for backups and admin commands. It has no network, and it is the only one that
gets the backup key.

No port is published on the host. Only devices in the tailnet reach the
server. Never enable `tailscale funnel`.

## Host layout

| Path | Owner, mode | What |
|---|---|---|
| `/srv/passreach/data` | 10001, 0700 | server data (SQLite) |
| `/srv/passreach/tailscale` | root, 0700 | tailscale node state (keep it, or the node must log in again) |
| `/srv/passreach/backups` | 10001, 0700 | encrypted daily backups, 30 days |
| `/etc/passreach/seed-key` | 10001, 0400 | wraps the server key; **copy off the machine** |
| `/etc/passreach/backup.key` | 10001, 0400 | opens the backups; **copy off the machine** |
| `/etc/passreach/ts-authkey` | root, 0600 | one-time auth key; empty after the first start |

## Install

You need Linux (x86_64 or arm64), Docker with the compose and buildx
plugins, about 6 GB of free disk space for the build, and a Tailscale
account.

1. Once, in the Tailscale admin console:
   - access controls: add `"tagOwners": {"tag:passreach": ["autogroup:admin"]}`
     to the policy;
   - DNS: enable MagicDNS and HTTPS certificates;
   - settings, keys: generate an auth key (not reusable, not ephemeral,
     pre-approved if you use device approval, tag `tag:passreach`).
2. On the server:

   ```sh
   git clone https://github.com/ulrichschinz/passreach.git
   cd passreach
   sudo deploy/docker/install.sh
   ```

[`install.sh`](install.sh) checks the machine, builds the image, creates the
host paths and both keys (once, never overwritten), asks for the auth key
without showing it, joins the tailnet, empties the key file, starts the
server, installs the nightly backup, runs `passreach-admin doctor` and prints
the first invitation. With that link, create your account
([handbook chapter 4](../../docs/handbook/en/04-first-account.md)).

| Option | What |
|---|---|
| `--check` | only check the requirements, change nothing |
| `--authkey-file FILE` | read the auth key from a file (for scripts) |
| `--for NAME` | whom the first invitation is for |
| `--no-invite` | no invitation |

If it stops, it says why; fix that and run it again. A second run changes
neither keys nor data nor the tailnet node, and it creates an invitation only
while the server has no account and no invitation.

Keep the checkout where it is: `/usr/local/sbin/passreach-docker` links to it
and the nightly backup runs it as root, so only trusted users may write to it.
Do not run `deploy/install.sh` (the variant without Docker) on the same
machine; both use `/etc/passreach`.

## Daily operation

| Task | Command |
|---|---|
| Invitation (one account) | `passreach-docker invite [--for NAME]`: stops `passreachd` for a moment, prints the link with the tailnet URL |
| Admin commands | `passreach-docker admin accounts list` (and every other `passreach-admin` command; data dir and seed key are filled in) |
| Logs | `passreach-docker logs -f` |
| Backup now | `sudo passreach-docker backup` |
| Update | `git pull`, then `sudo deploy/docker/install.sh` again, or `passreach-docker build` and `passreach-docker up` (recreates only what changed) |
| Stop | `passreach-docker down` (data and node state stay) |

Restore (into an empty data directory; the old one is kept beside it):

```sh
sudo passreach-docker down
sudo mv /srv/passreach/data /srv/passreach/data.old
sudo install -d -m 0700 -o 10001 -g 10001 /srv/passreach/data
sudo docker compose -f deploy/docker/compose.yaml run --rm --no-deps backup restore \
    --from /backups/<file>.prbak --key /run/secrets/backup-key \
    --seed-key /run/secrets/seed-key --data /data
sudo passreach-docker up
```

A restore rolls the server back. Each account then takes no new changes until all
of its devices have connected once; `passreach-docker admin accounts reopen all
--yes` ends that by hand if a device is lost. Read
[handbook chapter 3](../../docs/handbook/en/03-server.md#what-a-restore-means-for-clients)
before you start the server.

## Host firewall

The tailscale container needs outgoing traffic (control plane, DERP, ACME
DNS-01). A host firewall with a `forward` policy of `drop` must accept
traffic from the Docker bridges (`docker0`, `br-*`) and the replies.

## Known limits

- The image is built locally; nothing is pushed to a registry.
