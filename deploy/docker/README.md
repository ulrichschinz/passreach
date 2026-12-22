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

## First start

1. In the Tailscale admin console: add `"tagOwners": {"tag:passreach": ["autogroup:admin"]}`
   to the policy, enable MagicDNS and HTTPS certificates, and generate an
   auth key (not reusable, not ephemeral, pre-approved, tag `tag:passreach`).
2. Build and prepare (creates the host paths and both keys once):

   ```sh
   deploy/docker/passreach-docker build
   sudo deploy/docker/passreach-docker init
   ```

3. Put the auth key into `/etc/passreach/ts-authkey` without it passing
   through a terminal log, e.g. from the clipboard:
   `wl-paste -n | sudo tee /etc/passreach/ts-authkey >/dev/null`.
4. Start and check:

   ```sh
   deploy/docker/passreach-docker up
   deploy/docker/passreach-docker status      # node, serve -> 127.0.0.1:8787
   deploy/docker/passreach-docker admin doctor
   ```

5. Empty the auth key (`sudo truncate -s 0 /etc/passreach/ts-authkey`).
   `TS_AUTH_ONCE` keeps the node logged in from its state directory.
6. Daily backup (host timer):

   ```sh
   sudo ln -sfn "$PWD/deploy/docker/passreach-docker" /usr/local/sbin/passreach-docker
   sudo install -m 0644 deploy/docker/systemd/passreach-docker-backup.* /etc/systemd/system/
   sudo systemctl daemon-reload && sudo systemctl enable --now passreach-docker-backup.timer
   ```

## Daily operation

| Task | Command |
|---|---|
| Invitation (one account) | `passreach-docker invite [--for NAME]`: stops `passreachd` for a moment, prints the link with the tailnet URL |
| Admin commands | `passreach-docker admin accounts list` (and every other `passreach-admin` command; data dir and seed key are filled in) |
| Logs | `passreach-docker logs -f` |
| Backup now | `sudo passreach-docker backup` |
| Update | `git pull`, `passreach-docker build`, `passreach-docker up` (recreates only what changed) |
| Stop | `passreach-docker down` (data and node state stay) |

Restore: stop the stack, then
`passreachd restore` as in [handbook chapter 3](../../docs/handbook/en/03-server.md),
run inside the image with the same mounts (`docker compose run --rm --no-deps
-v /srv/passreach/backups:/backups --entrypoint /usr/local/bin/passreachd
passreachd restore ...`). A restore rolls the server back.

## Host firewall

The tailscale container needs outgoing traffic (control plane, DERP, ACME
DNS-01). A host firewall with a `forward` policy of `drop` must accept
traffic from the Docker bridges (`docker0`, `br-*`) and the replies.

## Known limits

- All requests reach `passreachd` from 127.0.0.1, so the per-source rate
  limits count all tailnet clients together (as with `tailscale serve` on
  the host).
- The image is built locally; nothing is pushed to a registry.
