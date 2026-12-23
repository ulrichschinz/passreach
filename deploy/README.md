<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

# Deployment: Linux home server with systemd and Tailscale

| File | What |
|---|---|
| `install.sh` | Installs `passreachd` (and `passreach-admin` if built): user `passreach`, `/etc/passreach/{seed-key,backup.key}` (root 0600, created once), units, backup timer; starts the service on `127.0.0.1:8787`. Idempotent. `--dry-run` prints the steps. |
| `systemd/passreachd.service` | Sandboxed service, loopback only, behind `tailscale serve` (`--trusted-proxy`), memory and connection bounds, seed key as `LoadCredential=passreachd-seed-key`. |
| `systemd/passreachd-backup.{service,timer}` | Daily encrypted backup to `/var/backups/passreach`, 30 days kept. |
| `passreach-admin-svc` | `passreach-admin` as user `passreach` with the seed key as credential (`systemd-run`). |
| `tailscale/` | `tailscale serve` setup (CLI and `serve.json`). Not applied by `install.sh`. |
| `test-user-unit.sh` | Runs the units as transient **user** units (no root, no system changes) and checks start, wrapped seed, restart, fail-closed without the key, backup. `just deploy-test`. |
| `docker/` | Alternative: Docker Compose with its own Tailscale node (`passreach.<tailnet>.ts.net`), installed by one script (`docker/install.sh`), helper `passreach-docker`, backup timer. See [docker/README.md](docker/README.md). |

```sh
cargo build --release --locked -p pr-server -p pr-admin
sudo deploy/install.sh
```

Full guide: [handbook chapter 3](../docs/handbook/en/03-server.md#running-as-a-service).
