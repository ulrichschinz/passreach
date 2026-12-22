<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

# Tailscale in front of passreachd

`passreachd` listens on `127.0.0.1:8787` only and has no TLS in the alpha.
[`tailscale serve`](https://tailscale.com/kb/1312/serve) terminates HTTPS
with the machine's tailnet certificate and proxies to that port, so only
devices in your tailnet reach the server. `deploy/install.sh` does **not**
touch Tailscale; you run one of the two variants below yourself.

**Never use `tailscale funnel`**: it publishes the port to the internet.

## Variant A: command line (tailscaled on the host)

Requires HTTPS certificates enabled for the tailnet (admin console, DNS,
"HTTPS Certificates") and MagicDNS.

```sh
sudo tailscale serve --bg --https=443 http://127.0.0.1:8787
tailscale serve status        # shows https://<machine>.<tailnet>.ts.net -> 127.0.0.1:8787
```

The setting persists across reboots. Undo with
`sudo tailscale serve --https=443 off`. If 443 is taken on that machine by
another serve entry, use another port (`--https=8443`) and add it to the
server URL.

## Variant B: declarative config (tailscale container, `TS_SERVE_CONFIG`)

`serve.json` in this directory is the same setting as a serve config file.
`${TS_CERT_DOMAIN}` is filled in by the official tailscale container image.
The container must share the network namespace with the host (or with the
passreachd container) so that `127.0.0.1:8787` is passreachd.

## Server URL and invitations

Clients use `https://<machine>.<tailnet>.ts.net` as server address. Create
invitations with that URL in the link:

```sh
sudo systemctl stop passreachd
sudo passreach-admin-svc invite create --url https://<machine>.<tailnet>.ts.net
sudo systemctl start passreachd
```

## Known limits (alpha)

- All requests reach `passreachd` from `127.0.0.1` (tailscaled is the
  proxy). The unit starts it with `--trusted-proxy`, so the per-source rate
  limits (`spec/api.md` §1.6) use the address `tailscale serve` puts into
  `X-Forwarded-For`. Other programs on the server itself can reach the port
  and claim any address; sign-in stays limited per device and account.
- The unit's `IPAddressDeny=any` / `IPAddressAllow=localhost` keeps working
  with serve, because the proxy connects over loopback.
- Whether every alpha client (CLI, extension) accepts the HTTPS address end
  to end was not tested in this release; the extension's alpha build talks
  to `localhost` only.
