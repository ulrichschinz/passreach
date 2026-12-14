<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: MPL-2.0
-->

# pr-mock-server

In-memory mock of the PassReach HTTP API v1 (`spec/api.md`) for the contract
tests (`tests/api-contract`) and for client work before `passreachd` exists
(work package F-05). **It is a test double, not a server:** it verifies no
signature, signs its responses with a labelled fake signer, and its tokens are
predictable. Decisions: ADRs 0500–0507.

## Run

```sh
just mock                      # 127.0.0.1:8787 until Ctrl-C
just mock --page-size 5        # small pages, cheap paging tests
just mock --no-admin           # without the /mock/* control endpoints
just contract http://127.0.0.1:8787   # the contract suite against it
```

The mock listens on loopback only. `--listen` with any other address is
refused unless `--i-know-this-is-a-mock` is given; then it prints a MOCK
warning. Never expose it to a network you do not control.

## Control endpoints (`/mock/*`, ADR 0504)

`POST` with query parameters, from a local tool only: the `Host` header must be
`127.0.0.1`, `localhost` or `[::1]` (otherwise `421`) and the request must carry
`PassReach-Mock-Control: 1` (otherwise `403`). The mock sends no CORS headers,
so web pages cannot use these endpoints.

```sh
curl -X POST -H 'PassReach-Mock-Control: 1' 'http://127.0.0.1:8787/mock/invites'
curl -X POST -H 'PassReach-Mock-Control: 1' 'http://127.0.0.1:8787/mock/faults/error?code=HeadMoved&count=1'
```

Invitations (with `ttl`), latency, dropped connections, aborted bodies,
forced errors (signed or the unsigned 503), stale heads, a gap between
authentication and handling (`auth-gap`, for the enroll race), clock
(`advance`, `freeze`), retention (`prune`, with `records=1` for the record
retention), quota, rate limits (`rate-limits`), backup/restore (server
behind) and `reset`.

## Rate limits

Off by default, because the mock also serves tests that send many requests
from one address. `just mock --rate-limits` (or `/mock/rate-limits?on=1`)
enforces api.md §1.6 with its defaults on the mock clock: 30/min per source
for unauthenticated endpoints, 10/min per (device or account, source) on
`auth/*` and restore with a growing lock-out up to 15 minutes and a bounded
table, the failure bucket for failing tokens, 600/min per device; plus an
optional signing budget (api.md §1.3). `POST /v1/pairing` (10 per device and
hour) is limited in any case.

## What it does not simulate

- **Signatures** are never verified; an all-zero signature is the only one
  rejected (ADR 0503).
- Persistence, standby role, TLS.

The mock follows `spec/api.md` as settled by SCR-03 and SCR-08 (the
pairing decision `PUT /v1/pairing/{id}/confirm`, exactly one `Host` field on
`/v1/*`, the `sealed-rekey-grant` bound, 100 000 items per vault; the item
limit can be lowered with `/mock/config?vault_items=`). ADR 0503 lists the
questions the mock raised, what SCR-03 and SCR-08 decided, and what is still
open.
