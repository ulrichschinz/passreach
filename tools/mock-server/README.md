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

Invitations, latency, dropped connections, aborted bodies, forced errors
(signed or the unsigned 503), stale heads, clock (`advance`, `freeze`),
retention (`prune`), quota, backup/restore (server behind) and `reset`.

## What it does not simulate

- **Signatures** are never verified; an all-zero signature is the only one
  rejected (ADR 0503).
- **Rate limits are fault switches only**, except `POST /v1/pairing`
  (10 per device per hour). The limits of api.md §1.6 — 30/min
  unauthenticated, 10/min on `auth/*` with exponential lock-out up to
  15 minutes, 600/min authenticated — are not enforced. `RateLimited` is
  produced only on request (`/mock/faults/error?code=RateLimited`), so a
  client can test that it honours `Retry-After`, but **lock-out behaviour
  cannot be tested against the mock**.
- Persistence, standby role, TLS.

Where `api.md` is silent or ambiguous the mock picks one reading; ADR 0503
lists every such choice with the alternative, for F-02.
