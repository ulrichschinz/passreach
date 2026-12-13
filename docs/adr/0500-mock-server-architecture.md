# 0500 — Mock server: in-memory, axum on an own accept loop

- Status: accepted
- Date: 2026-12-12
- Work package: F-05

## Context
F-05 needs a server double that serves every endpoint of `spec/api.md` for the
contract tests and for client work (C-06, C-07, T-01a) long before `passreachd`
exists. It must be easy to start in-process per test, deterministic enough to
assert on, and able to misbehave on purpose (dropped connections, aborted bodies).

## Decision
- `tools/mock-server` is a library (`pr_mock_server`) plus a thin binary. Tests
  start `MockServer::start(Config)` on `127.0.0.1:0`; `just mock` runs the binary
  on `127.0.0.1:8787`. Dropping or `stop()` ends the accept loop and all
  connections.
- HTTP: axum (routing only, default features off) behind **our own accept loop**
  on hyper's HTTP/1 connection builder. The accept loop is where a fault switch
  can close a connection without any response, which axum's `serve` cannot do.
- State: one `Domain` value behind one `std::sync::Mutex`, never held across an
  `.await`. Every request is a short critical section, which makes the CAS of
  commits trivially linearizable. No persistence; a backup is a clone (ADR 0504).
- Endpoint logic lives in `domain.rs` without HTTP types; `server.rs` maps routes,
  queries and path ids onto it. The same split is a candidate shape for S-xx.
- Randomness (tokens, nonces, pepper): SHA-512 in counter mode over a seed from
  the standard library's per-process random hash keys and the clock, or a fixed
  seed. Not a CSPRNG for production secrets; acceptable for a test double and
  avoids a `getrandom`/`rand` dependency. The server only stores `H(token)` and
  `HMAC(pepper, k_auth)` anyway, as `passreachd` will.
- A clock offset (`/mock/clock`) replaces the wall clock for expiry tests;
  the clock can also be frozen so that lifetimes are exact to the second.

## Consequences
The mock is fast (the whole contract suite runs in a few seconds) and shares
nothing with the real server's storage design. It is single-node: no standby
role, health is always `ok`/`primary`. Its tokens are predictable to anyone who
knows the seed; it must never be exposed beyond a developer machine or CI.
