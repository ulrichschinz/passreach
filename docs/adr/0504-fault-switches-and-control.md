# 0504 — Fault switches, control endpoints and the server-behind simulation

- Status: accepted
- Date: 2026-12-12
- Work package: F-05

## Context
C-06 must be tested against every failure the network and the server can
produce: latency, dropped connections, aborted bodies, forced `HeadMoved`,
`SnapshotRequired`, `RateLimited`, `503`, a stale head and a server that is
behind after a restore. Tests in-process and tests against a running `just mock`
should use the same switches.

## Decision
- Switches live in `Faults` and are set through `/mock/*` (POST, query
  parameters, CBOR `{}` or `{1: …}` answers) or the Rust API of `MockServer`.
  `/mock/*` exists only when `Config.admin` is on (default; `--no-admin` turns
  it off) and is never subject to faults.
  - `faults/latency?ms=` — delay before every request.
  - `faults/drop?count=` — the next n connections are closed without response.
  - `faults/abort?count=` — the next n responses are cut after half the body.
  - `faults/error?code=&count=&path=&method=&unsigned=1&retry_after=` — forced
    error of any code of `errors.md`, optionally path prefix and method;
    `Retry-After` defaults to 1 for `RateLimited`/`Unavailable`; `unsigned=1`
    sends it without signature (the unsigned 503 of api.md §1.3).
  - `faults/stale-head?vault=&counter=` — `GET /v1/account` and
    `GET …/commits` show the vault at an older counter (snapshots are not
    affected); without `counter` it is cleared. Pushes still CAS against the
    real head.
  - `faults/clear`; `clock?advance=`; `prune?vault=&before=` (retention: drops
    commits below `before` and records nothing still needs → `SnapshotRequired`,
    `Gone`); `quota?account=&limit=`; `invites[?token=]`; `reset`.
  - `backup` / `restore?id=` — a backup is a full copy of the state; restoring
    it makes the server **behind** its clients, exactly like a restore from an
    old backup (chain, envelopes, verifiers, vaults, sessions). This is the
    server-behind and rollback switch; the random generator is not rolled back.
- `reset` empties a shared mock so that `just contract <url>` can run every test
  against a fresh server (serially).

## Consequences
Rolling back a single vault to an arbitrary counter without a backup is not
offered; tests take a backup at the point they want to return to. The control
surface is HTTP without authentication: the mock must stay on loopback.
