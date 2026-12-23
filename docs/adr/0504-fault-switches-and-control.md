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
  - `faults/clear`; `clock?advance=&freeze=0|1` (freeze stops the clock so
    that lifetimes can be tested to the second); `prune?vault=&before=` (retention: drops
    commits below `before` and records nothing still needs → `SnapshotRequired`,
    `Gone`); `quota?account=&limit=`; `invites[?token=]`; `reset`;
    `config?page=&chunk=&commit_bytes=&commit_records=&chain_entries=&…&ping_ms=`
    (limits and ping interval of a running mock, until `reset`).
  - `backup` / `restore?id=&phase=0|1` — a backup is a full copy of the state; restoring
    it makes the server **behind** its clients, exactly like a restore from an
    old backup (chain, envelopes, verifiers, vaults, sessions). This is the
    server-behind and rollback switch; the random generator is not rolled back.
    With `phase=1` every account is in the restore phase afterwards, as after
    `passreachd restore` (ADR 0765).
- `reset` empties a shared mock so that `just contract <url>` can run every test
  against a fresh server (serially).
- **The mock stays local.** It has no authentication worth the name and its
  control surface rewrites state, so:
  - `MockServer::start` refuses a non-loopback `listen` unless
    `Config.allow_non_loopback` is set; the binary refuses `--listen` beyond
    loopback unless `--i-know-this-is-a-mock` is given, and then prints a
    `WARNING: this is a MOCK server listening beyond loopback …` banner on
    stderr and stdout.
  - Every `/mock/*` request needs a loopback `Host` (`127.0.0.1`, `localhost`
    or `[::1]`, any port), otherwise `421` with `ErrorBody` code
    `MisdirectedRequest`. This also defeats DNS rebinding: a page that
    rebinds its own name to 127.0.0.1 still sends its own name as `Host`.
    For an absolute-form target (`POST http://host/mock/...`) the target's
    authority replaces `Host` (RFC 9112 §3.2.2) and is judged the same way;
    the API answers absolute-form too and signs over the target exactly as
    sent (critic round 2 of F-05, m6). A `/mock/*` request with more than
    one `Host` field is `400 BadRequest` before any other check (RFC 9112
    §3.2), so the guard never judges just one of them (critic round 3 of
    F-05, m-B; a browser never sends two, so this is strictness, not a
    rebinding defence).
  - Every `/mock/*` request needs the header `PassReach-Mock-Control: 1`,
    otherwise `403 Forbidden`. It is not a CORS-safelisted header, so a
    browser sends it cross-origin only after a preflight, and the mock
    answers no preflight (`OPTIONS` is not routed) and sends no
    `Access-Control-*` header anywhere.
  - Contract tests: `control::control_needs_the_control_header`,
    `control::control_needs_a_loopback_host`, `control::control_grants_no_cors`,
    `control::control_judges_the_authority_of_an_absolute_form_target`,
    `control::control_refuses_more_than_one_host`;
    unit tests `server::tests::non_loopback_listen_is_refused_unless_allowed`,
    `server::tests::loopback_hosts`,
    `server::tests::control_guard_refuses_two_host_fields` and the binary's
    `non_loopback_listen_needs_the_explicit_flag`.

## Consequences
Rolling back a single vault to an arbitrary counter without a backup is not
offered; tests take a backup at the point they want to return to. The control
surface is HTTP without authentication; the guards above keep it to local
tools, but any process that can reach the loopback interface can still use
it. The API endpoints are not restricted by `Host`, so a client under test
may use any name for the mock.

## Amendment 2026-12-13 — SCR-03

New switches and control parameters:
- `faults/auth-gap?ms=` — delay between the authentication of a Token or
  Enroll request (api.md §1.7 step 4) and the rest of its handling, so that
  two requests both pass step 4 before either is applied: the race of an
  Enroll append that ends in `ChainConflict` (api.md §1.9). `0` clears it.
- `prune?vault=&before=&records=1` — `records=1` also drops every record that
  is no longer current, as at the end of the 90-day record retention, without
  dropping commits; a commits page that must carry such a record is
  `SnapshotRequired`, a base fetch `Gone`.
- `invites?token=&ttl=` — an invitation valid for `ttl` seconds of mock time.
- `rate-limits?on=&source=&pair=&lockout=&device=&failures=&pairs=&budget=&xff=`
  — switches the limits of api.md §1.6 and the signing budget of §1.3 on or
  off, sets their values and clears the limiter state; `reset` returns to the
  start configuration (`Config::rate_limits`, binary `--rate-limits`).
  `xff=1` takes the source from `X-Forwarded-For`, a test aid standing in for
  `trusted_proxy` so that one test can act from several sources. Above the
  budget the mock closes the connection of a failing Token or Enroll request
  without an answer.

## Amendment 2026-12-14 — SCR-08
`config?…&vault_items=` sets the item limit per vault (api.md §1.5, default
100 000). It is not a `ServerLimits` key, so `GET /v1/server` does not show
it; the contract harness passes it with the other limits of a test's
`Config` (ADR 0503, SCR-08 amendment item 4).
