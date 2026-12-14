# 0506 — Contract tests that run against the mock now and passreachd later

- Status: accepted
- Date: 2026-12-12
- Work package: F-05

## Context
The same suite in `tests/api-contract/` must later run against `passreachd`. The
real server will verify signatures and will not offer fault switches, a clock or
invitations over HTTP; the mock offers all of them.

## Decision
- One test binary (`tests/contract/`), workspace member `pr-api-contract`, run
  by `just test` (and so by `just ci` and the Rust CI job) and alone by
  `just contract [url]`.
- **Target:** without `PASSREACH_CONTRACT_URL`, every test starts its own
  in-process mock (parallel, isolated). With it, the suite talks to that server;
  `just contract <url>` runs serially and a mock is reset before each test.
- **Capabilities** are detected, not configured: `Control` (`/mock/*` answers),
  `PlaceholderSigs` and `MockSignature` (`GET /v1/server` lists `mock`,
  `mock-signature`), `Config` (the test's own mock configuration applies: an
  in-process mock, or a shared mock whose limits and ping interval the harness
  sets through `/mock/config`, so that `just contract <url>` against
  `just mock` runs every test).
  `require!` skips a test with a printed reason when a capability is missing.
- **Skips are visible and fatal.** A skipped test is not a passed test: the
  skip panics, so the test fails, unless `PASSREACH_CONTRACT_ALLOW_SKIP` is set
  (to anything but empty or `0`). Each skip also writes a marker into
  `PASSREACH_CONTRACT_SKIP_DIR`; `just contract [url]` (`tools/ci/contract.sh`)
  ends every run with `contract: N of M tests skipped` and lists them. Without
  the variable a run against a server that cannot do what the suite needs is
  therefore red; with it the run is green but still says how much it skipped.
  (Round 1 of the critique found `just contract <url>` against a `--no-admin`
  mock reporting 82 passed while 67 had skipped.)
- **Self-check:** `just contract-selfcheck` (`tools/ci/check-contract-skips.sh`,
  part of `just ci` and the Rust CI job) starts `pr-mock-server --no-admin` and
  asserts that `just contract <url>` against it fails with N > 0 skips, and
  passes only with `PASSREACH_CONTRACT_ALLOW_SKIP=1`, reporting the same N.
- **Client:** hyper's client; every response is checked: status, closed schema
  of the expected structure, `ErrorBody` and its status, `Retry-After`, and the
  signature (mock signer when `MockSignature`, otherwise presence and length
  only — a real verifier plugs in with S-01). The unsigned-503 rule is part of
  the client.
- **Bodies:** spec vectors wherever they fit. The sample account of
  `gen_vectors.py` is replayed through the API (account creation, device add,
  restore uploads, enrolment), so responses are compared byte for byte with
  `CreateAccountResponse`, `ChainAppendResponse`, `BootstrapResponse`,
  `ChainListResponse/full-chain`, `CommitsResponse`, `SnapshotResponse`,
  `PairingStatusResponse`, `RecordResponse`, `GrantsResponse`,
  `CommitPushResponse`, `HealthResponse`. Where a vector cannot serve (fresh
  ids, many commits, current vault heads for rekey and revoke), `fixtures.rs`
  builds structures with correct sizes, hashes and links and placeholder
  signatures.
- Against `passreachd` today every test that creates data would skip, so a
  run against it is red unless skips are allowed explicitly
  (`PlaceholderSigs` missing, invitations not creatable over HTTP). When
  pr-crypto exists, the fixtures get a real signer and an invitation hook
  (environment variable or admin command) and those tests run there too.

## Consequences
A green run against the mock says little about `passreachd` until the signer
hook exists; the report says so, and a run against `passreachd` cannot look
green by accident: it fails, or with `PASSREACH_CONTRACT_ALLOW_SKIP=1` it
prints how many tests it skipped. The vector-replay tests depend on the sample
chain of `gen_vectors.py` staying internally consistent.

## Amendment 2026-12-13 — SCR-03

- `Client::send_unchecked` returns a response without checking its
  signature, for the unsigned answers of api.md §1.7 (the test asserts
  `unsigned`); `raw_exchange` talks HTTP/1.1 over a plain TCP connection for
  requests a normal client cannot send (a `Content-Length` above the
  ceiling without a body).
- Every rule-stage invalid vector of a request structure is replayed against
  its endpoint and must be `BadRequest` (`vectors::rule_stage_request_vectors_are_bad_requests`),
  next to the existing replay of encoding and schema vectors.
- Rate-limit tests switch the limits on through `/mock/rate-limits` and
  freeze the clock, so they need `Cap::Control`.

## Amendment 2026-12-14 — SCR-08
`tests/contract/host.rs` uses `raw_exchange` for requests a normal client
cannot send (no `Host` field, two of them, HTTP/1.0) and verifies the mock
signature of each answer over the target as sent. The harness passes
`Limits::vault_items` to a shared mock through `/mock/config`.
