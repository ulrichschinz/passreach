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
  `mock-signature`), `Config` (the test's own mock configuration applies).
  `require!` skips a test with a printed reason when a capability is missing.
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
- Against `passreachd` today every test that creates data is skipped
  (`PlaceholderSigs` missing, invitations not creatable over HTTP). When
  pr-crypto exists, the fixtures get a real signer and an invitation hook
  (environment variable or admin command) and those tests run there too.

## Consequences
A green run against the mock says little about `passreachd` until the signer
hook exists; the report says so. The vector-replay tests depend on the sample
chain of `gen_vectors.py` staying internally consistent.
