# 0760 — One fuzz runner, known findings, and the server in process

- Status: accepted
- Date: 2026-12-22
- Work package: SEC-01

## Context
Four crates had fuzz targets, each with its own script; `just fuzz-long` ran
two of them. Not covered were the importers, the URL and Public Suffix List
code, the `otpauth:` parser, the store and what the client reads back from
it, and the server's endpoints.

## Decision
1. `tools/fuzz/targets.toml` names every target of every crate, and
   `tools/fuzz/fuzz.py` builds them, runs them in parallel (`--jobs`), and
   writes a report. A target on disk that the table does not name fails the
   run. Logs, findings and work corpora are in `target/fuzz/`; the committed
   corpora are only read, and rewritten by `fuzz.py minimise`.
   `just fuzz-long` runs everything, `just fuzz-short` (CI) everything but
   the pr-crypto targets, which have their own CI job.
2. A finding that is a product bug outside the work at hand does not weaken
   the oracle. The target asks `known("bug-id")` at the failing check, and
   the input is committed under `crates/<crate>/fuzz/known/<target>/<bug-id>`.
   `fuzz.py known` (part of `fuzz-short`) fails as soon as such an input no
   longer fails with `PR_FUZZ_STRICT=1`: whoever fixes the bug removes the
   exemption with it. The first five (importers, matching, one-time codes)
   are fixed, and there is no exemption at the moment.
3. The server targets call the real request pipeline without a socket.
   pr-mock-server, which passreachd is built on, has the type `InProcess`
   for this behind the feature `in-process`; no shipped crate enables it.
   Its clock is stopped and its generator seeded, so that an input always
   does the same. passreachd's own signature checks are used, except where
   the input turns them off to reach the rules behind them.
4. The client and server targets start from a recorded account
   (`fixture/client.bin`, `fixture/server.bin`), made by the real client with
   the `fixture` binary of each crate. Its keys belong to an account that
   exists nowhere. After a format change the fixtures are recorded again:
   an empty file in place of the fixture is enough to build the binary.
5. The new fuzz workspaces have no cargo-vet store of their own. Their
   lockfiles may only name packages, with version and checksum, that one of
   the three vetted lockfiles has; `fuzz.py check` (part of `just vet`)
   enforces it.
6. The server fixture holds two accounts, among their tokens those of a
   revoked device, an expired session and two enroll tokens. The oracle
   (`crates/pr-server/fuzz/src/oracle.rs`) works out from the state before a
   request whether its token or login may succeed and which account it may
   touch, and compares the states before and after. It does not call the
   server's own checks.
7. `tools/fuzz/plants.toml` lists bugs in product code that a target must
   find: a login without a valid secret, access to another account, a dropped
   outbox and so on. `just fuzz-plants` makes them one by one in a copy of the
   tree and fails if one goes unnoticed. It is run by hand after a change to
   an oracle, a fixture or a corpus, not in CI. `fuzz.py check` fails when
   the code a plant replaces has moved; then the plant is adapted.
   Hand-made inputs named `keep-*` survive `fuzz.py minimise`.
8. A committed corpus is one archive per target, `corpus/<target>.tar.xz`,
   instead of thousands of files. `minimise` keeps a smallest set of inputs
   that covers the same edges (a set cover merge) and packs it; the same
   inputs always give the same archive. `fuzz.py unpack` and `pack` turn an
   archive into files and back, `cat` prints its inputs for the tests that
   read a corpus. All archives together stay below 1 MB.

## Not covered
- HTTP/1 parsing, TLS and the accept loop: hyper's and rustls' own fuzzing.
- The IndexedDB store; the targets use the SQLite and the memory store.
- The bodies of event streams.
- Forged logins over a self-chosen signature: the harness holds no private
  key, so with signature checks on, a success is always a finding, but an
  honest device or identity login is only exercised with the checks off.
- Argon2id exports of Bitwarden with other valid parameters than two passes,
  16 MiB and one or two lanes: each run would take too long. The bounds
  themselves are checked.

## Consequences
- The CI fuzz job runs 26 targets for five minutes each and takes about an
  hour on a hosted runner; its limit is now two hours.
- SQLite is built with `-O1` for the fuzz targets: with `-O3` and the address
  sanitizer GCC needs many minutes for it.
