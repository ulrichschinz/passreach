# 0750 — Crash tests of the client and the browser store

- Status: accepted
- Date: 2026-12-22
- Work package: C-07, E-03 (preparation for real passwords)

## Context
A browser ends an extension's background whenever it likes, and may itself
be killed. ADR 0643/0644 tested that one store commit is whole or absent.
Open was whether the client, which needs several commits and requests for
one change, keeps every change it has reported as saved, and whether it
opens again afterwards, also without the server. A review added the case
where the client does not die, but a single transaction fails.

## Decision
Four layers, each with the smallest harness that shows the fault:

1. `crates/pr-client/tests/real_crash.rs`: the client stops before every
   store commit and every request of a session, and in a second session
   each of them fails once while the client carries on. Then it opens
   offline and online and is compared with what had been reported; a second
   device must agree. Further tests hold back the write of a save, a push
   and a pull, lock and unlock during saves, and remove a stored page.
2. `crates/pr-store/browser`: a worker is terminated 40 times while it
   creates and writes the database (`PR_STORE_WORKER_KILL_ROUNDS`), next to
   the transaction aborts and browser kills that were there.
3. `apps/extension/tests/ext/crash.spec.ts`: the real extension, with the
   background stopped (10 rounds) and the browser killed (5 rounds) during
   saves.
4. Kills around the writes of the outbox and of a key rotation are tested
   with the outbox itself (ADR 0720 to 0722).

The faults these tests found are fixed by the new outbox (ADR 0720) and the
offline start (ADR 0726), not here.

## Consequences
- `real_crash.rs` is written for the new outbox. Until it is there, the
  tests that need it are ignored by one switch in the file; the file stops
  compiling when the outbox arrives, so the switch cannot be forgotten. The
  test that needs ADR 0726 is marked `should_panic` and fails once it passes.
- `crash.spec.ts` needs a real build and `passreachd --test-control`, like
  `real.spec.ts`, so `just ci` skips it.
- SIGKILL ends processes, not the machine: a power failure and a full disk
  are not tested.
- A crash while an account is being made needs the server at the next start.
