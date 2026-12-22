# 0735 — A change is stored before it is answered

- Status: accepted
- Date: 2026-12-22
- Work package: S-02 (server review S-1, S-7)

## Context
`passreachd` signed its answer, then handed the state to a hook without a
result. On any SQLite error the client got a signed `200` for a change that
the next restart lost. Every refused request rewrote the whole state as well.

## Decision
1. The hook is replaced by the trait `StateStore` (`save`, `load`), both with
   a result. `save` returns `Ok` only when SQLite has committed (WAL,
   `synchronous = FULL`).
2. A handler changes the state, stores it and publishes its events under one
   lock of the domain. Only then is the answer built and signed. Nobody can
   read a change that is not stored.
3. If storing fails, the state in memory goes back to the stored one, read
   from the database again, and the client gets `503 Unavailable`. Reading it
   back also covers an error reported after the commit had taken effect. If
   that fails too, the process aborts; the service manager starts it again.
4. The state is written only if its hash differs from the stored one. A `GET`
   stores nothing, except the one that delivers a pairing hand-over: that
   deletes the mailbox.
5. Login challenges, unfinished uploads and pairing counters are not part of
   the snapshot and survive the step back.
6. A log line that cannot be written is dropped. `eprintln!` would panic,
   which ends a release build, just when the disk is full.

## Consequences
- A client may repeat a request after `503`; the identical-repeat rules of
  `spec/api.md` §1.9 cover the case that it had been stored.
- With a full disk signed-in devices can still read. Changes are refused, and
  so are new sign-ins, because a session is stored too.
- The state is still one value, so each change costs time in proportion to
  the vault. Storing rows per record is a later step.
- Tests: `a_change_that_cannot_be_stored_is_refused_and_forgotten`,
  `an_acknowledged_commit_survives_a_kill`,
  `refused_requests_do_not_write_and_are_rate_limited`,
  `a_roll_back_restores_the_state_and_keeps_open_logins`,
  `a_log_that_cannot_be_written_does_not_stop_the_server`.
