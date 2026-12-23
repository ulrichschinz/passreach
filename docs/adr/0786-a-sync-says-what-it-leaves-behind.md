# 0786 — A sync says what it leaves behind

- Status: accepted
- Date: 2026-12-23
- Work package: C-07 (review of the client fixes, finding 1)

## Context
Changes that could not be sent stayed on the device and the sync still
answered with a normal report. Only the number of pending changes gave a hint,
and nothing said that no later sync would send them either.

## Decision
`sync().now()` and the live sync end with `InvalidState` ("… only on this device
and cannot be sent") if, after a sync that went through, changes are left that
the next one would not send: those over a record whose key is missing, and all
of the personal vault while the server does not have this device's key.

- The sync itself is complete at that point: everything else was exchanged, the
  time of the last sync is stored, and the connection and trust shown do not
  change.
- Changes made while the sync ran do not count. They go with the next one.
- The syncs inside other calls (revoke, rotate, rename) do not check this. They
  must stay possible, because removing a device can be the way out.

## Consequences
Scripts that call `passreach sync` see a failure where they saw success before.
That is the point: the data is in one place only.
