# 0761 — Design of the soak test

- Status: accepted
- Date: 2026-12-22
- Work package: T-02

## Context
Docs/05 §2.5 asks for a 24-hour run of three clients with random operations,
kills and network trouble, and a proof that no value is lost. The server
keeps a full snapshot per change, so one account gets slower over a day.
Timing between processes cannot be repeated from a seed.

## Decision
1. `tools/soak` (`pr-soak`) starts itself once per client, so that SIGKILL
   hits a real process with a real store. `passreachd` and, for G1, the CLI
   are the release programs.
2. A run is a row of rounds of one hour, each with a new account and a seed
   derived from the run's seed. The report is appended after each round; an
   interrupted run repeats only the unfinished round.
3. Every value is a unique token. The model takes "saved" from the client's
   own acknowledgement and "seen" from what the client showed before the
   change. It does not predict merges: it demands that each value not
   knowingly replaced still exists, and that all devices agree. A change
   without acknowledgement excuses a missing value only if there is a trace
   of it. Where only one device changed an item between two checkpoints there
   is nothing to merge, and the model works out the exact state itself.
4. Stores are checked by a separate reader that verifies the commits itself,
   not by asking the client.
5. The store of the clients is SQLite with pauses before each access, served
   in order, so that tasks interleave as they do over IndexedDB.
6. Known product bugs stay visible: as `known bug` of a scenario or as a
   counted finding of the run. They do not fail CI; anything else does. A
   finding of the run is known only if its cause was seen: the client reports
   each push and whether its answer was lost.
7. A run continues only with the same settings and the same programs (a hash
   of the binaries), and its report counts the interruptions. Rounds in which
   too little happened fail.
8. Nothing outlives the run: the clients and a small process around
   `passreachd` end when their standard input closes. That also covers
   SIGKILL of the run, which no signal handler could.
9. CI runs ten minutes of random operations in three rounds (docs/05 §2.5).
   The job limit is 45 minutes, because the release build and the checks at
   the end of each round come on top.

## Consequences
A failure gives a seed and a journal, but a race may not repeat at once.
`just soak-short` adds a CI job with a release build. The bug lists must be
emptied by hand as bugs are fixed. Rejected: clients as threads (no real
kill), one account for 24 hours (measures the server's history growth
instead), the extension as a fourth client (left to Playwright).
