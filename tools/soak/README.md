<!-- SPDX-FileCopyrightText: PassReach contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# pr-soak: end-to-end scenarios and soak test (T-02)

Real clients (`pr-client` with its SQLite store, each a process of its own;
the real CLI for G1) work against a real `passreachd`. Decisions: ADR 0761.

```sh
just soak                 # 24 hours; started again, it continues
just soak 3600            # one hour
just soak-short           # all scenarios and ten minutes of soak, as in CI
target/release/pr-soak    # all commands and options
```

## The random run

A run is a row of rounds. Each round has its own seed (derived from the seed
of the run), server and account. Three devices create, change, trash, restore
and delete items, go back to old revisions, go offline, lose requests and
answers, sync at the same time, and are killed with SIGKILL in the middle of a
change; now and then the server is killed too. Every value is a unique token.
A client announces a change before it makes it and reports it once it is
acknowledged, so the model knows what must exist.

At each checkpoint all devices sync until nothing moves. Then a separate
reader opens the store of every device, verifies all commits and compares:

- `state_root` and items are the same on all devices, and what a client shows
  is what is on its disk;
- every acknowledged value exists: in its item, the password history or a
  conflict entry, unless a change whose author saw it replaced it, or its item
  was deleted for good. A change that was not acknowledged (its process was
  killed) is an excuse only if its new value or its tombstone is there: after
  a kill, the old or the new value must exist;
- an item only one device changed since the last checkpoint is exactly what
  these changes make of it (values, trash, archive, favourite), worked out by
  the test and not read back from the client;
- an item deleted for good stays deleted unless another device wrote it at the
  same time;
- no outbox is left, no client reported anything but network trouble, no
  process ended by itself.

At the end of a round all devices unlock without a server and must show the
same; a new device joins and must get the same state.

A round also fails if too little happened in it (`idle` in `src/soak.rs`): no
changes, or, from 180 seconds on, a kind of change, kill, lost answer or
conflict that never occurred.

Limits: trash, archive and favourite are not checked for an item that several
devices changed between two checkpoints. If a client is killed while it deletes
an item that another device changes at the same time, a value only the killed
client had counts as deleted. A value in a conflict entry counts as given up when the item is then
deleted for good, because clients do not show conflict entries yet. Three
devices, one personal vault, no extension, no attachments, no key rotation.

## Report, seeds, exit codes

`<dir>/report.jsonl` has a line for the start (seed, settings, programs), each
round (seed, counters, findings, seconds it really ran), each continuation and
the end. A run that was interrupted continues if the settings and the programs
are the same; else, or with `--fresh`, a new run starts and the old report is
kept as `report-*.jsonl`. The unfinished round starts again and does not count
until it is finished. The report says so: `resume` names the round and any
line that was cut off, `end` has the number of interruptions, and a failed
round whose line was cut off still fails the run. The directory of a failed
round is kept (`journal.jsonl` has every line of every client in order). After
three failed rounds the run stops.

`--round-seed N` repeats the operations of one round, with a report of its own
in `<dir>/seed-N`; an interrupted run can still be continued afterwards. Timing
between processes is not repeatable, so a race may need several tries.

A run may be ended in any way, also with SIGKILL: its clients and its server
notice that their parent is gone and end too.

Exit code 0: nothing found; 1: findings; 2: wrong arguments or a missing
program.

## Known bugs

A scenario that fails because of a known product bug names it in
`src/scenario.rs` (`known`: number and a part of the failure text) and is
printed as `known bug`; any other failure of it still fails. In the random run
the bug `lost-answer` reverts a device's own change (an edit, or a revision it
brought back) or undoes a deletion. Such
a finding is counted as known and printed only if the answer to a push of
that device with this item was in fact lost since the last checkpoint; without that it fails the
round. `--strict` makes all of them fail. The run works around three known bugs, each with a
scenario of its own: every device syncs and unlocks once after all have
joined (`offline-after-join`, `offline-unlock`), and a client that was started
offline is restarted before a checkpoint (`offline-start`; the counter
`known_offline_start` shows how often it was hit). Edits that began before a
sync (`stale-edit`) run only with `--stale-edits`. Whoever fixes a bug removes
its entry.
