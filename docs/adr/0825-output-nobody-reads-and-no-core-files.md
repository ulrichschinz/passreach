# 0825 — Output nobody reads is no abort, and there are no core files

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-24
- Work package: H-2, S-01, A-01

## Context
`print!` and its relatives panic if their output is a closed pipe, and a
panic ends a release build with an abort. `passreach export … 2>&1 | head`
so ended with status 134, without a file, and where core files are allowed
it left one with the master password in clear text in the current folder.
`passreachd` and `passreach-admin` had the same lines.

## Decision
1. In `pr-cli` four macros of its own replace `print!`, `println!`,
   `eprint!` and `eprintln!` in the whole crate (`src/output.rs`), and all
   results go through one writer for standard output, `fdio::Output`, which
   also wipes what it has written (ADR 0831), whether somebody took it or not.
   `passreach-admin` and the main file of `passreachd` do the same in their
   small way.
2. A message for standard error that cannot be written is dropped.
3. If the reader of standard output has gone (`… | head`), the command goes
   on to its end, and its status is the one of its work: an export leaves a
   complete file and ends with 0. Any other failure to write, such as a full
   disk, ends with status 1 and "its output is not complete". The daemon
   ignores both, because its work is to serve.
4. All three programs set the soft limit for core files to 0 first of all and,
   on Linux, `PR_SET_DUMPABLE` to 0, because a handler such as
   systemd-coredump does not ask for the limit. The hard limit stays, so a
   command started with `passreach run` may raise its own again.
5. The two calls come from `rustix` (feature `process` only), since our own
   crates may not contain unsafe code (ADR 0002).

## Consequences
- As a side effect no other program of the same user can attach to the three
  programs or read their memory on Linux, unless it is privileged. Whoever
  wants to debug one has to do it as root.
- `/proc/<pid>/` of them belongs to root on Linux. The status file, which
  shows the memory use, stays readable.
- Swap and hibernation still write memory to the disk; that is not covered.
- Rejected: restoring the default action of SIGPIPE. It would end a command
  between its change and its sync, or an export before its file.
