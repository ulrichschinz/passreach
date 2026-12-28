# 0831 — The CLI reads and shows secrets without the buffers of `std`

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-24
- Work package: CLI, deployment
- Extends ADR 0697

## Context
The CLI wipes the master password after use, and the session agent of ADR 0697 does so after
the unlock. But the standard library reads standard input through a buffer that lives as long
as the process, and that buffer kept the line. In the same way the buffer of standard output
kept a password that `passreach shell` had shown, also after `lock`. A core file or a look into the memory finds both.

## Decision
1. All input of the CLI goes through `fdio::Input`, which reads from the file descriptor and
   never reads ahead. Several lines piped in at once keep working: each prompt takes its own.
   Lines are collected in a buffer that is wiped, also when it grows.
2. All output goes through `fdio::Output`, that of commands as well as that of the crate's own
   `print!` and `println!`. It writes line by line to the file descriptor, follows the rules
   of ADR 0825 for output nobody takes, and wipes what it has written. The session agent
   collects its answers in `fdio::Buffer`, which is wiped also when it grows. `get --show` and `conflicts --show` wipe the
   values they put together, with `--json` too.
3. The systemd units set `LimitCORE=0` and the services of the compose file `core: 0`. The
   programs switch core files off themselves as well (ADR 0825).

## Consequences
- Reading costs one system call per byte. Prompts and shell lines are short.
- What is in memory while the vault is open stays there: the keys and the items.
- The terminal keeps what it shows; that is outside of PassReach.
- Tests: `fdio::tests::nothing_stays_in_memory` searches the memory of a process that has read
  and shown a password; `crates/pr-server/tests/no_core_files.rs`.
