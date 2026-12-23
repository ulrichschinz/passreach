# 0799 — A removed device that stays readable says that it was removed

- Status: accepted
- Date: 2026-12-23
- Work package: client, extension, CLI, `spec/protocol.md` §6.9, `spec/errors.md` (SCR-20)
- Adds to ADR 0796

## Context
A removed device closes only if the others have everything it holds (ADR 0796). A device
that was merely behind when it was removed cannot tell, so it stays readable. It reported
`ServerUntrusted (CommitAfterRevoke)`, and the user read that someone may have tampered
with the server. That happens in everyday use, not only after a restore, and a warning that
is wrong every time teaches people to ignore it.

## Decision
1. `UntrustedReason::DeviceRemoved` is the reason if the server's chain ends the device
   itself. `CommitAfterRevoke` stays for commits of another device that are cut off.
2. It stays a form of `ServerUntrusted`, so that everything that must stop then (sync,
   writes to the server, taking anything over) stops by the same rule.
3. The status line, **Check connection**, `passreach status` and
   `passreach after-restore` say that this device was removed, that what it has can be read
   and exported, and how to take it along. They do not blame the server.

## Consequences
- A removed device that was behind stays readable with the master password on that device.
  Whoever removes a device because it was stolen gains nothing from hoping that it closes:
  the handbook says so (chapter 7), as removal never reached a device that stays offline.
- Rejected: closing if the device is only behind. After a restore a higher counter does not
  prove that the others have its commits (ADR 0796).
