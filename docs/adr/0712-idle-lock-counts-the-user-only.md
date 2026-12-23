# 0712 — The idle lock counts only what the user does

- Status: accepted
- Date: 2026-12-22
- Work package: security review before real use, findings X-TOTPIDLE,
  X-SLEEP, X-LOCKFAIL, X-SETTING

## Context
Every successful request of one of the extension's pages counted as
activity. A vault page showing an item with a one-time code asks for the next
code every 30 s, so such a page never locked. A sleep of the computer was not
noticed, and the first message after it revived the session. A lock that
failed was taken as done. A new lock time applied only after the next unlock.

## Decision
1. Activity is a message of its own (`activity`). The pages send it for keys,
   clicks and scrolling the browser itself reports (`isTrusted`), at most
   every 5 s. Opening the popup, a keyboard command, a menu entry and an
   unlock count too. No other request does.
2. The guard of `spec/protocol.md` §11.4 runs at every tick (20 s) and before
   every message, command and menu entry. It locks if more than 60 s passed
   since the last tick on the wall clock or the monotonic clock, if the two
   differ by more than 10 s, or if the lock time is over. Activity cannot
   revive a session whose time is over.
3. The vault counts as locked only after the lock succeeded. Until then every
   tick tries again, and every request except "Lock" is answered `Locked`.
4. The lock time is read again on every status change and after the settings
   are saved.

## Consequences
- Reading without touching anything counts as idle.
- Setting the computer's clock by more than 10 s locks the vault.
- Tests: `unit/hold.spec.ts`, `ext/idle-lock.spec.ts`.
