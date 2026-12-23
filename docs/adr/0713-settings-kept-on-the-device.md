# 0713 — Settings are kept on the device

- Status: accepted
- Date: 2026-12-22
- Work package: security review before real use, finding X-SETTINGS

## Context
The real client kept the settings in memory. Every restart of the browser
or of its background set the lock time back to 15 minutes, also for a user
who had chosen one minute.

## Decision
1. Lock time, action at the timeout, clipboard time and the default match
   mode are one record in the local store (`meta`, key `settings`). They say
   nothing about the accounts in the vault, so the record is not sealed and
   is there while locked.
2. The record starts with a format version (ADR 0699). Version 1 is
   `1 ‖ lock time (u32 BE) ‖ action ‖ clipboard time (u32 BE) ‖ match mode`;
   its bytes are fixed by a test. A damaged record gives the defaults. A
   record of a newer version gives the defaults too, and is never
   overwritten: saving fails.
3. The four values of no. 1 are reported as saved only once they are on
   disk. This does not hold for the two lists of no. 4.
4. The list "Never ask to save on" and the user's equivalent domains name web
   sites. They are not written in the clear. The specification has no sealed
   place for them: `local-purpose` is a closed list, a key label serves one
   purpose only, and the keys of the account settings are not registered. Until
   that is decided, the client keeps them in memory. The extension keeps the
   hashes of "never" for the browser session, also across a restart of its
   background. The settings page and the answer to "Never for this site" say
   that this lasts until the browser restarts.

## Consequences
- After a restart of the browser PassReach asks again on a site of the
  "never" list. This part of the finding is open.
- After a restart of the background alone, a "never" from before still holds
  but is missing from the list in the settings until the browser restarts.
- Tests: `real/settings.rs`, `ext/real-lock.spec.ts`.
