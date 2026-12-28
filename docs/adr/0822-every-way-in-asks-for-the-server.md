# 0822 — Every way in asks the browser for the server, and the normal build is tested

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-24
- Work package: extension

## Context
The extension people install has no access to any host. It asks for its server's address when
it is needed (`optional_host_permissions`). Sign-up, kit sign-in and recovery did so; pairing
did not. Every request of a pairing browser failed and the page said "offline". No test saw it,
because all tests with a server used `PR_DEV_HOSTS=1`, a build that has the access at install.
An access taken back later had the same effect and no way out in the interface.

## Decision
1. Pairing has a view and a field of its own and asks for the origins of the link, straight from
   the click, before it contacts the server. If the user refuses, it says so.
2. **Check connection** (diagnosis) checks whether the account's server may be reached and
   offers **Allow access** if not. Then it syncs.
3. `tests/ext/first-day.spec.ts` runs sign-up, pairing, kit sign-in and recovery with the real
   client and a real `passreachd` on the build without `PR_DEV_HOSTS`, in Chromium and Firefox.
   `just ext-first-day` runs it, also in CI. A wrong build or a missing program fails there
   instead of skipping. Each test first asserts that the server may not be reached yet.
4. No test can click the browser's own prompt. The test profile answers it: Chromium is told
   that it granted the origin before, Firefox has its prompt switched off. In both the access
   stays off until the extension requests it.

## Consequences
- The prompt itself (its text and its refusal) is not covered by a test.
- A new way in needs a test in `first-day.spec.ts`.
