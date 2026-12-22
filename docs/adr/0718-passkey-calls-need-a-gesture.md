# 0718 — Passkey calls without a user gesture go to the browser

- Status: accepted
- Date: 2026-12-22
- Work package: security review of the extension, lane "filling"

## Context
A page could call `navigator.credentials.get` on load and learn from the
bridge's answer whether the vault holds a passkey for it, or that the vault
is locked: with none the browser took over at once, otherwise a dialog
opened and the answer stayed out (X-PKORACLE).

## Decision
The bridge, in its isolated world, requires `navigator.userActivation.isActive`.
Without it the answer is always "browser", at once, for `create` and `get`,
locked or not, and no message reaches the background.

## Consequences
- Sites that start a passkey sign-in by themselves on load get the browser's
  dialog. A click on their button brings PassReach.
- After a real click the page can still tell whether PassReach's window
  opened, by its timing and the lost focus. Closing that needs a window even
  when nothing is stored; left as it is.
