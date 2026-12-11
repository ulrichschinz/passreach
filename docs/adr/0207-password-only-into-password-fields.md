# 0207 · Passwords only into fields that are password fields at fill time

Status: accepted (T-03) · Date: 2026-12-11

## Decision
The re-check immediately before a fill (docs/04 §6.2 rule 2) re-classifies
every target field. A password or new password is only written into a field
that is `type=password` at that moment (TOTP codes are not affected). If a target field changed type since detection, the whole fill
is refused and the popup tells the user why. This also refuses fills while
the user has toggled "show password" on the page.

## Rationale
Security over ease of use: a page that switches a field to `type=text` after
focus exposes the filled password on screen and to screen capture. Refusing
the whole fill is easier to understand than a partial fill.
