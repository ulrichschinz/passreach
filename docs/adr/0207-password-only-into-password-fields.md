# 0207 — Passwords only into fields that are password fields at fill time

- Status: accepted (applied to 04/07/08 via SCR-02 on 2026-12-12; was: proposed product rule, collected in SCR-02)
- Date: 2026-12-12
- Work package: T-03 (affects E-05)

## Decision
The re-check immediately before a fill (docs/04 §6.2 rule 2) re-classifies
every target field. A password or new password is only written into a field
that is `type=password` at that moment (TOTP codes are not affected). If not,
the whole fill is refused; the popup says why and offers to copy the
password instead.

## Measured cost (T-03 pages)
- `www.mail.test/signin-password`, fill case `shown`: the user switched the
  page's "Show password" toggle on → refused; the popup asks to switch it
  off.
- `banking.bank.test/maskiert`: a `type=text` PIN field masked with
  `-webkit-text-security` → refused; copying is the only way. Some banks use
  this pattern to suppress browser password saving.
- `banking.bank.test/x-typwechsel` (attack): the field turns to text after
  focus → refused, as intended.

So 2 of 80 form pages have a case this rule refuses.

## Rationale
Security over ease of use: a page that switches a field to text exposes the
filled password on screen and to screen capture. Refusing the whole fill is
easier to understand than a partial fill.
