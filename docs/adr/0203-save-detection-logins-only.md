# 0203 — Save and update detection covers logins only

- Status: accepted (applied to 04/07/08 via SCR-02 on 2026-12-12; was: proposed product rule, collected in SCR-02)
- Date: 2026-12-11
- Work package: T-03

## Decision
The save/update prompt of docs/07 §4.3 is raised only for submissions that
contain a login credential: a password or new-password field together with
(or after, in multi-step flows) a username. Card, address and identity forms
do not raise a prompt in v1. A card verification code in an
`<input type="password">` is classified `card-cvv` and is not a credential.

## Rationale
Ease of use and simple code: Bitwarden also offers no automatic card or
identity save; a wrong prompt on every checkout would train users to dismiss
prompts. Data preservation is not affected, nothing is overwritten.

## Amendment 2026-12-12 (SCR-03 round 4)
Logins without a username are login submissions too (SCR-03 fix round 3, worded in round
4): a form with exactly one field classified as current password (any number of
new-password fields; never a field classified `card-cvv` or a one-time code), as in
re-authentication ("sudo"), profile and change-password forms. The prompt rule for them
is `spec/protocol.md` §13, rule `prompt-no-oracle`, item 5.
