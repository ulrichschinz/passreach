# 0787 — A password change looks for its entry

- Status: accepted
- Date: 2026-12-23
- Work package: C-07 (review of the client fixes, finding 2)

## Context
`PUT /v1/account/envelope` carries a chain entry. If the server stores it and a
proxy answers 504, the client said "offline", while the new password was in
force and the old one opened nothing. `spec/api.md` §1.9 requires the look into
the chain that the other entries already had.

## Decision
After any answer that does not settle it (no answer, 401, 408, 409, 429, 5xx, an
unsigned answer) the client looks for its entry in the server's chain, for the
password change and for the recovery login:

| The chain | The answer was | Result |
|---|---|---|
| has the entry | any | success |
| does not have it | a signed error of the server | that error |
| does not have it | unsigned, or none | "may have taken effect" |
| cannot be read | any | "may have taken effect" |

The third row is not a refusal because the request may still be waiting behind
the proxy.

## Consequences
One more request after a failure, none after a success. Tests:
`tools/evil-server/tests/attacks/lost_answers.rs`.
