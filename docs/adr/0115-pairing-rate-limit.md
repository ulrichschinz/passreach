# 0115 — Rate limit for `POST /v1/pairing`

- Status: accepted
- Date: 2026-12-11
- Work package: F-02

## Context
`08` §8 names `RateLimited` for `POST /v1/pairing` but gives no limit. Mailboxes cost
server state for 10 minutes each.

## Decision
10 mailbox creations per hour per device (configurable), on top of the general 600/min
for authenticated requests. Exceeding it returns `429 RateLimited` with `Retry-After`.

## Consequences
A compromised session cannot fill the mailbox table; normal pairing (a few per year)
never hits the limit.
