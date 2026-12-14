# 0127 — Remaining API edge cases from F-05

- Status: accepted (spec change SCR-08)
- Date: 2026-12-14
- Work package: second spec job (SCR-08), questions of ADR 0503 (F-05)

## Context
SCR-03 (ADR 0123) decided 32 of the 36 questions of ADR 0503. Its amendment
lists what remained open: questions 10, 15, 21 and 23 (R1 to R4), R5 to R9 from
applying SCR-03, and a third-round point: more than one `Host` field. The mock
implements a reading for each.

## Decision
Each answer follows the mock's reading unless security asks for more; the
normative text is in `spec/api.md`.
| # | Question | Decision | Where |
|---|---|---|---|
| R1 (Q10) | Expiry boundary | Valid up to and including age L, expired from L + 1, for challenges, sessions, enroll tokens and mailboxes (as `errors.md` "older than 60 s") | api §1.5 |
| R2 (Q15) | `genesis` in a restore upload | `409 ChainConflict`: it never links to a held head | api §2.6 |
| R3 (Q21) | Window shape, `Retry-After` | Sliding windows; refused requests count; `Retry-After` = whole seconds until a silent caller is below the limit | api §1.6 |
| R4 (Q23) | The 1025th vault | `413 TooLarge`, a state-step bound in the §1.7 list | api §1.7 |
| R5 | Lock-out curve | 60 s, doubling to 15 min; requests during a lock-out count but do not lengthen it | api §1.6 |
| R6 | Signing budget unit | Signatures per minute, sliding; unsigned `503` and closed connections count toward neither the budget nor the failure bucket | api §1.3 |
| R7 | Order on `POST /v1/accounts` | The invitation is the authentication: checked after encoding and schema, before request rules | api §2.2 |
| R8 | Media type case | Exact, case-sensitive comparison (deliberate deviation from RFC 9110) | api §1.1 |
| R9 | Blob chunk order | `NotFound`, `Forbidden`, `AlreadySet`, index, length | api §2.8 |
| Host | Target host on `/v1/*` | HTTP/1.1: exactly one `Host` field (an absolute-form target's authority replaces it, RFC 9112 §3.2/§3.2.2); HTTP/2: `:authority`, or without it exactly one `Host`; a present `Host` must equal `:authority` and appear at most once (RFC 9113 §8.3.1); otherwise `400 BadRequest` at §1.7 step 3, signed | api §1.1 |

## Reasons
- R1: a one-second difference has no security weight; the existing wording
  ("older than") already meant this, and the mock and its tests keep working.
- R2, R4, R9: one error per cause, the one the mock already gives.
- R3, R5, R6: counting refused requests stops a caller from hammering at the
  limit; a silent caller can compute when it may retry; not counting what the
  server never signed keeps the budget from being spent by its own refusals.
- R7: authentication before request rules is the order of §1.7 for every
  other endpoint.
- R8: one exact form is simpler to check and no conforming client sends
  another; the deviation from RFC 9110 is stated.
- Host: RFC 9112 requires `400` for HTTP/1.1; a server behind a proxy must not
  pick one of several hosts. The rule is written per version because the API
  runs over HTTP/1.1 and HTTP/2 (`docs/04`): in HTTP/2 a browser's `fetch`
  names the host only in `:authority` and leaves `Host` out (RFC 9113
  §8.3.1), so a rule that demanded `Host` there would refuse every such
  request. A `Host` that disagrees with `:authority` is refused rather than
  resolved, for the same reason as several `Host` fields. A request without
  `:authority` but with exactly one `Host` (an intermediary that keeps `Host`)
  is accepted, as RFC 9113 §8.3.1 allows; it still names exactly one host, so
  this costs no security and avoids refusing valid requests behind some
  reverse proxies (amended in SCR-08 critique round 2).

## Consequences
The mock already behaves like this except for the `Host` rule on `/v1/*`
(F-05 work item in SCR-08; the mock speaks only HTTP/1.1, so it implements the
HTTP/1.1 half); S-xx implements all of it in `passreachd`, both HTTP versions,
and T-01 tests the HTTP/2 half against it.
