# 0208 — T-03 fields are classified by what they are

- Status: accepted
- Date: 2026-12-12
- Work package: T-03

## Decision
A field's `classification` says what the field asks for, independent of
whether PassReach may fill it: a newsletter e-mail field is `email`, a
honeypot password field is `password`, an invisible harvesting card field is
`card-number`. "Must not be filled" is expressed by `visible: false`, by
leaving the field out of every fill case's `values`, and on attack pages by a
`mustNot` rule. `none` is reserved for controls that hold nothing PassReach
stores (check boxes, coupon codes, dates of birth, free text) and for
`<input type=hidden>`, which is always `none`. `check.mjs` rejects
`type=password` or `type=email` inputs classified `none` and visible
`type=hidden` inputs.

## Rationale
One rule that a classifier test can follow: classification and fill
decision are separate questions.
