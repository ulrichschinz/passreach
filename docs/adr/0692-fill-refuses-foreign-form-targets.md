# 0692 — The fill path refuses foreign form targets

- Status: accepted; the same-site rule is replaced by ADR 0716
- Date: 2026-12-14
- Work package: H-4 part 1 (H4A)

## Context
Review of the extension's fill path (background `fill.ts`, content script,
`detect.ts`). Already sound: top frame only (frameId 0 and
`window === window.top`), the content script re-checks its own origin
against the origin the background checked (so a redirect between check and
fill fills nothing), sender check on the message, hidden/clipped/off-screen
fields never filled, `type` change after a fill clears the values, http
pages and non-matches need a confirmation. Missing: the form's submission
target. A hit page whose form `action` or a submit button's `formaction`
posts to another origin (T-03 `login.shop.test/x-formaction`,
`www.mail.test/x-clobbering`) or to plain http (`login.shop.test/klassisch`)
was filled without any confirmation, against ADR 0205.

## Decision
- `fillDocument` computes the targets of the detected fields' form (form
  `action`, else the document URL; `formaction` of every submit button that
  belongs to the form, `form=` included), read through prototype getters so
  DOM clobbering cannot hide them.
- A target is allowed if it is the page's origin, or an `https` origin on
  the same site (last two host labels, the stand-in rule of the alpha
  matcher). Any other target: nothing is filled, the report carries
  `blocked` with the foreign origins, and the background answers
  `needsConfirm` (the popup says the fill was refused).
- The confirmation naming the receiver (ADR 0205) is a later package; until
  then such forms are not filled at all (fail closed).

## Consequences
- Same-site SSO forms (`schnell`) still fill. Pages whose T-03 expectation
  is "fill after a confirmation naming the target" are refused for now;
  `fill-detect.spec.ts` skips them in the fill cases and tests the refusal.
