# 0205 · Cross-origin form submission target needs a confirmation

Status: accepted (T-03) · Date: 2026-12-11

## Decision
Before a login fill the content script determines the effective submission
target: the `formaction` of the default submit button if present, else the
form's `action` attribute, resolved against the document URL. If its origin
differs from the frame origin, the fill needs a confirmation that names the
target host (`cross-origin-form-action`). The attribute values are read
through the prototypes (for example `Element.prototype.getAttribute.call`),
never through clobberable instance properties such as `form.action`.
Submission targets only known at runtime (`fetch`, script-set action) are
out of scope for this check.

## Rationale
Security: a hit on the page origin says nothing about where the credentials
go. Bitwarden fills in this case; PassReach accepts one extra confirmation on
the rare legitimate cross-origin login form.
