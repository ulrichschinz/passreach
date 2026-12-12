# 0205 — Cross-site form submission target needs a confirmation

- Status: accepted (applied to 04/07/08 via SCR-02 on 2026-12-12; was: proposed product rule, collected in SCR-02) (narrowed in the T-03 fix round)
- Date: 2026-12-12
- Work package: T-03 (affects E-05, C-08)

## Decision
Before a login fill the content script determines the effective submission
target: the `formaction` of the default submit button if present, else the
form's `action` attribute, resolved against the document URL. If the
target's **registrable domain** (PSL, as in docs/08 §6) differs from the
frame's, the fill needs a confirmation that names the target host
(`cross-origin-form-action`). Same-site targets (`www.shop.test` →
`accounts.shop.test`) fill without a confirmation, **unless** the target uses
plain `http` while the page uses `https`: then the fill needs the
`insecure-scheme` warning naming the target origin (docs/08 §6 "Füllen auf
http nur mit Warnung" applies to where the password goes, not only to the
page). A cross-site http target needs the cross-site confirmation, which must
also say that the connection is not encrypted. Attribute values are read
through the prototypes (`Element.prototype.getAttribute.call`), never through
clobberable instance properties such as `form.action`. Targets only known at
runtime (`fetch`, script-set action) are out of scope.

## Rationale
Security: a hit on the page origin says nothing about where the credentials
go. Limiting the prompt to cross-site targets keeps the common
login-host/accounts-host split free of prompts.
