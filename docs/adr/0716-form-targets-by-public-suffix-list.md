# 0716 — Form targets are judged by the Public Suffix List, for every kind of fill

- Status: accepted
- Date: 2026-12-22
- Work package: security review of the extension, lane "filling"

## Context
ADR 0692 allowed another https target when the last two host labels agree, a
stand-in. Under a public suffix that is wrong: `alice.github.io` and
`mallory.github.io`, two shops below `co.uk`, two tailnets below `ts.net`
(X-PSL). One-time codes and the fill of the focused field checked no target
at all, the latter not even visibility (X-OTP, X-FIELD). Submit buttons in a
shadow root were missed (X-SHADOW). A document sandboxed by its CSP keeps the
host's address in `location` but is a foreign origin (X-SANDBOX).

## Decision
- The content script accepts only the page's own origin and reports every
  other target. The background, which has the list, allows https targets of
  the same registrable domain on an https page and sends the command again
  with exactly these targets named. Everything else is refused.
- Login fill, new password, one-time code and focused field share this rule
  and the visibility check.
- Submit buttons are searched through open shadow roots; the browser names
  each button's form.
- Content scripts act only if `window.origin` equals `location.origin`; the
  capture script does not start in a sandboxed document.
- `www.` is dropped in matching only if a registrable domain remains
  (X-WWW), and a `prefix` address ends at a path, query or fragment boundary
  (X-PREFIX).

## Consequences
- Replaces the "last two host labels" rule of ADR 0692; the rest of it holds.
- Same-site forms cost one more message, no question.
- A stored prefix that ended inside a path segment no longer hits.
