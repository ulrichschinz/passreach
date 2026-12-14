# 0006 — Firefox add-on ID and Mozilla's add-on linter in CI

- Status: accepted; the single manifest for both browsers is replaced by two in ADR 0600
- Date: 2026-12-11
- Work package: F-01

## Context
`web-ext lint` rejected the built extension: a Manifest V3 add-on for
Firefox needs `browser_specific_settings.gecko.id`, and new Firefox add-ons
must declare `data_collection_permissions`. The ID is permanent once the
add-on is signed or listed; the project has no registered domain. The
linter also warns about one `innerHTML` assignment in the bundle, which
comes from Preact's runtime (`dangerouslySetInnerHTML` support).

## Decision
- The Gecko ID is `passreach@passreach`. Mozilla only requires the
  e-mail-like form `name@name`; it does not have to be a real address or
  domain, so the ID cannot be lost with a domain and needs no registration.
- `data_collection_permissions.required = ["none"]`: the extension sends no
  data to anyone but the user's own server, which is not data collection in
  Mozilla's sense.
- One `manifest.json` serves both browsers. Chromium ignores
  `browser_specific_settings` (it logs "unrecognized key" in developer mode
  only). A per-browser manifest is introduced only when the two really
  differ (E-00).
- `just ext-lint` runs `web-ext lint` on `apps/extension/dist` through
  `tools/web-ext/lint-extension.mjs`. Every error fails, every warning
  fails unless listed there with a reason and a maximum count. The only
  entry is Preact's single `innerHTML` assignment (count 1); a second one,
  for example from our own code, fails.

## Consequences
`just ci` and the CI extension job need the `tools/web-ext` dependencies,
which were dev-only before; their audit findings are handled in ADR 0007.
Rejected: `passreach@<some domain>` (needs a domain we do not own) and a
GUID (unreadable in `about:debugging`, no benefit).
