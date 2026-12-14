<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0

Thank you for contributing. Please fill in every section; write "none" where
nothing applies. Security vulnerabilities go through SECURITY.md, not a pull
request. The rules behind this template: CONTRIBUTING.md and
docs/05-implementierungsplan.md §2.3.
-->

## What and why

<!-- What changes, and why. Link the issue. -->

Work package / issue: <!-- e.g. C-05, E-06, #123, or "none" -->

## Security goals touched (docs/02)

<!--
Which goals of the threat model does this change affect, and how?
Z1 server learns no content · Z2 no unnoticed change/rollback by the server ·
Z3 no key substitution · Z4 no KDF downgrade / password oracle ·
Z5 hybrid post-quantum · Z6 network access never replaces authentication ·
Z7 credentials only to the right origin, fill needs a user action ·
Z8 locked device reveals nothing · Z9 signed, reproducible releases ·
Z10 shared vaults separated by keys · Z11 vault readable without server ·
Z12 crypto agility.
English list: spec/threat-model.md §3. New attack surface? Error paths that
must fail closed? Secrets that could reach logs?
-->

- [ ] none
- [ ] affected: <!-- e.g. "Z7: fill now also checks the frame origin of ..." -->

## Deviations from the specification

<!--
Every deviation from spec/ (or from docs/08, which is binding) needs a spec
change request in docs/scr/ that is merged first. A deviation without an SCR
is not merged. Changes to the public API of crates/pr-client or to
design/tokens.json count as spec changes too.
-->

- [ ] none
- [ ] yes, covered by SCR: <!-- docs/scr/SCR-nn-... -->

## Decisions recorded

<!-- ADRs added in docs/adr/ for decisions taken in this change, or "none". -->

## Checks run

<!--
Paste the commands you ran and their result. The full gate is `just ci`;
see CONTRIBUTING.md "Running the checks" for what to run per area.
-->

- [ ] `just fmt-check lint`
- [ ] tests of the touched crates / extension recipes:
- [ ] `just ci` (required before merge)
- [ ] affected test vectors pass natively and in WASM (`just vectors`)

## Checklist

- [ ] Every commit has a DCO `Signed-off-by` line (`git commit -s`).
- [ ] Small commits, one topic each, English messages.
- [ ] Tests come with the change; coverage targets of CONTRIBUTING.md hold.
- [ ] No new dependency without a cargo-vet record (Rust) or a reason and an exact pin (npm).
- [ ] New files carry an SPDX header (or a `REUSE.toml` annotation); `just reuse` passes.
- [ ] User-facing texts exist in German and English (`just i18n`).
- [ ] Handbook (both languages) and `docs/architecture/` updated if behaviour or a component's state changed.
- [ ] No real secrets, personal data or local paths in code, tests, logs or this description.
