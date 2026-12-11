# 0001 — Licence boundaries and REUSE layout

- Status: accepted; REUSE layout refined by 0005
- Date: 2026-12-11
- Work package: F-01

## Context
D-01 fixes three licences (server AGPL-3.0-or-later, core and clients
MPL-2.0, specification and documentation CC-BY-4.0) but does not say where
the admin tool, the test tooling, build files and files without a comment
syntax belong.

## Decision
- `crates/pr-admin` is AGPL-3.0-or-later: it ships with the server and talks
  only to it.
- `tools/` (mock server, evil server, vectors runner), `tests/`, `apps/`,
  `design/`, `i18n/`, `deploy/`, build and CI files are MPL-2.0. The mock and
  evil servers are test doubles for client work and must be usable from
  MPL-2.0 code without question.
- Source files carry an SPDX header with the holder `PassReach contributors`.
  `REUSE.toml` covers files that cannot (JSON, lock files, assets) per
  directory, with `precedence = "closest"` so a header always wins.
- `REUSE.toml` has no catch-all rule. A new top-level directory fails
  `reuse lint` until its licence is decided.
- `CODE_OF_CONDUCT.md` is the Contributor Covenant 2.1 text and stays
  CC-BY-4.0 with its authors as copyright holders.

## Consequences
Third-party assets added below a covered directory (for example fonts in
`design/`) would silently inherit MPL-2.0; whoever adds them must add their
own annotation and licence text. Our own crates are `publish = false`, and
cargo-deny ignores private crates, so the dependency allow-list in
`deny.toml` describes third-party code only and contains no copyleft licence
stronger than MPL-2.0.
