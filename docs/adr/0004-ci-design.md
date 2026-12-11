# 0004 — CI design

- Status: accepted; Firefox part superseded by 0008
- Date: 2026-12-11
- Work package: F-01

## Context
The plan asks for GitHub Actions with SHA-pinned actions, minimal rights and
no secrets in build jobs, and for `just ci` to be green locally and in CI.

## Decision
- Every check step in `.github/workflows/ci.yml` is exactly one `just`
  recipe. Only installation steps are not. `just ci` runs the same recipes
  in one go.
- Three third-party actions only: `actions/checkout`, `actions/setup-node`,
  `taiki-e/install-action`, each pinned by commit SHA with the version as a
  comment. Tools are installed in the exact versions that `just setup` pins.
- `permissions: contents: read` at the top, `persist-credentials: false` on
  every checkout, no secrets, no caches. Caches shared between pull requests
  and `main` are a known poisoning path and the workspace builds in seconds;
  revisit when build times hurt.
- Runners are pinned to `ubuntu-24.04`, not `-latest`.
- A final job `CI passed` aggregates all jobs, so branch protection needs to
  require one status only.
- `cargo vet` and `npm audit` for the extension run in CI in addition to the
  checks the plan lists.
- The Playwright smoke test runs in Chromium only. A Firefox project is
  configured (`just ext-test-firefox`) but is not part of `ci`, because
  Firefox could not be started headless on the machine where F-01 was built
  (see `docs/dev-setup.md`), and CI runs only what was run locally.
- The DCO sign-off is documented in `CONTRIBUTING.md` but not yet enforced
  by a job; that needs the hosting decision (DCO app or a check job).

## Consequences
The workflow has never run: the repository has no remote. Its YAML is
parsed and every `just` step is checked against the recipe list locally,
but the first push may still reveal runner-specific problems. The short soak
and fuzz runs that the plan wants per merge (`05` §2.5) are added by the
packages that create them (T-02, SEC).
