# 0701 — Long crypto gates only where they matter; the red probe

- Status: accepted (owner, 2026-12-22)
- Date: 2026-12-22
- Work package: F-01 (CI)

## Context
The differential, timing and fuzz runs of `pr-crypto` take about an hour on
GitHub; every other CI job takes at most 15 minutes. They ran on every push,
although most changes do not touch what they test.

A green new test does not show that it would notice the bug it was written
for. Critics checked this by hand, each time anew.

## Decision
1. `simd-gate` and `crypto-feature-gate` run on every push: they look at the
   whole workspace. `crypto-diff`, `crypto-timing` and `crypto-fuzz` run when
   `tools/ci/crypto-changed.py` finds a change in `pr-crypto`, its
   dependencies in `Cargo.lock` (dev-dependencies included), the toolchain,
   the workspace manifest, the recipes or the workflow. When it cannot tell,
   they run. This replaces "5 minutes per fuzz target on every merge" of
   `docs/05` §2.5 for the `pr-crypto` targets only.
2. All gates run every night on `main` and on demand (`workflow_dispatch`).
   A release needs a full run on its commit (`docs/release.md`).
3. `just red-probe [base]` runs new and changed tests against the code
   without the change and lists those that stay green. It is a report and
   never blocks: a test that pins existing behaviour is rightly green.

## Consequences
- A push to `main` that replaces a waiting CI run is compared with the push
  before it, so a skipped run can hide a crypto change until the night.
- The probe covers Rust tests and Playwright in Chromium. It has no verdict
  for tests that do not build against the old code or need a real server.
- Not adopted for now (owner): a fixed list of sabotaged rules.
