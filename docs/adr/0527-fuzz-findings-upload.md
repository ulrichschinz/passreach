# 0527 — CI uploads fuzz findings

- Status: accepted
- Date: 2026-12-12
- Work package: C-02

## Context
`just fuzz-short` runs every pr-format fuzz target for five minutes in CI
(ADR 0525). When a target finds a crash, the input that triggers it is
written to `crates/pr-format/fuzz/artifacts/<target>/` on the runner and
is lost with it; without the input a finding cannot be reproduced. ADR 0004
allows three third-party actions (`actions/checkout`, `actions/setup-node`,
`taiki-e/install-action`).

## Decision
The `fuzz` job uploads `artifacts/` and `logs/` of the fuzz crate when it
fails, with `actions/upload-artifact` pinned by commit SHA (v7.0.2), 14
days retention. This is the fourth action and an exception to ADR 0004
for this one step: it is from the same publisher as `checkout`, runs only
after a failure, receives no secrets and needs no extra permission
(`contents: read` stays).

## Consequences
- A CI fuzz finding is downloadable as `fuzz-findings` and reproducible
  with `cargo fuzz run <target> <file>`.
- The action's SHA is updated like the others.
