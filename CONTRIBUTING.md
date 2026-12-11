# Contributing to PassReach

Thank you for helping. PassReach is security software, so the process is a
little stricter than usual; the rules below are the short version of
`docs/05-implementierungsplan.md` §2.

## Before you start

- Read the [Code of Conduct](CODE_OF_CONDUCT.md).
- Security problems go to the private channel in [SECURITY.md](SECURITY.md),
  never into a public issue.
- Set up your machine with [docs/dev-setup.md](docs/dev-setup.md) and make
  sure `just ci` is green before you change anything.

## Developer Certificate of Origin (DCO)

We do not use a CLA. Every commit must carry a `Signed-off-by` line, by which
you certify the [Developer Certificate of Origin 1.1](https://developercertificate.org):
that you wrote the change or otherwise have the right to submit it under the
licence of the files it touches.

```sh
git commit -s -m "Describe the change"
```

The name and e-mail address must be yours; anonymous or pseudonymous
sign-offs that cannot be attributed are not accepted.

## Licences

Contributions are accepted under the licence of the part they touch:

| Part | Licence |
|---|---|
| `crates/pr-server`, `crates/pr-admin` | AGPL-3.0-or-later |
| all other crates, `apps/`, `tools/`, `tests/`, build files | MPL-2.0 |
| `spec/`, `docs/` | CC-BY-4.0 |

Every source file starts with an SPDX header; copy it from a neighbouring
file and keep the copyright holder `PassReach contributors`. Files that
cannot carry a header are covered by `REUSE.toml`. `just reuse` checks this.

PassReach is a clean-room implementation: read other password managers'
code as a reference if you must, but do not copy from it.

## Workflow: build, critique, correct

1. **One work package, one branch.** Each package names the directories it
   owns; stay inside them. `spec/`, the public API of `crates/pr-client`,
   `spec/api.md` and `design/tokens.json` are frozen contracts once gate G0
   is passed and change only through a spec change request (SCR).
2. **Build.** Write the code *and* its tests. Small commits, one topic each,
   English messages.
3. **Critique.** A reviewer who did not write the change runs everything
   themselves and tries to break it. Findings are *blocker*, *major* or
   *minor*. Security-relevant packages get an additional review against the
   threat model.
4. **Correct** all blockers and majors, then back to 3. The change is merged
   (rebased, linear history) when a round finds neither.

## Definition of done

- `just ci` is green; affected test vectors pass natively **and** in WASM.
- No new dependency without a cargo-vet record in `supply-chain/` (Rust) or
  a stated reason and an exact pin (npm, installed with
  `npm ci --ignore-scripts`). All Rust dependency versions live in the root
  `Cargo.toml`.
- Core crates: `#![forbid(unsafe_code)]`, no `unwrap`/`expect`/`panic!`
  outside tests, line coverage at least 85 % (90 % for `pr-crypto`,
  `pr-format`, `pr-vault`, `pr-account`).
- Public items are documented; user-facing text exists in German and English.
- The pull request names the affected security goals and any deviation from
  the specification (none without an SCR).

## Decisions

If something is unclear, decide in this order of priority: security, then
data preservation, then ease of use, then simple code, then features. Record
the decision as a short ADR in `docs/adr/` (see its README for the format).
