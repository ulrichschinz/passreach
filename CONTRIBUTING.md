# Contributing to PassReach

Thank you for helping. PassReach is security software, so the process is a
little stricter than usual. This file is the short version of
[`docs/05-implementierungsplan.md`](docs/05-implementierungsplan.md) §2
(German), which is the binding source.

> **Project state: alpha (0.1.0-alpha.1).** The code has had no external
> audit, and the packages merged in the alpha sprint of 2026-12-14 have had
> no critique or security review yet. Use test data only. The known alpha
> gaps are listed in [`ROADMAP.md`](ROADMAP.md) and in
> [`docs/STATUS.md`](docs/STATUS.md) ("Alpha sprint").

## Before you start

- Read the [Code of Conduct](CODE_OF_CONDUCT.md) and the
  [governance rules](GOVERNANCE.md).
- Security problems go to the private channel in [SECURITY.md](SECURITY.md),
  never into a public issue or pull request.
- Set up your machine with [`docs/dev-setup.md`](docs/dev-setup.md) (and
  [`docs/architecture/building-and-testing.md`](docs/architecture/building-and-testing.md)),
  then check that the gates pass on an unchanged checkout (see
  [Running the checks](#running-the-checks)).
- For anything larger than a small fix, open an issue first (use the
  feature request template) so that the change can be matched to a work
  package of the plan. [`ROADMAP.md`](ROADMAP.md) shows what is planned,
  what is done and what is deliberately out of scope.
- Get the source with `git clone <repository-url>` (the public address is
  not fixed yet).

## Developer Certificate of Origin (DCO)

PassReach uses the DCO, not a CLA (decision D-17 in
[`docs/06-entscheidungen.md`](docs/06-entscheidungen.md)). Every commit in a
pull request must carry a `Signed-off-by` line, by which you certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org):
that you wrote the change or otherwise have the right to submit it under the
licence of the files it touches.

```sh
git commit -s -m "Describe the change"
```

The name and e-mail address must be yours; sign-offs that cannot be
attributed to a person are not accepted.

**TODO(owner):** decide how the sign-off is enforced (a DCO app or a CI
check job, ADR 0004) once the repository is hosted. Until then reviewers
check it by hand. Commits made before the public repository existed do not
carry sign-offs.

## Licences

Contributions are accepted under the licence of the part they touch
(decision D-01; the machine-readable source is [`REUSE.toml`](REUSE.toml)
together with the SPDX header of each file, the licence texts are in
[`LICENSES/`](LICENSES/)):

| Part | Licence |
|---|---|
| `crates/pr-server` (`passreachd`), `crates/pr-admin` | AGPL-3.0-or-later |
| all other crates, `apps/extension`, `tools/`, `tests/`, `design/` (scripts, tokens, generated files), `i18n/`, build and CI files, code in `spikes/` | MPL-2.0 |
| `spec/`, `docs/`, `README.md`, `README.de.md`, `CONTRIBUTING.md`, `SECURITY.md`, `GOVERNANCE.md`, `ROADMAP.md`, `CHANGELOG.md`, `.github/pull_request_template.md`, Markdown in `spikes/` | CC-BY-4.0 |

Third-party material keeps its own licence and is annotated in `REUSE.toml`:
test vectors from Wycheproof (Apache-2.0), NIST ACVP (NIST-Software) and IETF
documents (IETF Trust Legal Provisions); the bundled fonts (OFL-1.1); the
Phosphor icon sprite (MIT); and the Code of Conduct (Contributor Covenant,
CC-BY-4.0).

Every file that has a comment syntax starts with an SPDX header; copy it from
a neighbouring file of the same part and keep the copyright holder
`PassReach contributors`. Files without a comment syntax (JSON, lock files,
binary assets) are covered by `REUSE.toml`. Whoever adds third-party data adds
an annotation for it (ADR 0009). `just reuse` checks all of this.

PassReach is a clean-room implementation: you may read other password
managers' code as a reference, but do not copy from it.

## How work is organised

### Work packages and ownership

The plan ([`docs/05-implementierungsplan.md`](docs/05-implementierungsplan.md))
splits the work into packages (for example `C-03 pr-account`, `E-05 detect
and fill`). Their state is tracked in [`docs/STATUS.md`](docs/STATUS.md) and
summarised in [`ROADMAP.md`](ROADMAP.md).

- **One package, one branch.** Each package names the directories it owns;
  stay inside them. Packages that run at the same time own disjoint
  directories.
- **Small commits, one topic each, English messages.** The subject line
  starts with the package or area, for example
  `pr-store: <what the commit changes>` or `docs: <what changes>`. Explain the *why*
  in the body when it is not obvious.
- **Tests with the code.** A change that alters behaviour comes with tests
  that fail without it.

### Frozen contracts and spec change requests (SCR)

These are contracts between packages:

- everything in `spec/` (protocol, API, errors, labels, threat model, CDDL
  schemas, test vectors),
- the public API of `crates/pr-client`,
- `design/tokens.json`.

They are frozen from checkpoint G0 on (G0 is still open in 0.1.0-alpha.1),
and already today they change only through a **spec change request**: a file
`docs/scr/SCR-nn-short-title.md` that states

- the reason for the change,
- the affected work packages,
- the exact edits to `spec/` (and to `docs/08`, which takes precedence over
  `docs/03` and `docs/04`),
- the test vectors that change, and the new vector counts.

An SCR goes through the same critique as code and is merged **before** the
packages that depend on it. Look at
[`docs/scr/`](docs/scr/) for examples. A pull request that deviates from the
specification without an SCR is not merged.

### Persisted formats

Data that PassReach writes to disk must stay readable by every later
version (ADR 0699). Therefore:

- every persisted local and server structure carries a format version
  (SQLite `user_version` with an `application_id`, a version field in a
  serialised blob, the IndexedDB version);
- **any change to a persisted format ships with a tested migration**: a new
  step appended to the ordered `MIGRATIONS` list of the crate (never edit a
  released step), the version constant raised, and a test that opens a
  fixture written by the previous version and checks that its content
  survives. Commit the new version's fixture too (the `regenerate_*`
  tests write it), so the next change is tested against it;
- migrations run at open in one transaction: a failure leaves the file at
  its old version; a newer or foreign file is refused unchanged.

What is frozen at G0, and the check that guards it, is listed in
[`docs/G0-freeze.md`](docs/G0-freeze.md) (`just g0-freeze`).

### Build, critique, correct

Every package goes through this loop (plan §2.2):

1. **Build.** The author writes the code *and* its tests and meets the
   definition of done below.
2. **Critique.** A reviewer who did not write the change gets the package
   card, the relevant specification sections and the diff. The reviewer
   **runs everything themselves** (build, tests, and for user interfaces the
   app) and actively tries to break the result. Findings are graded:
   - *blocker*: the goal is missed, a security problem, or data loss;
   - *major*: a deviation from the specification or design, a missing test,
     poor usability;
   - *minor*: everything else.

   Packages marked 🔐 in the plan also get a **security critique** against
   [`docs/02-bedrohungsmodell.md`](docs/02-bedrohungsmodell.md) (English:
   [`spec/threat-model.md`](spec/threat-model.md)): which goals Z1–Z12 are
   affected, new attack surface, error paths fail closed, no secrets in logs,
   constant time where needed. Packages marked 🎨 also get a design critique
   against [`docs/09-design-system.md`](docs/09-design-system.md) §11 and a
   usability critique against [`docs/07-produkt-und-paritaet.md`](docs/07-produkt-und-paritaet.md) §3–4.
3. **Correct.** The author fixes all blockers and majors, then back to 2.
4. **End.** The loop ends when a round finds no blocker and no major. After
   four rounds without an end, the maintainer decides: split the package,
   change the specification (SCR), or record a deliberate deviation as an ADR.

The change is then rebased onto `main` (linear history). Reviews and their
outcome are recorded in the pull request and, for work packages, in
`docs/STATUS.md`.

Note for 0.1.0-alpha.1: the packages merged in the alpha sprint skipped
this loop by a recorded decision of the maintainer; their critique rounds
are pending (see `docs/STATUS.md`).

### Decisions and ADRs

Decide open questions yourself in this order of priority: security (the
goals of `docs/02`), then data preservation, then ease of use, then simple
code, then features. Record each such decision as a short ADR in
[`docs/adr/`](docs/adr/) (format and number ranges in its
[README](docs/adr/README.md)). When to ask the maintainer instead is
described in [GOVERNANCE.md](GOVERNANCE.md).

## Definition of done

Plan §2.3:

- The full gate `just ci` is green; affected test vectors pass natively
  **and** in WASM.
- `cargo clippy -D warnings`, `cargo fmt --check` and `cargo deny check`
  pass (all part of `just ci`).
- No new dependency without a cargo-vet record in `supply-chain/` (Rust) or a
  stated reason and an exact pin (npm, installed with
  `npm ci --ignore-scripts`; the lockfile changes only with a reason). All
  Rust dependency versions live in the root `Cargo.toml`.
- Core crates: `#![forbid(unsafe_code)]`, no `unwrap`/`expect`/`panic!`
  outside tests (enforced by Clippy lints), line coverage at least 85 %
  (90 % for `pr-crypto`, `pr-format`, `pr-vault`, `pr-account`).
- Public items are documented; user-facing text exists in German and English
  (`i18n/`, checked by `just i18n`).
- The pull request names the affected security goals of `docs/02` and every
  deviation from the specification (none without an SCR). The
  [pull request template](.github/pull_request_template.md) asks for both.

## Running the checks

All checks are `just` recipes, and CI (`.github/workflows/ci.yml`) runs the
same recipes, so a green local run predicts a green CI run.

```sh
just setup        # checks system tools, installs the pinned cargo and npm tools
just --list       # every recipe with a one-line description
just ci           # everything CI runs
```

`just ci` builds and tests the whole repository, including fuzzing, timing
tests, browser tests in Chromium and Firefox, and the vectors on four
targets. It takes about an hour on a fast machine. While you work, run the
checks for what you touch and leave the full `just ci` for the end:

| You touch | Run at least |
|---|---|
| any Rust code | `just fmt-check lint`, and `cargo nextest run -p <crate>` for the crates you change |
| coverage-relevant code | `just coverage` |
| `spec/` vectors or a format | `just vectors` |
| `crates/pr-crypto`, `.cargo/` or pr-crypto's dependencies | also `just crypto-diff crypto-timing crypto-fuzz simd-gate crypto-feature-gate` |
| a crate with targets in `crates/*/fuzz` (ADR 0760) | also `just fuzz-short`; one crate only: `PR_FUZZ_NIGHTLY=nightly-2026-12-10 tools/fuzz/fuzz.py run --seconds 300 --only pr-format`; after a change to a target, a fixture or a corpus `just fuzz-plants` |
| new or changed tests | `just red-probe` after committing: lists tests that are green without your change (a report; ADR 0701) |
| `apps/extension` | `just ext-build ext-lint ext-typecheck ext-test` |
| licences, lint configuration or user texts | `just reuse lint-config i18n` |

`just ext-test` serves the extension on `127.0.0.1:4173`; set
`PR_EXT_PORT=<port>` to run several checkouts at once. Known platform
limits (for example the x86_64 bring-up of two checks) are described in
[`docs/architecture/building-and-testing.md`](docs/architecture/building-and-testing.md).

## Pull requests

- Fill in the [template](.github/pull_request_template.md): what changes and
  why, the work package, the security goals touched, spec deviations and the
  SCR, the checks you ran with their result.
- Keep pull requests small. A pull request that mixes a refactoring with a
  behaviour change will be asked to split.
- Changes to the binding rules in the German design documents go through an
  SCR, like changes to `spec/` (the SCRs so far edited `docs/02`, `04`, `07`
  and `08`).

## Documentation

User documentation is in [`docs/handbook/`](docs/handbook/en/index.md)
(English and German), contributor documentation in
[`docs/architecture/`](docs/architecture/overview.md). The full index is
[`docs/README.md`](docs/README.md). A change that alters user-visible
behaviour updates the handbook in both languages; a change that alters a
component's state updates `docs/architecture/components.md`.
