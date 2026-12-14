<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

# Governance

PassReach is a young project with a single maintainer. This document says
who decides what, how decisions are recorded, and how this may change. The
working rules it builds on are in
[`docs/05-implementierungsplan.md`](docs/05-implementierungsplan.md) §2
(German); [CONTRIBUTING.md](CONTRIBUTING.md) is their English summary.

## Roles

| Role | Who | Rights and duties |
|---|---|---|
| **Maintainer** | the project owner, for now the only one | Merges to `main`, makes the owner decisions listed below, approves releases, handles security reports ([SECURITY.md](SECURITY.md)) and Code of Conduct reports ([CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)) |
| **Reviewer** (critic) | anyone who did not write the change and runs it themselves | Grades findings as blocker, major or minor ([CONTRIBUTING.md](CONTRIBUTING.md#build-critique-correct)); a change is merged only after a round without blockers and majors |
| **Contributor** | anyone who sends a signed-off change | Decides open questions inside their change by the priority order below and records them as ADRs |

New maintainers may be added by the maintainer once the project has regular
contributors; the addition and the rules for several maintainers (for
example how they reach agreement) will be recorded here first.

## How decisions are made

### Decisions a contributor takes alone

Open questions are decided without asking, in this order of priority
(plan §2.4):

1. security (the goals Z1–Z12 of
   [`docs/02-bedrohungsmodell.md`](docs/02-bedrohungsmodell.md), English
   in [`spec/threat-model.md`](spec/threat-model.md)),
2. data preservation,
3. ease of use,
4. simple code,
5. features.

Each such decision is written down as a short ADR in
[`docs/adr/`](docs/adr/) and reviewed with the change.

### Decisions that need the maintainer

Ask the maintainer (in the issue or pull request) **only** when

- a change would deviate from a decision already taken in part A of
  [`docs/06-entscheidungen.md`](docs/06-entscheidungen.md) (for example the
  licences, D-01, or the Account Secret Key, D-03);
- a step acts outside the repository: publishing, registering names or
  accounts, spending money;
- a security goal of `docs/02` seems unreachable.

The maintainer also decides when a change does not converge: after four
critique rounds without an end, the maintainer splits the package, changes
the specification (SCR), or accepts a deliberate deviation recorded as an
ADR (plan §2.2). Open owner decisions are listed in
[`docs/STATUS.md`](docs/STATUS.md) ("Needs the home server / owner") and in
the "Pending owner decisions" section of the SCR concerned; until decided,
the documented default applies.

## Where decisions are recorded

| Record | Content | Rules |
|---|---|---|
| [`docs/06-entscheidungen.md`](docs/06-entscheidungen.md) (German) | Owner decisions (part A, `D-nn`) and the architecture decisions of the plan (part B) | Changed only by the maintainer |
| [`docs/adr/`](docs/adr/) | Architecture decision records taken during implementation, one page each, in English | Format and number ranges in [`docs/adr/README.md`](docs/adr/README.md). An accepted ADR is not edited except for its status line; a changed decision gets a new ADR that supersedes the old one. An ADR must not contradict part A of `docs/06` |
| [`docs/scr/`](docs/scr/) | Spec change requests: every change to a frozen contract (`spec/`, the public API of `crates/pr-client`, `design/tokens.json`) | Reason, affected packages, edits, changed vectors; reviewed like code and merged before the packages that depend on it |
| [`docs/STATUS.md`](docs/STATUS.md) | State of every work package and checkpoint, critique rounds, open findings, decisions waiting for the maintainer | Updated with every merge of a work package |

## Releases

No release has been published yet. The current state is the alpha
0.1.0-alpha.1 (see [CHANGELOG.md](CHANGELOG.md)); it has had no external
audit and its sprint packages no critique. Signed and reproducible releases
(goal Z9) and the external audit before 1.0 (checkpoint G5) are planned, see
[ROADMAP.md](ROADMAP.md).

## Licences and contributions

Contributions are accepted under the licence of the files they touch, with a
DCO sign-off and without a CLA (decisions D-01 and D-17, details in
[CONTRIBUTING.md](CONTRIBUTING.md#licences)). Without a CLA the project
holds no rights beyond those licences.

## Changing this document

Changes to this document are made by pull request and merged by the
maintainer.
