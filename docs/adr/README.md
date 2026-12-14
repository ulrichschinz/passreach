# Architecture decision records

Short records of decisions taken during implementation, as required by
`docs/05-implementierungsplan.md` §2.4. Decisions of the project owner and of
the plan itself stay in `docs/06-entscheidungen.md`; an ADR must not
contradict part A of that document.

## Format

One file per decision, `NNNN-short-title.md`, in English, at most one page:

```markdown
# NNNN — Title

- Status: accepted | superseded by NNNN
- Date: YYYY-MM-DD
- Work package: F-01

## Context
What was unclear, and what forced a decision.

## Decision
What we do.

## Consequences
What follows, including what becomes harder and what was rejected.
```

An accepted ADR is not edited afterwards except for its status line; a
changed decision gets a new ADR that supersedes the old one.

## Number ranges

Ranges keep parallel work packages from colliding on numbers.

| Range | Area |
|---|---|
| 0001–0099 | Repository, build, CI, tooling, licensing |
| 0100–0199 | Specification (`spec/`) |
| 0200–0299 | Test sites (`tests/sites/`) |
| 0300 and up | Assigned later by the coordinator |
| 0500–0519 | Server API contract and mock server (F-05) |
| 0600–0619 | Extension shell (E-00) |

Take the next free number in your range.
