# Status

Working log of the implementation of `docs/05-implementierungsplan.md` (Wave A, target: checkpoints G2A and G3).
If your context starts fresh: read this file first, then continue with the first package that is not `done`.

States: `open` · `building` · `in critique` · `done`. Dates are ISO.

## Checkpoints

| Checkpoint | State | Date |
|---|---|---|
| G0 | open | |
| G1 | open | |
| G2A | open | |
| G3 | open | |

## Packages

| Package | State | Critique rounds | Open findings | Date |
|---|---|---|---|---|
| F-00 Tools | building | – | | 2026-12-11 |
| F-01 Repo and CI | building | 0 | | 2026-12-11 |
| F-02 Spec draft | building | 0 | | 2026-12-11 |
| F-03a ML-KEM primary | building | 0 | | 2026-12-11 |
| F-03b Composite signature | building | 0 | | 2026-12-11 |
| F-03c seal_to | building | 0 | | 2026-12-11 |
| F-03d Argon2id timings | open | | waits for F-01 (WASM + browser tooling) | |
| F-03e AEAD key commitment | building | 0 | | 2026-12-11 |
| F-03f Deterministic CBOR | building | 0 | | 2026-12-11 |
| F-03g Extension key holding | open | | waits for F-01 | |
| F-03h Field mark → popup | open | | waits for F-01 | |
| F-03i Passkey PRF unlock | open | | waits for F-01 | |
| F-04 Client contract + fake | open | | | |
| F-05 Server contract + mock | open | | | |
| F-06 Vector harness | open | | | |
| D-01 Design tokens + pattern book | open | | | |
| D-02 pr-sigil | open | | | |
| I-01 Languages | open | | | |
| T-03 Test sites | building | 0 | | 2026-12-11 |

Later packages are added when their batch starts (plan §10).

## Needs the home server / owner

Nothing yet.

## Prepared outward steps (not executed)

Nothing yet.
