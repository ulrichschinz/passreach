# 0112 — Password-envelope parameters: chain anchor replaces "highest seen value"

- Status: accepted
- Date: 2026-12-11
- Work package: F-02

## Context
`02` (BW07) and `03` §3.2 protect KDF parameters with a fixed lower bound **and** a
locally remembered highest value. `08` §3.1 drops the highest-value rule: a client uses an
envelope only if its hash equals the latest `pw_envelope_hash` entry of the chain.

## Decision
`08` wins. `spec/protocol.md` and `spec/threat-model.md` state: fixed client lower bound
(m ≥ 64 MiB, t ≥ 3, p = 1) plus chain anchor; no "highest seen" state. The English threat
model notes the change in the BW07 row.

## Consequences
Lowering parameters for a weak device is possible, but only by an unlocked device of the
account through a signed chain entry. A server cannot downgrade.
