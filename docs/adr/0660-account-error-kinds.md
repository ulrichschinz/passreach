# 0660 — Typed errors of pr-account

- Status: accepted
- Date: 2026-12-14
- Work package: C-03

## Context
The C-03 card demands that every chain manipulation gives a typed error,
and the spec vectors are passed when the implementation reports the
vector's `rule_id` or a rule of its `also_breaks` (ADR 0128 item 4). The
client must also tell "server untrusted" from "wrong password".

## Decision
- `ChainError { rule: ChainRule, seq }` for every chain check. `ChainRule`
  is finer than the spec rule ids where the client reacts differently
  (`Gap`, `Fork`, `AccountMismatch`, `PageLinked` all report
  `chain-page-linked`; `Rollback`, `GenesisMismatch`, `NotGenesis`,
  `MinSuite`, `TooLong` have no spec rule id). `ChainRule::spec_rule()`
  maps to the spec id.
- `AccountError` wraps chain errors, `pr_format::Rule` for the hash parts of
  request bodies, envelope errors (`EnvelopeNotAnchored` also covers a KDF
  downgrade, `WeakKdf`, `AccountMismatch`, one `Decrypt` for wrong password,
  ASK, code or a tampered envelope), grant and rotation errors, text and
  link errors. `rule_id()` gives the spec id; `server_untrusted()` says
  whether the account goes into `ServerUntrusted`.
- No variant carries secret or attacker-chosen bytes.

## Consequences
The vector tests compare `rule_id()` with `rule_id`/`also_breaks`; the
manipulation vectors (`tests/vectors/chain.json`) compare the `ChainRule`
name. C-07 maps `server_untrusted()` to its client state.
