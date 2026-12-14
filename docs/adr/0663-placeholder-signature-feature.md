# 0663 — Placeholder signatures behind a feature, real ones by default

- Status: accepted
- Date: 2026-12-14
- Work package: C-03

## Context
The spec vectors carry the placeholder signatures of ADR 0117
(`SHAKE256("passreach-mock-sig" ‖ 0x00 ‖ H(pub) ‖ label ‖ 0x00 ‖ msg)`), so
the handed-off rules (`chain-signature`, `chain-current-ik`, …) can only be
checked against them with a checker that recomputes those bytes. Real
composite signatures are randomised and slow for fuzzing.

## Decision
- Verification goes through the trait `SignatureCheck`, signing through
  `EntrySigner`. `Composite` (RFC 10073 through `pr-crypto`) is the only
  checker a shipped crate uses; `SigningKey` is an `EntrySigner`.
- `PlaceholderSignatures` and `PlaceholderKey` exist only with the feature
  `placeholder-signatures` (optional `shake` dependency, already vetted
  for `pr-crypto`), enabled by pr-account's own dev-dependency and its fuzz
  workspace.
- Real-signature coverage: `tests/vectors/chain.json` (40 cases) and the
  account, envelope and rotation tests use `Composite` with real keys.

## Consequences
When F-03b's real vectors replace the placeholders, only the checker in
`tests/handed_off.rs` changes. A check like pr-crypto's
`crypto-feature-gate` for this feature is not in the justfile (open
question for the coordinator).
