# 0523 — Secret bytes in pr-format are best-effort wiped

- Status: accepted
- Date: 2026-12-12
- Work package: C-02

## Context
Some wire structures carry secrets in clear inside an already encrypted
container: device keys, PIN and PRF slots after opening, passkey private
keys in an item body, pairing payloads. `pr-format` is `no_std`, forbids
`unsafe` and has no runtime dependency (ADR 0306), so it cannot use
`zeroize` or volatile writes.

## Decision
Fixed-size secrets are `Secret<N>`, variable ones `SecretBytes`. Both print
no bytes in `Debug`, compare without stopping at the first difference, and
fill their bytes with zero on drop behind `core::hint::black_box`. This is
documented as best effort.

## Consequences
- Copies made during decode/encode (the input slice, the output `Vec`,
  reallocations) are not wiped; the caller owns those buffers.
- Long-lived keys move into `pr-crypto`'s zeroizing types right after
  decoding; `pr-format` values holding secrets are short-lived.
- SEC-02 (memory residue tests) measures the real residue.
