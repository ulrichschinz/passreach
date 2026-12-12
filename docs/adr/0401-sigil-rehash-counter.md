# 0401 — Encoding of the sigil rehash counter

- Status: accepted
- Date: 2026-12-12
- Work package: D-02

## Context
`09` §5 step 5: "if fewer than 3 edges are set, rehash with an appended
counter". The encoding, the range and what happens when the counter runs
out are not defined. About 22.7 % of keys (29 of 128 edge patterns) need at
least one rehash, so the encoding is visible in practice.

## Decision
- Attempt 0 is the plain digest of ADR 0400.
- Attempt `c` for `c = 1, 2, …, 255` hashes the same input followed by
  `0x00 ‖ c`, where `c` is one byte:
  `SHA-512("passreach/v1/sigil" ‖ 0x00 ‖ kind ‖ 0x00 ‖ key ‖ 0x00 ‖ c)`.
  The home seal does the same after its seed.
- The first attempt with at least three independent edges is used whole.
- If all 256 attempts fail (probability about 0.227^256 ≈ 10^-165 for
  3×3), the digest of attempt 255 is used with the first three edge bits
  forced on. The code never panics or loops without bound.

## Consequences
The appended bytes are not length-delimited, so key `K` at attempt `c` and
key `K ‖ 0x00 ‖ c` at attempt 0 hash the same input. A domain name or
package name cannot contain `0x00`, and item ids have a fixed length, so
the case cannot arise between real inputs; and sigils are not a security
feature (crate docs), so this was preferred over changing the attempt-0
format that `09` fixes. A one-byte counter is enough by a wide margin.
