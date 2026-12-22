# ADR 0702: No branch and no address depends on a secret, checked with Valgrind

Date: 2026-12-22 · Status: accepted

## Context
The timing tests (ADR 0545) measure. They need a threshold, and they cannot
tell a branch on a secret in our code from an effect inside the CPU. On two
AMD processors of GitHub's runners they reported a difference between a
repeated and a changing key that stayed after the harness was corrected.
HKDF-SHA-512 alone showed it too (0.6 ns on EPYC 7763, 2 ns on 9V74); a
calculation of similar length without cryptography did not.

## Decision
- `crates/pr-crypto/tests/secret_flow.rs` runs the optimised code under
  Valgrind's memcheck with the secrets marked as undefined memory. Memcheck
  then reports every conditional jump and every address that depends on them
  (the method known as ctgrind). No noise, no threshold.
- Covered: HKDF-SHA-512 and the key derivation of the box (0 reports),
  `aead_open` (exactly the two public outcomes: commitment right, tag right),
  ML-KEM-1024 decapsulation of a valid and of a rejected ciphertext, from the
  expanded key with secret vector and `z` marked and on the production path
  from the seed with `z` marked (0 reports). A branch and a table look-up on a
  secret are the positive control.
- The client requests need a few instructions of inline assembly. They live
  in the test-only crate `pr-test-dit`, which is already an exception for
  `unsafe` (ADR 0547).
- `just crypto-secret-flow` runs in every CI run. It is not part of
  `just ci`, because it needs Valgrind and x86_64 Linux.
- Every check also asserts that its output depends on the marked secret.
  Without that, "0 reports" could mean that nothing was marked.
- In `timing.rs` the two tests that compare a repeated key with changing ones
  get a floor of 15 ns on Linux on AMD family 19h (Zen 3, Zen 4), where the
  residual was measured (largest value 11.3 ns). The floor applies to the
  statistic that crossed, raw or cropped. On every other CPU, and for all
  other tests, the rule has no floor.

## Consequences
- **Accepted loss:** on those AMD CPUs an effect below 15 ns in the two tests
  no longer fails the run. A branch or an address `secret_flow.rs` finds
  there. An instruction whose duration depends on its operands (a division by
  or of a secret) it does not find; below 15 ns only a run on another CPU
  does. GitHub picks the CPU, so one run may miss what the nightly runs find.
  A planted division of about 16 ns showed this gap in the review of an
  earlier version, which had a floor of 30 ns on all of x86_64.
- The cause of the residual is not known. Against a pure operand effect
  speaks that the keys are the same in every process, but the sign in
  `aead_open` is not.
- To use the residual, an attacker would have to measure on the user's own
  computer while a box is opened with a wrong key, and would learn whether a
  key was used again. We know of no way from there to a key.

## Open items
1. The cause of the residual on Zen 3 and Zen 4.
2. No check that the covered code has no division on secrets.
3. Not covered: signatures (ML-DSA signing rejects by design and needs
   declassified values), P-384 key agreement, ML-KEM key generation and
   encapsulation and the seed half `d` (the public matrix comes from it),
   Argon2id (data-dependent by design in its second half).
4. aarch64 and WASM are not covered.
5. Valgrind does not know every CPU feature, so the code paths for newer
   instruction sets may differ from the ones checked.

## Measurements
Runs of a throwaway branch on GitHub Actions (kept for a limited time):
ten runners with the old harness 51172123730, old and new side by side
51179222062, single experiments 51181183976, first run under Valgrind
51182314403.
