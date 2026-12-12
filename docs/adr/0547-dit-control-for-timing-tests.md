# 0547 — Timing tests get an Arm DIT control through a test-only helper crate with one `unsafe` exception

- Status: accepted
- Date: 2026-12-12
- Work package: C-01 (fix round 1, critique round 1 major 2)

## Context
The C-01 security critique (round 1) found a replicable timing effect in
`aead_open` with a low-entropy wrong key (every byte 0x08) against random
keys: about 1 ns of 1050 ns on an Apple M5, growing with √n, and gone when
Arm's Data-Independent Timing bit (DIT, FEAT_DIT, Armv8.4) is set. To tell
an operand-value effect of the CPU apart from a data-dependent branch or
memory access in our code, the timing tests need a run with DIT on.

Setting DIT needs `msr DIT, #imm`, which safe Rust cannot emit. ADR 0002
forbids `unsafe` in every crate root (`#![forbid(unsafe_code)]`, checked by
`just lint-config`), `just lint` adds `-F unsafe_code` on the command line,
and the lint-config check also refuses any `allow(unsafe_code)` in a file
under a crate's directory, so a test binary inside `crates/pr-crypto` cannot
hold the instruction either. The only existing exception is `pr-wasm`
(`#![deny(unsafe_code)]` for generated bindings).

## Decision
- New workspace crate `tools/test-dit` (`pr-test-dit`): `supported()`,
  `set(on)`, `get()` for the calling thread. It is the second documented
  exception: crate root `#![deny(unsafe_code)]`, two item-level
  `#[allow(unsafe_code, reason = …)]` blocks around one `msr` and one `mrs`
  instruction each, both after `is_aarch64_feature_detected!("dit")`. No
  dependencies. On other architectures, or without FEAT_DIT, every function
  reports "unsupported" and changes nothing.
- `tools/ci/check-lint-config.sh` lists `pr-test-dit` next to `pr-wasm`;
  `just lint` runs both without `-F unsafe_code` and with `-D warnings`.
- `pr-test-dit` is only a dev-dependency of `pr-crypto`;
  `just crypto-feature-gate` fails if any crate depends on it through a
  normal or build dependency.
- Use in `crates/pr-crypto/tests/timing.rs` (ADR 0545): the known
  low-entropy-key class always gets a DIT-on run on aarch64 with FEAT_DIT,
  held to the full decision rule; `just crypto-timing-dit`
  (`PR_CRYPTO_TIMING_DIT=on`) repeats every timing test with DIT on.
  The test clears DIT again on drop.

## Consequences
- The control runs only on aarch64 with FEAT_DIT (Apple M1 and later,
  Neoverse V1/N2 and later). The ubuntu x86_64 CI runner prints
  "DIT control skipped"; x86's equivalent (DOITM) needs a kernel MSR write
  and is out of reach of a test.
- Production code never sets DIT: browsers and WASM engines do not, and a
  native client setting it would protect only its own thread. Whether
  native clients should set DIT around secret-dependent code is a
  separate decision (SCR-07 item 7).
- Rejected: an excluded crate with its own lockfile (like the fuzz crate)
  to avoid the lint exception. It would hide the `unsafe` from the lint
  checks instead of documenting it, and need a second supply-chain store.
