# 0542 — libcrux portable-only also on x86_64 (`LIBCRUX_DISABLE_SIMD256`)

- Status: accepted
- Date: 2026-12-12
- Work package: C-01

## Context
ADR 0301 builds libcrux-ml-kem portable-only on aarch64
(`LIBCRUX_DISABLE_SIMD128=1`) because the NEON backend is unproven, and
leaves the AVX2 decision for x86_64 open (open item 1). Developers and CI
runners are x86_64 as well as aarch64; Android has x86_64 ABIs.

## Decision
- `.cargo/config.toml` sets both `LIBCRUX_DISABLE_SIMD128` and
  `LIBCRUX_DISABLE_SIMD256` to `1` with `force = true`, so a shell variable
  cannot switch SIMD back on. Every native build uses the fully proven
  portable backend, the same code that runs in WASM.
- `just simd-gate` (`tools/ci/check-libcrux-portable.sh`, in CI) builds an
  example that links pr-crypto, demangles its symbols and fails on
  `neon|simd128|simd256|avx2|simd::arm64|uint64x2`; libcrux-platform's two
  CPU probe functions are named after the backends but contain no SIMD code
  and are excluded. Positive control: the same example built with both
  variables set to `0` in a separate target directory must match (23
  symbols on aarch64), otherwise the gate fails.
- Amendment 2026-12-15: on x86_64 the gate allows RustCrypto keccak's
  runtime-dispatched AVX2 symbols (`keccak::x86_avx2::*` and the
  `_mm256_*` intrinsics keccak calls) and nothing else that is SIMD; the
  pattern also covers `libcrux_intrinsics::arm64`, and the control must
  show libcrux symbols of the host's backend (18 refused symbols on
  x86_64). Details: ADR 0301, amendment of the same date.

## Consequences
Until the AVX2 backend's proof status is established and measured, x86_64
pays the portable cost (decapsulation about 1.8× slower on aarch64; far
below 1 ms). Revisiting needs its own ADR with KATs, the differential test
and the timing test on x86_64 (ADR 0301 open item 1).
