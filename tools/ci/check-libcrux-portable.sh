#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# SIMD gate for libcrux-ml-kem (ADR 0301, ADR 0542): native builds must use
# the portable backend only. .cargo/config.toml sets LIBCRUX_DISABLE_SIMD128
# and LIBCRUX_DISABLE_SIMD256; this script proves that the setting reaches
# libcrux's build scripts by inspecting the *demangled* symbols of a binary
# that links pr-crypto (v0-mangled names contain "instantiations4neon", so a
# check on raw names would always pass).
#
# Which symbols count: every symbol matching the SIMD pattern fails the gate,
# except a narrow allowlist for RustCrypto `keccak` (via sha3), which is not
# libcrux and is outside ADR 0301: on x86_64 it always compiles an AVX2
# backend that it selects at run time with cpufeatures, so its module
# (`keccak::x86_avx2::*`) and the `core::core_arch::x86::avx2::_mm256_*`
# intrinsics its source calls are in every x86_64 build. Symbols that name
# libcrux are never allowed. Intrinsics outside the keccak list still fail,
# because libcrux's `libcrux_intrinsics::avx2` wrappers are inlined and leave
# only bare `core::core_arch` names behind (e.g. `_mm256_madd_epi16`). If a
# keccak update calls a new intrinsic, the gate fails until the list below is
# extended after checking the keccak source.
#
# Positive control: the same binary built with both variables set to 0 in a
# separate target directory must fail the classification and contain
# libcrux-named symbols of this architecture's backend (avx2/simd256 on
# x86_64, neon/simd128 on aarch64), otherwise the pattern or the demangler
# is broken and the gate would pass vacuously. On targets without a libcrux
# SIMD backend (anything but aarch64 and x86_64) the control is skipped.
# Self-test: before building, fixed sample lines check the classification
# (keccak allowed; libcrux paths, NEON, and libcrux-only intrinsics refused).
#
# The variables are only half of it: libcrux-ml-kem, -sha3, -intrinsics
# (and the oracle libcrux-ml-dsa) also have Cargo features `simd128` and
# `simd256` that select the backends. A second check resolves the feature
# graph of the whole workspace and of the fuzz workspace, on the host and
# for wasm32, and fails if any libcrux crate has one of them on (C-01
# critique round 1, minor 6). Its positive control: the features must exist
# in the libcrux manifests, otherwise the pattern is stale.
# Run from the repository root (`just simd-gate`).

set -euo pipefail
export LC_ALL=C

# libcrux_intrinsics::arm64 (the NEON wrappers) names neither "neon" nor a
# vector type, so its module path is listed explicitly.
pattern='neon|simd128|simd256|avx2|simd::arm64|uint64x2|libcrux_intrinsics::arm64'
# libcrux-platform's CPU feature probes are named after the backends but
# contain no SIMD code; they are linked in every build.
probes='libcrux_platform::platform::simd(128|256)_support'
example=simd_gate
# RustCrypto keccak 0.2.x, src/backends/x86*: runtime-dispatched AVX2 (see above).
keccak_avx2='^(keccak::x86_avx2::|core::core_arch::x86::avx2::_mm256_(and_si256|cmpeq_epi64|extract_epi64|loadu_si256|movemask_epi8|or_si256|permute2x128_si256|set_epi64x|set1_epi64x|setzero_si256|sll_epi64|srl_epi64|storeu_si256|unpackhi_epi64|unpacklo_epi64|xor_si256)(::<[0-9]+>)?$)'
# Reads demangled names (one per line, no address) on stdin; prints those that fail.
refused() {
    local simd
    simd="$(grep -E "$pattern" | grep -vE "$probes" || true)"
    [[ -n "$simd" ]] || return 0
    { grep -E 'libcrux' <<<"$simd" || true; grep -vE 'libcrux' <<<"$simd" | grep -vE "$keccak_avx2" || true; } | sort -u
}
names() { nm -C "$1" | sed -E 's/^[0-9a-fA-F ]+ [A-Za-z?-] //'; }
matches() { names "$1" | refused; }
count() { matches "$1" | grep -c . || true; }

# Self-test of the classification.
selftest_allowed='keccak::x86_avx2::STORAGE
keccak::x86_avx2::init_get::init_inner
core::core_arch::x86::avx2::_mm256_xor_si256
core::core_arch::x86::avx2::_mm256_permute2x128_si256::<32>
libcrux_platform::platform::simd256_support'
selftest_refused='libcrux_ml_kem::ind_cca::instantiations::avx2::decapsulate_avx2::<4, 3168>
<libcrux_sha3::avx2::x4::incremental::KeccakState as core::ops::drop::Drop>::drop
libcrux_sha3::generic_keccak::simd128::keccak2::<136, 31>
libcrux_ml_kem::ind_cca::instantiations::neon::encapsulate::<4, 1568>
libcrux_intrinsics::arm64::_vld1q_u64
core::core_arch::x86::avx2::_mm256_madd_epi16
core::core_arch::x86::avx2::_mm256_shuffle_epi8
core::core_arch::aarch64::neon::vld1q_u64
keccak::x86_avx2::f<libcrux_sha3::simd256::State>'
if [[ -n "$(refused <<<"$selftest_allowed")" ]]; then
    refused <<<"$selftest_allowed" >&2
    echo "simd-gate: FAIL: self-test: allowed sample symbols are refused" >&2
    exit 1
fi
n_selftest="$(refused <<<"$selftest_refused" | grep -c . || true)"
if [[ "$n_selftest" -ne "$(grep -c . <<<"$selftest_refused")" ]]; then
    echo "simd-gate: FAIL: self-test: only $n_selftest of the libcrux/NEON sample symbols are refused" >&2
    exit 1
fi
echo "simd-gate: self-test ok (keccak AVX2 allowed, $n_selftest libcrux/NEON/libcrux-only samples refused)"

cargo build -p pr-crypto --example "$example" --locked --quiet
portable="target/debug/examples/$example"
"$portable" >/dev/null

arch="$(uname -m)"
if [[ "$arch" == "arm64" || "$arch" == "aarch64" || "$arch" == "x86_64" ]]; then
    cargo build -p pr-crypto --example "$example" --locked --quiet \
        --target-dir target/simd-gate-control \
        --config 'env.LIBCRUX_DISABLE_SIMD128.value="0"' --config 'env.LIBCRUX_DISABLE_SIMD128.force=true' \
        --config 'env.LIBCRUX_DISABLE_SIMD256.value="0"' --config 'env.LIBCRUX_DISABLE_SIMD256.force=true'
    control="target/simd-gate-control/debug/examples/$example"
    n_control="$(count "$control")"
    echo "simd-gate: positive control (SIMD allowed): $n_control symbols refused"
    if [[ "$n_control" -eq 0 ]]; then
        echo "simd-gate: FAIL: the control has no SIMD symbols; the gate cannot detect SIMD code" >&2
        exit 1
    fi
    if [[ "$arch" == "x86_64" ]]; then backend='avx2|simd256'; else backend='neon|simd128|arm64'; fi
    n_backend="$(matches "$control" | grep -E 'libcrux' | grep -cE "$backend" || true)"
    if [[ "$n_backend" -eq 0 ]]; then
        echo "simd-gate: FAIL: the control has no libcrux symbol of the $arch backend (/$backend/); the gate cannot detect it" >&2
        exit 1
    fi
else
    echo "simd-gate: $arch has no libcrux SIMD backend; positive control skipped"
fi

n_portable="$(count "$portable")"
n_keccak="$(names "$portable" | grep -E "$pattern" | grep -vE 'libcrux' | grep -cE "$keccak_avx2" || true)"
echo "simd-gate: workspace build: $n_portable symbols refused ($n_keccak RustCrypto keccak AVX2 symbols allowed)"
if [[ "$n_portable" -ne 0 ]]; then
    matches "$portable" | head -5 >&2
    echo "simd-gate: FAIL: libcrux SIMD code in the workspace build (.cargo/config.toml not applied?)" >&2
    exit 1
fi

# Cargo features.
declared="$(cargo metadata --format-version 1 --locked | jq -r '.packages[] | select(.name | test("^libcrux-(ml-kem|sha3|intrinsics)$")) | .features | keys[]' | grep -cE '^simd(128|256)$' || true)"
if [[ "$declared" -lt 6 ]]; then
    echo "simd-gate: FAIL: libcrux-ml-kem/-sha3/-intrinsics no longer declare simd128/simd256 ($declared found); update the feature check" >&2
    exit 1
fi
for manifest in Cargo.toml crates/pr-crypto/fuzz/Cargo.toml; do
    for target in "" wasm32-unknown-unknown; do
        args=(--manifest-path "$manifest" -e features --locked)
        [[ -z "$target" ]] || args+=(--target "$target")
        [[ "$manifest" != Cargo.toml ]] || args+=(--workspace)
        # Separate step: a failing `cargo tree` (e.g. a stale lockfile) must
        # fail the gate, not read as "no feature found".
        tree="$(cargo tree "${args[@]}")"
        on="$(grep -E 'libcrux-[a-z0-9-]+ feature "simd(128|256)"' <<<"$tree" || true)"
        if [[ -n "$on" ]]; then
            echo "$on" | sort -u | head -5 >&2
            echo "simd-gate: FAIL: a libcrux SIMD Cargo feature is enabled ($manifest, target ${target:-host})" >&2
            exit 1
        fi
    done
done
echo "simd-gate: no libcrux simd128/simd256 Cargo feature in the workspace or fuzz graphs (host, wasm32)"
echo "simd-gate: ok, libcrux is portable-only"
