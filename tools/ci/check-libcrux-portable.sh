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
# Positive control: the same binary built with both variables set to 0 in a
# separate target directory must contain SIMD symbols, otherwise the pattern
# or the demangler is broken and the gate would pass vacuously. On targets
# without a libcrux SIMD backend (anything but aarch64 and x86_64) the
# control is skipped.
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

pattern='neon|simd128|simd256|avx2|simd::arm64|uint64x2'
# libcrux-platform's CPU feature probes are named after the backends but
# contain no SIMD code; they are linked in every build.
probes='libcrux_platform::platform::simd(128|256)_support'
example=simd_gate
matches() { nm -C "$1" | grep -E "$pattern" | grep -vE "$probes" || true; }
count() { matches "$1" | grep -c . || true; }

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
    echo "simd-gate: positive control (SIMD allowed): $n_control symbols match /$pattern/"
    if [[ "$n_control" -eq 0 ]]; then
        echo "simd-gate: FAIL: the control has no SIMD symbols; the gate cannot detect SIMD code" >&2
        exit 1
    fi
else
    echo "simd-gate: $arch has no libcrux SIMD backend; positive control skipped"
fi

n_portable="$(count "$portable")"
echo "simd-gate: workspace build: $n_portable symbols match /$pattern/"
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
        on="$(cargo tree "${args[@]}" | grep -E 'libcrux-[a-z0-9-]+ feature "simd(128|256)"' || true)"
        if [[ -n "$on" ]]; then
            echo "$on" | sort -u | head -5 >&2
            echo "simd-gate: FAIL: a libcrux SIMD Cargo feature is enabled ($manifest, target ${target:-host})" >&2
            exit 1
        fi
    done
done
echo "simd-gate: no libcrux simd128/simd256 Cargo feature in the workspace or fuzz graphs (host, wasm32)"
echo "simd-gate: ok, libcrux is portable-only"
