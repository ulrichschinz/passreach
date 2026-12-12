#!/bin/sh
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
# Builds target/wasm/base.wasm (plain wasm32) and target/wasm/simd.wasm (+simd128).
set -eu
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."
T=wasm32-unknown-unknown
cargo build -q --release --lib --target $T
RUSTFLAGS="-C target-feature=+simd128" cargo build -q --release --lib --target $T --target-dir target/simd
mkdir -p target/wasm
cp target/$T/release/f03d_argon2.wasm target/wasm/base.wasm
cp target/simd/$T/release/f03d_argon2.wasm target/wasm/simd.wasm
ls -l target/wasm/*.wasm
