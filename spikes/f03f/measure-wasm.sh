#!/usr/bin/env bash
# WASM size per backend: no_std cdylib, release profile (opt-level z, LTO), then wasm-opt -Oz.
# The build itself is the no_std proof: the cdylib has its own #[panic_handler],
# so any dependency that links std makes it fail.
set -euo pipefail
cd "$(dirname "$0")"
out=target/wasm-size
mkdir -p "$out"
base=0
printf '%-16s %10s %10s %10s %10s\n' variant rustc wasm-opt delta gzip
for v in baseline own minicbor ciborium ciborium-value; do
  feat=""
  [ "$v" != baseline ] && feat="--features $v"
  # shellcheck disable=SC2086
  cargo build -q -p wasm-size --release --target wasm32-unknown-unknown $feat
  install -m 644 target/wasm32-unknown-unknown/release/wasm_size.wasm "$out/$v.wasm"
  wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-mutable-globals \
    --enable-nontrapping-float-to-int --enable-multivalue --enable-reference-types \
    "$out/$v.wasm" -o "$out/$v.opt.wasm"
  raw=$(wc -c < "$out/$v.wasm" | tr -d ' ')
  opt=$(wc -c < "$out/$v.opt.wasm" | tr -d ' ')
  gz=$(gzip -9 -c "$out/$v.opt.wasm" | wc -c | tr -d ' ')
  [ "$v" = baseline ] && base=$opt
  printf '%-16s %10s %10s %10s %10s\n' "$v" "$raw" "$opt" "$((opt - base))" "$gz"
done
