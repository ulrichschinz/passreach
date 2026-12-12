#!/bin/sh
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
# One measurement round in every environment; results/<round>/*.json plus
# results/<round>/uptime.log (machine load before and after each run).
#   sh harness/run-all.sh <round> [runs=7]
# Needs: harness/build-wasm.sh done; apps/extension and tools/web-ext
# `npm ci --ignore-scripts`; Playwright Chromium + Firefox installed;
# macOS: tools/playwright-firefox-macos/setup.sh apps/extension;
# FIREFOX (default: /Applications/Firefox.app/Contents/MacOS/firefox).
set -eu
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."
ROUND="$1"; RUNS="${2:-7}"
IMPLS=rustcrypto_wipe,rust_argon2
FIREFOX="${FIREFOX:-/Applications/Firefox.app/Contents/MacOS/firefox}"
export FIREFOX
OUT="results/$ROUND"; mkdir -p "$OUT"
LOG="$OUT/uptime.log"
step() { # name command...
  name="$1"; shift
  echo "$name before: $(uptime)" >>"$LOG"
  "$@" >"$OUT/$name.json" 2>>"$OUT/stderr.log"
  echo "$name after:  $(uptime)" >>"$LOG"
  echo "done $name"
}
step native cargo run -q --release --example bench_native -- "$RUNS"
for v in base simd; do
  step "node-$v" node harness/node.mjs "target/wasm/$v.wasm" expected-tags.json "$RUNS" "rustcrypto_wipe,rustcrypto,rust_argon2"
  step "chromium-worker-$v" node harness/browser.mjs chromium "$v" "$RUNS" "$IMPLS"
  step "chromium-mv3-sw-$v" node harness/browser.mjs mv3 "$v" "$RUNS" "$IMPLS"
  step "firefox-worker-$v" node harness/browser.mjs firefox "$v" "$RUNS" "$IMPLS"
  step "firefox-mv3-ext-$v" node harness/firefox-ext.mjs "$v" "$RUNS" "$IMPLS"
done
