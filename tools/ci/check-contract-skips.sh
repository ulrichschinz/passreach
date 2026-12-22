#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Self-check of the contract harness (ADR 0506): a run against a server that
# lacks capabilities must not be green. Starts `pr-mock-server --no-admin`
# (no /mock/* control, so most tests must skip) and checks that
#   1. `tools/ci/contract.sh <url>` fails and reports "N of M tests skipped"
#      with N > 0, and
#   2. the same run passes only with PASSREACH_CONTRACT_ALLOW_SKIP=1, still
#      reporting the skips.
# Usage: tools/ci/check-contract-skips.sh

set -euo pipefail
export LC_ALL=C
here="$(cd "$(dirname "$0")" && pwd)"

cargo build --locked -q -p pr-mock-server
target="$(cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
bin="$target/debug/pr-mock-server"

out="$(mktemp)"
log="$(mktemp)"
"$bin" --no-admin --listen 127.0.0.1:0 >"$out" 2>&1 &
mock=$!
trap 'kill "$mock" 2>/dev/null || true; wait "$mock" 2>/dev/null || true; rm -f "$out" "$log"' EXIT

url=""
for _ in $(seq 1 100); do
    url="$(sed -n 's/^base URL *//p' "$out")"
    [ -n "$url" ] && break
    kill -0 "$mock" 2>/dev/null || { cat "$out"; echo "check-contract-skips: the mock did not start"; exit 1; }
    sleep 0.1
done
[ -n "$url" ] || { echo "check-contract-skips: no base URL from the mock"; exit 1; }

fail() {
    echo "check-contract-skips: $1"
    tail -n 40 "$log"
    exit 1
}

# 1. Without permission to skip the run must fail and name the skips.
if (unset PASSREACH_CONTRACT_ALLOW_SKIP; "$here/contract.sh" "$url") >"$log" 2>&1; then
    fail "a run against a --no-admin mock was green"
fi
line="$(grep '^contract: [0-9]* of [0-9]* tests skipped' "$log" | tail -n 1)" || true
[ -n "$line" ] || fail "no skip summary"
skipped="$(echo "$line" | sed 's/^contract: \([0-9]*\) of.*/\1/')"
[ "$skipped" -gt 0 ] || fail "no test skipped against a --no-admin mock: $line"
echo "check-contract-skips: not green without permission ($line)"

# 2. With explicit permission it passes, and still reports the skips.
PASSREACH_CONTRACT_ALLOW_SKIP=1 "$here/contract.sh" "$url" >"$log" 2>&1 || fail "the run failed although skips were allowed"
line2="$(grep '^contract: [0-9]* of [0-9]* tests skipped' "$log" | tail -n 1)" || true
[ "$line2" = "$line" ] || fail "different skip summary with permission: $line2"
echo "check-contract-skips: green only with PASSREACH_CONTRACT_ALLOW_SKIP=1 ($line2)"
