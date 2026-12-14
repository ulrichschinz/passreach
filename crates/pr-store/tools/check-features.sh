#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Feature gate of pr-store (`just store-feature-gate`, ADR 0643), run from
# the repository root: the test-only features `suite` and `fault-injection`
# (the fault-injection feature can abort the process in the middle of a
# commit) never reach a production build. Resolves the normal and build
# dependency graph of every workspace crate except the browser harness
# pr-store-browser (dev-dependencies are test code), on the host and for
# wasm32-unknown-unknown. Positive control: the harness must show both.

set -euo pipefail

fail() {
    echo "store-feature-gate: FAIL: $*" >&2
    exit 1
}

wasm=wasm32-unknown-unknown
control="$(cargo tree -p pr-store-browser --target "$wasm" -e normal,build,features -i pr-store --locked)"
for feature in suite fault-injection; do
    grep -q "pr-store feature \"$feature\"" <<<"$control" ||
        fail "positive control (pr-store-browser) does not show $feature"
done
for target in host "$wasm"; do
    args=()
    [ "$target" = host ] || args=(--target "$target")
    production="$(cargo tree --workspace --exclude pr-store-browser ${args[@]+"${args[@]}"} -e normal,build,features -i pr-store --locked 2>/dev/null || true)"
    if grep -qE 'pr-store feature "(suite|fault-injection)"' <<<"$production"; then
        echo "$production" >&2
        fail "a production crate enables a test-only pr-store feature (target $target)"
    fi
done
echo "store-feature-gate: ok (suite and fault-injection only in pr-store-browser and pr-store's own tests)"
