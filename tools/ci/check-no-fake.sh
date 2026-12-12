#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# A release build of the WASM bindings must not contain the fake client
# (ADR 0576): no fake constructor, no sample credentials, no sample vault.
# Usage: tools/ci/check-no-fake.sh <wasm-bindgen output dir>

set -euo pipefail
export LC_ALL=C
dir="$1"
# Strings that only the fake contains: its master password, emergency kit,
# links, sample names and the generated `WasmClient.fake` binding.
markers=(
    "correct horse battery staple"
    "FAKE-KIT2"
    "FAKEINVITEVALID"
    "FAKEPAIRINGSECRET"
    "PRX1-FAKE"
    "passreach-sample-vault"
    "Firefox on this computer"
    "wasmclient_fake"
    "fakePassword"
)
status=0
for f in "$dir"/pr_wasm_bg.wasm "$dir"/pr_wasm.js "$dir"/pr_wasm.d.ts; do
    [ -f "$f" ] || { echo "check-no-fake: missing $f" >&2; exit 1; }
    for m in "${markers[@]}"; do
        if grep -aqF -- "$m" "$f"; then
            echo "check-no-fake: '$m' found in $f" >&2
            status=1
        fi
    done
done
if [ "$status" -eq 0 ]; then
    echo "check-no-fake: no fake markers in $dir"
fi
exit "$status"
