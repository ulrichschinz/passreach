#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# A release build of the WASM bindings must not contain the fake client
# (ADR 0576): no fake constructor, no sample credentials, no sample vault.
# Usage: tools/ci/check-no-fake.sh <wasm-bindgen output dir>
#        tools/ci/check-no-fake.sh --expect-fake <wasm-bindgen output dir>
# The second form is the control for the fake build: it passes only if all
# three files exist and every marker is found, so a marker list that no
# longer matches the fake fails loudly instead of passing by accident.

set -euo pipefail
export LC_ALL=C
expect=0
if [ "${1:-}" = "--expect-fake" ]; then
    expect=1
    shift
fi
dir="$1"
# Strings that only the fake contains and that survive into its WASM
# build: its master password, emergency kit, simulated pairing link,
# export stand-in, sample device name and the generated `WasmClient.fake`
# binding. (Strings the optimiser folds into code, such as the invitation
# tokens, or drops, such as the neutral sample JSON, are no markers; the
# --expect-fake control catches such a list going stale.)
markers=(
    "correct horse battery staple"
    "FAKE-KIT2"
    "FAKEPAIRINGSECRET"
    "PRX1-FAKE"
    "Firefox on this computer"
    "wasmclient_fake"
    "fakePassword"
)
files=("$dir"/pr_wasm_bg.wasm "$dir"/pr_wasm.js "$dir"/pr_wasm.d.ts)
for f in "${files[@]}"; do
    [ -f "$f" ] || { echo "check-no-fake: missing $f" >&2; exit 1; }
done
status=0
if [ "$expect" -eq 1 ]; then
    for m in "${markers[@]}"; do
        if ! grep -aqF -- "$m" "${files[@]}"; then
            echo "check-no-fake: marker '$m' not found in the fake build $dir" >&2
            status=1
        fi
    done
    # The constructor's binding is in the wasm module and in the JS glue.
    for f in "$dir"/pr_wasm_bg.wasm "$dir"/pr_wasm.js; do
        if ! grep -aqF -- "wasmclient_fake" "$f"; then
            echo "check-no-fake: fake constructor missing in $f" >&2
            status=1
        fi
    done
    if [ "$status" -eq 0 ]; then
        echo "check-no-fake: every fake marker found in $dir"
    fi
    exit "$status"
fi
for f in "${files[@]}"; do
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
