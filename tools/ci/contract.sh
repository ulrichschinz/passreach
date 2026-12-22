#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Runs the API contract tests (tests/api-contract, ADR 0506).
# Usage: tools/ci/contract.sh [url]
#
# Without a URL every test starts its own in-process mock. With a URL the
# suite runs serially against that server. Either way a test that skips for
# a missing capability FAILS, unless PASSREACH_CONTRACT_ALLOW_SKIP=1 is set;
# the run always ends with the line "contract: N of M tests skipped", so a
# green run against a server that cannot do much is impossible to miss.

set -euo pipefail
export LC_ALL=C
url="${1:-}"

skip_dir="$(mktemp -d)"
log="$(mktemp)"
trap 'rm -rf "$skip_dir" "$log"' EXIT
export PASSREACH_CONTRACT_SKIP_DIR="$skip_dir"

# No colour: the summary line is read below, and CI sets CARGO_TERM_COLOR=always.
args=(nextest run -p pr-api-contract --locked --no-fail-fast --color never)
if [ -n "$url" ]; then
    export PASSREACH_CONTRACT_URL="$url"
    args+=(--test-threads 1)
else
    unset PASSREACH_CONTRACT_URL
fi

status=0
cargo "${args[@]}" 2>&1 | tee "$log" || status=$?

skipped="$(find "$skip_dir" -type f | wc -l | tr -d ' ')"
total="$(sed -n 's/.*Summary .* \([0-9][0-9]*\) tests\{0,1\} run:.*/\1/p' "$log" | tail -n 1)"
total="${total:-?}"
echo "contract: $skipped of $total tests skipped${url:+ against $url}"
if [ "$skipped" -gt 0 ]; then
    find "$skip_dir" -type f -exec cat {} + | sort | sed 's/^/  skipped: /'
    if [ -z "${PASSREACH_CONTRACT_ALLOW_SKIP:-}" ] || [ "${PASSREACH_CONTRACT_ALLOW_SKIP}" = "0" ]; then
        echo "contract: skipped tests fail the run; set PASSREACH_CONTRACT_ALLOW_SKIP=1 to accept them (ADR 0506)."
        [ "$status" -ne 0 ] || status=1
    else
        echo "contract: skips accepted (PASSREACH_CONTRACT_ALLOW_SKIP is set); this run says nothing about the skipped tests."
    fi
fi
exit "$status"
