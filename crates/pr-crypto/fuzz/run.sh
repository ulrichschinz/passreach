#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Fuzz every pr-crypto target for SECONDS each (`just crypto-fuzz`).
# Fails (exit 1) when
#   - the fuzz workspace does not build (any target),
#   - `cargo fuzz list` does not name exactly the expected targets,
#   - any `cargo fuzz run` exits non-zero (crash, leak, timeout, OOM, or a
#     target that could not start),
#   - a run's log lacks a "Done N runs" line with N > 0,
#   - a target left an input in artifacts/<target>.
# Logs go to logs/<target>.log, crashing inputs to artifacts/<target>/.
# Usage: run.sh SECONDS   (PR_FUZZ_NIGHTLY names the dated nightly)

set -uo pipefail
cd "$(dirname "$0")"
secs="${1:?usage: run.sh SECONDS}"
nightly="${PR_FUZZ_NIGHTLY:?set PR_FUZZ_NIGHTLY to the dated nightly}"
# A prebuilt cargo-fuzz (CI) is a musl binary and would build for musl, which
# has no address sanitizer: name the toolchain's own host.
host="$(rustc "+$nightly" -vV | sed -n 's/^host: //p')"

# The seven targets of Cargo.toml; a new target is added here as well.
expected="aead_open kem_decap open_mut open_raw pk_parse unpad verify"

fail() {
    echo "crypto-fuzz: FAIL: $*" >&2
    exit 1
}

if ! listed="$(cargo "+$nightly" fuzz list)"; then
    fail "cargo fuzz list failed"
fi
listed="$(echo "$listed" | sort | tr '\n' ' ' | sed 's/ $//')"
[ "$listed" = "$expected" ] || fail "targets are '$listed', expected '$expected'"

# Build all targets first: a target that does not compile fails the run
# instead of being skipped.
cargo "+$nightly" fuzz build -O --target "$host" || fail "the fuzz targets do not build"

mkdir -p logs
status=0
for t in $expected; do
    echo "crypto-fuzz: $t for $secs s"
    log="logs/$t.log"
    cargo "+$nightly" fuzz run -O --target "$host" "$t" -- -max_total_time="$secs" -print_final_stats=1 >"$log" 2>&1
    rc=$?
    grep -E '^(Done|stat::number_of_executed_units|stat::peak_rss_mb)|ERROR|panicked' "$log" || true
    if [ "$rc" -ne 0 ]; then
        echo "crypto-fuzz: $t exited with $rc, see crates/pr-crypto/fuzz/$log and artifacts/$t" >&2
        status=1
        continue
    fi
    runs="$(sed -n 's/^Done \([0-9][0-9]*\) runs.*/\1/p' "$log" | tail -n 1)"
    if [ -z "$runs" ] || [ "$runs" -eq 0 ]; then
        echo "crypto-fuzz: $t has no 'Done N runs' line with N > 0, see crates/pr-crypto/fuzz/$log" >&2
        status=1
        continue
    fi
    if [ -n "$(ls -A "artifacts/$t" 2>/dev/null)" ]; then
        echo "crypto-fuzz: $t left inputs in artifacts/$t" >&2
        status=1
    fi
done
[ "$status" -eq 0 ] || fail "see the messages above"
echo "crypto-fuzz: all $(echo "$expected" | wc -w | tr -d ' ') targets ran ${secs} s without a finding."
