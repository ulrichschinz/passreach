#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Fuzz every pr-vault target for SECONDS each, in parallel (ADR 0625).
# Fails (exit 1) when the targets do not build, `cargo fuzz list` does not
# name exactly the expected targets, a run exits non-zero (crash, leak,
# timeout, OOM), a log lacks a "Done N runs" line with N > 0, or a target
# left an input in artifacts/<target>. Seeds come from the `seeds` binary
# (honest pages, snapshots, records, pushes, body triples); the corpus grows
# in corpus/<target>/. The targets load the honest chain from chain.bin
# (PR_VAULT_FUZZ_CHAIN); reproduce a finding with that variable set.
# Logs go to logs/<target>.log.
# The committed Cargo.lock is used as is (checked with --locked).
# Usage: run.sh SECONDS   (PR_FUZZ_NIGHTLY names the dated nightly)

set -uo pipefail
cd "$(dirname "$0")"
secs="${1:?usage: run.sh SECONDS}"
nightly="${PR_FUZZ_NIGHTLY:?set PR_FUZZ_NIGHTLY to the dated nightly}"
# A prebuilt cargo-fuzz (CI) is a musl binary and would build for musl, which
# has no address sanitizer: name the toolchain's own host.
host="$(rustc "+$nightly" -vV | sed -n 's/^host: //p')"
expected="merge tamper verify"

fail() {
    echo "vault-fuzz: FAIL: $*" >&2
    exit 1
}

# cargo-fuzz has no --locked: check first that the committed Cargo.lock is
# current, so the run builds exactly the locked dependencies.
cargo "+$nightly" metadata --locked --format-version 1 > /dev/null ||
    fail "crates/pr-vault/fuzz/Cargo.lock is not current (update and commit it)"
listed="$(cargo "+$nightly" fuzz list | grep -v '^seeds$' | sort | tr '\n' ' ' | sed 's/ $//')" ||
    fail "cargo fuzz list failed"
[ "$listed" = "$expected" ] || fail "targets are '$listed', expected '$expected'"
cargo "+$nightly" fuzz build -O --target "$host" || fail "the fuzz targets do not build"
rm -rf seeds
# Keep the chain of an earlier run (the corpus was built against it).
if [ -f chain.bin ]; then export PR_VAULT_FUZZ_CHAIN="$PWD/chain.bin"; fi
cargo "+$nightly" run --locked --release --bin seeds -- seeds || fail "seeds could not be written"
[ -f chain.bin ] || cp seeds/chain.bin chain.bin
export PR_VAULT_FUZZ_CHAIN="$PWD/chain.bin"

mkdir -p logs
date -u '+start %FT%TZ' > logs/times.txt
for t in $expected; do
    mkdir -p "corpus/$t" "seeds/$t" "artifacts/$t"
    (cargo "+$nightly" fuzz run -O --target "$host" "$t" "corpus/$t" "seeds/$t" -- \
        -max_total_time="$secs" -max_len=65536 -rss_limit_mb=2048 -print_final_stats=1 \
        > "logs/$t.log" 2>&1; echo "$?" > "logs/$t.exit") &
done
wait
date -u '+end %FT%TZ' >> logs/times.txt
status=0
for t in $expected; do
    rc="$(cat "logs/$t.exit")"
    grep -E '^(Done|stat::number_of_executed_units|stat::peak_rss_mb)|ERROR|panicked' "logs/$t.log" || true
    if [ "$rc" -ne 0 ]; then
        echo "vault-fuzz: $t exited with $rc, see crates/pr-vault/fuzz/logs/$t.log" >&2
        status=1
        continue
    fi
    runs="$(sed -n 's/^Done \([0-9][0-9]*\) runs.*/\1/p' "logs/$t.log" | tail -n 1)"
    if [ -z "$runs" ] || [ "$runs" -eq 0 ]; then
        echo "vault-fuzz: $t has no 'Done N runs' line with N > 0" >&2
        status=1
    fi
    if [ -n "$(ls -A "artifacts/$t" 2>/dev/null)" ]; then
        echo "vault-fuzz: $t left inputs in artifacts/$t" >&2
        status=1
    fi
done
[ "$status" -eq 0 ] || fail "see the messages above"
echo "vault-fuzz: all $(echo "$expected" | wc -w | tr -d ' ') targets ran ${secs} s without a finding."
