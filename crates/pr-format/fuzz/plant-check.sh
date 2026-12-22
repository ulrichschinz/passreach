#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Planted-bug check (ADR 0525): makes the profile accept non-shortest heads
# (the shortest-form check in src/cbor.rs is weakened), runs every fuzz
# target for SECONDS (default 300) on a scratch copy of its committed corpus
# with the spec seeds and cbor.dict, and requires each target to find the
# bug. Prints the time to the first finding per target; restores cbor.rs on
# exit. The committed corpora are not changed.
# All targets run in parallel; on a loaded machine (several agents) 90 s
# windows can miss a target that finds the plant in 10-20 s alone (critique
# round 2: api), so 90 s is for one target (PR_FUZZ_TARGETS) only.
# Usage: plant-check.sh [SECONDS] [w4|wide|all]   (PR_FUZZ_NIGHTLY names
#        the dated nightly; PR_FUZZ_TARGETS="session api" limits the targets)
#   w4    (default) accept non-shortest heads only in the 4-byte width. The
#         spec's encoding vectors among the seeds use the 1- and 2-byte
#         widths only, so the fuzzer must build the input (cbor.dict helps).
#   wide  the same for the 8-byte width. A widened head then adds 8 bytes,
#         which pushes fixed-size structures over their MAX_BYTES (ADR 0522):
#         the size bound masks the bug there, so `session` cannot find it.
#   all   accept every non-shortest head (the seeds already show it).

set -euo pipefail
cd "$(dirname "$0")"
secs="${1:-300}"
mode="${2:-w4}"
nightly="${PR_FUZZ_NIGHTLY:?set PR_FUZZ_NIGHTLY to the dated nightly}"
# A prebuilt cargo-fuzz (CI) is a musl binary and would build for musl, which
# has no address sanitizer: name the toolchain's own host.
host="$(rustc "+$nightly" -vV | sed -n 's/^host: //p')"
src=../src/cbor.rs
check='if hl != head_len(arg) {'
grep -qF "$check" "$src" || { echo "plant-check: shortest-form check not found in $src" >&2; exit 2; }
work=$(mktemp -d)
cp "$src" "$work/cbor.rs"
trap 'cp "$work/cbor.rs" "$src"; rm -rf "$work"' EXIT
case "$mode" in
    all) planted='if false \&\& hl != head_len(arg) {' ;;
    w4) planted='if hl != 5 \&\& hl != head_len(arg) {' ;;
    wide) planted='if hl != 9 \&\& hl != head_len(arg) {' ;;
    *) echo "plant-check: mode must be w4, wide or all" >&2; exit 2 ;;
esac
sed -i.bak "s/$check/$planted/" "$src" && rm -f "$src.bak"
! grep -qF "$check" "$src"
mkdir -p seeds
python3 make-seeds.py seeds >/dev/null
cargo "+$nightly" fuzz build -O --target "$host" 2>/dev/null
targets=("common 8192" "account 65536" "vault 32768" "item 8192" "session 32768" "api 65536" "differential 32768" "structured 4096")
for t in "${targets[@]}"; do
    set -- $t
    case " ${PR_FUZZ_TARGETS:-$1} " in *" $1 "*) ;; *) continue ;; esac
    mkdir -p "$work/art-$1"
    python3 -I ../../../tools/fuzz/fuzz.py unpack "pr-format/$1" "$work/corpus-$1"
    (start=$(date +%s)
     code=0
     cargo "+$nightly" fuzz run -O --target "$host" "$1" "$work/corpus-$1" "seeds/$1" -- \
        -max_total_time="$secs" -max_len="$2" -malloc_limit_mb=64 -dict=cbor.dict -use_value_profile=1 \
        -artifact_prefix="$work/art-$1/" > "$work/$1.log" 2>&1 || code=$?
     echo "$1 $code $(( $(date +%s) - start ))" >> "$work/result.txt") &
done
wait
missed=0
echo "| Target | Found | Seconds |"
echo "|---|---|---:|"
while read -r t code took; do
    if [ "$code" -ne 0 ] && [ -n "$(ls -A "$work/art-$t")" ]; then
        echo "| $t | yes | $took |"
    else
        echo "| $t | NO | $took |"
        missed=1
    fi
done < <(sort "$work/result.txt")
if [ "$missed" -ne 0 ]; then
    echo "plant-check ($mode): a target did not find the planted bug within ${secs} s" >&2
    exit 1
fi
echo "plant-check ($mode): every target found the planted bug within ${secs} s"
