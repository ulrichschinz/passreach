#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Long fuzz run for pr-format (ADR 0306 criterion 3, docs/05 §2.5): every
# target in parallel for SECONDS (default 3600), each on its own corpus plus
# the spec-vector seeds. Logs go to logs/<target>.log; `report.sh` sums them.
# Usage: run-long.sh [SECONDS]   (from `just fuzz-long`)

set -uo pipefail
cd "$(dirname "$0")"
secs="${1:-3600}"
nightly="${PR_FUZZ_NIGHTLY:?set PR_FUZZ_NIGHTLY to the dated nightly}"
# A prebuilt cargo-fuzz (CI) is a musl binary and would build for musl, which
# has no address sanitizer: name the toolchain's own host.
host="$(rustc "+$nightly" -vV | sed -n 's/^host: //p')"
mkdir -p logs seeds
python3 make-seeds.py seeds >/dev/null
cargo "+$nightly" fuzz build -O --target "$host"
# target  max_len: the size cap of the target's largest structure family
targets=("common 8192" "account 65536" "vault 32768" "item 8192" "session 32768" "api 65536" "differential 32768" "structured 4096")
rm -f logs/exit.txt
date -u '+start %FT%TZ' > logs/times.txt
for t in "${targets[@]}"; do
    set -- $t
    mkdir -p "corpus/$1" "seeds/$1" "artifacts/$1"
    (cargo "+$nightly" fuzz run -O --target "$host" "$1" "corpus/$1" "seeds/$1" -- \
        -max_total_time="$secs" -max_len="$2" -malloc_limit_mb=64 -print_final_stats=1 -dict=cbor.dict -use_value_profile=1 \
        > "logs/$1.log" 2>&1; echo "$1 exit $?" >> logs/exit.txt) &
done
wait
date -u '+end %FT%TZ' >> logs/times.txt
cat logs/exit.txt
# Any target that stopped with a finding (crash, leak, timeout, OOM) fails the run.
if grep -qv ' exit 0$' logs/exit.txt; then
    echo "fuzz: finding, see logs/ and artifacts/" >&2
    exit 1
fi
