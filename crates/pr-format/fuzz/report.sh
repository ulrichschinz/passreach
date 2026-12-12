#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Summarise the logs of the last run-long.sh run as a Markdown table:
# executions, rate, coverage, corpus, peak memory, exit status, findings.
# Usage: report.sh

set -euo pipefail
cd "$(dirname "$0")"
cat logs/times.txt
echo
echo "| Target | Executions | exec/s | cov | ft | Corpus (units/size) | Peak RSS MB | Exit | Artifacts |"
echo "|---|---:|---:|---:|---:|---|---:|---|---:|"
for log in logs/*.log; do
    t=$(basename "$log" .log)
    execs=$(grep -Eo 'stat::number_of_executed_units: *[0-9]+' "$log" | grep -Eo '[0-9]+$' || echo "?")
    rate=$(grep -Eo 'stat::average_exec_per_sec: *[0-9]+' "$log" | grep -Eo '[0-9]+$' || echo "?")
    rss=$(grep -Eo 'stat::peak_rss_mb: *[0-9]+' "$log" | grep -Eo '[0-9]+$' || echo "?")
    last=$(grep -E '^#[0-9]+' "$log" | tail -n 1)
    cov=$(sed -E 's/.*cov: ([0-9]+).*/\1/' <<<"$last")
    ft=$(sed -E 's/.*ft: ([0-9]+).*/\1/' <<<"$last")
    corp=$(sed -E 's/.*corp: ([0-9]+\/[0-9]+[A-Za-z]*).*/\1/' <<<"$last")
    code=$(grep -E "^$t exit" logs/exit.txt | awk '{print $3}' || echo "?")
    arts=$(find "artifacts/$t" -type f 2>/dev/null | wc -l | tr -d ' ')
    echo "| $t | $execs | $rate | $cov | $ft | $corp | $rss | $code | $arts |"
done
