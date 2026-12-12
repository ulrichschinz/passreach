#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Summarise the logs of the last run-long.sh run as a Markdown table:
# executions, rate, coverage, corpus, peak memory, exit status, findings.
# Only the run logs of the targets in logs/exit.txt are read; other logs
# (cmin, old runs) are ignored, and a value a log does not hold is "?".
# Usage: report.sh

set -euo pipefail
cd "$(dirname "$0")"

# first_match REGEX FILE: the last number of the first matching line, or "?".
first_match() {
    local line
    line=$(grep -Eo -m 1 "$1" "$2" 2>/dev/null || true)
    [ -n "$line" ] && grep -Eo '[0-9]+$' <<<"$line" || echo "?"
}

# field NAME LINE: the value after "NAME: " in a libFuzzer status line, or "?".
field() {
    local v
    v=$(grep -Eo "$1: [^ ]+" <<<"$2" | head -n 1 | sed -E "s/^$1: //" || true)
    echo "${v:-?}"
}

[ -f logs/times.txt ] && cat logs/times.txt
echo
echo "| Target | Executions | exec/s | cov | ft | Corpus (units/size) | Peak RSS MB | Exit | Artifacts |"
echo "|---|---:|---:|---:|---:|---|---:|---|---:|"
[ -f logs/exit.txt ] || { echo "report: no logs/exit.txt (run run-long.sh first)" >&2; exit 1; }
while read -r t _ code; do
    log="logs/$t.log"
    execs=$(first_match 'stat::number_of_executed_units: *[0-9]+' "$log")
    rate=$(first_match 'stat::average_exec_per_sec: *[0-9]+' "$log")
    rss=$(first_match 'stat::peak_rss_mb: *[0-9]+' "$log")
    last=$( (grep -E '^#[0-9]+' "$log" 2>/dev/null || true) | tail -n 1)
    cov=$(field cov "$last")
    ft=$(field ft "$last")
    corp=$(field corp "$last")
    arts=$( (find "artifacts/$t" -type f 2>/dev/null || true) | wc -l | tr -d ' ')
    echo "| $t | $execs | $rate | $cov | $ft | $corp | $rss | $code | $arts |"
done < <(sort logs/exit.txt)
