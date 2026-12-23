#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Fuzz every pr-import target for SECONDS each. Schedules, checks and reports
# through tools/fuzz/fuzz.py (ADR 0760); logs and findings are in
# target/fuzz/pr-import/<target>/.
# Usage: run.sh SECONDS [more fuzz.py options]   (PR_FUZZ_NIGHTLY names the dated nightly)

set -euo pipefail
secs="${1:?usage: run.sh SECONDS}"
shift
exec "$(dirname "$0")/../../../tools/fuzz/fuzz.py" run --only pr-import --seconds "$secs" "$@"
