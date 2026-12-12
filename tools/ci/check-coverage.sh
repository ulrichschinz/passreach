#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Line coverage threshold for one crate, from an lcov file (ADR 0002: the
# first package that adds real code to a crate adds its threshold).
# Usage: tools/ci/check-coverage.sh <lcov.info> <crate dir> <min percent>

set -euo pipefail
export LC_ALL=C
lcov="$1" dir="$2" min="$3"
awk -v dir="/$dir/" -v min="$min" -v name="$dir" '
    /^SF:/ { inside = index($0, dir) > 0 }
    inside && /^LF:/ { found += substr($0, 4) }
    inside && /^LH:/ { hit += substr($0, 4) }
    END {
        if (found == 0) { printf "coverage: no lines for %s\n", name; exit 1 }
        pct = 100 * hit / found
        printf "coverage: %s %.2f%% of %d lines (minimum %s%%)\n", name, pct, found, min
        exit (pct + 0 < min + 0) ? 1 : 0
    }' "$lcov"
