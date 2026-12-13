#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# The held-back T-03b pages (tests/sites-heldback/) measure whether the
# detection code generalises. They live only on the branch t03b-heldback-pages
# and must never reach main (coordinator decision, T-03b fix round); once the
# builders of E-05 and E-06 can see them they are worthless.
# Fails if the folder exists in the working tree or is tracked by git.
# Works from any directory: it checks the repository the script belongs to
# (`just no-heldback` runs it from the root).

set -euo pipefail

guarded="tests/sites-heldback"
fail=0

# Resolve the repository root from the script's own location, never from the
# current directory: run from tests/ or tools/, relative paths would look at
# the wrong place and report ok.
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if ! top=$(git -C "$here" rev-parse --show-toplevel 2>/dev/null); then
    # Not a git checkout (e.g. an exported tree): the script lives in tools/ci/.
    top=$(cd "$here/../.." && pwd)
fi
if [ ! -d "$top/tests" ]; then
    printf 'no-heldback: %s has no tests/ directory; cannot check\n' "$top" >&2
    exit 1
fi

# Matched case-insensitively (a case-sensitive runner would let
# tests/Sites-Heldback through); no `| head` under pipefail (SIGPIPE, exit 141
# without a message once more than a few thousand files are tracked).
found=$(find "$top/tests" -maxdepth 1 -iname "$(basename "$guarded")")
if [ -n "$found" ]; then
    printf 'no-heldback: %s exists in the working tree; the held-back pages never belong on this branch\n' "$found" >&2
    fail=1
fi
if git -C "$top" rev-parse --git-dir >/dev/null 2>&1; then
    tracked=$(git -C "$top" ls-files --full-name | grep -i -E '^tests/sites-heldback(/|$)' | sed -n '1,3p' || true)
    if [ -n "$tracked" ]; then
        printf 'no-heldback: git tracks files under %s (first ones below)\n%s\n' "$guarded" "$tracked" >&2
        fail=1
    fi
fi

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "no-heldback: ok"
