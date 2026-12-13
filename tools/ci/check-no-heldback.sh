#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# The held-back T-03b pages (tests/sites-heldback/) measure whether the
# detection code generalises. They live only on the branch t03b-heldback-pages
# and must never reach main (coordinator decision, T-03b fix round); once the
# builders of E-05 and E-06 can see them they are worthless.
# Fails if the folder exists in the working tree or is tracked by git.
# Run from the repository root (`just no-heldback`).

set -euo pipefail

guarded="tests/sites-heldback"
fail=0

if [ -e "$guarded" ]; then
    printf 'no-heldback: %s exists in the working tree; the held-back pages never belong on this branch\n' "$guarded" >&2
    fail=1
fi
if git rev-parse --git-dir >/dev/null 2>&1; then
    tracked=$(git ls-files -- "$guarded" | head -n 3)
    if [ -n "$tracked" ]; then
        printf 'no-heldback: git tracks files under %s (first ones below)\n%s\n' "$guarded" "$tracked" >&2
        fail=1
    fi
fi

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "no-heldback: ok"
