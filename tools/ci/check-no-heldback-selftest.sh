#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Self-test of check-no-heldback.sh: builds throw-away git repositories that
# contain only the guard and checks its verdict for clean, untracked, tracked,
# mixed-case trees, each run from the root and from subdirectories (the guard
# must not depend on the current directory).

set -euo pipefail

guard="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check-no-heldback.sh"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/no-heldback-selftest.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
failed=0

# make_repo <name>: a git repository with tools/ci/check-no-heldback.sh and tests/sites/.
make_repo() {
    local r="$scratch/$1"
    mkdir -p "$r/tools/ci" "$r/tests/sites"
    cp "$guard" "$r/tools/ci/"
    echo x >"$r/tests/sites/page.json"
    git -C "$r" init -q
    git -C "$r" add -A
    git -C "$r" -c user.name=t -c user.email=t@example.test commit -q -m init
    printf '%s' "$r"
}

# expect <ok|fail> <name> <repo> <dir relative to repo>
expect() {
    local want=$1 name=$2 repo=$3 dir=$4 rc=0
    (cd "$repo/$dir" && bash "$repo/tools/ci/check-no-heldback.sh") >/dev/null 2>&1 || rc=$?
    if { [ "$want" = ok ] && [ "$rc" -eq 0 ]; } || { [ "$want" = fail ] && [ "$rc" -ne 0 ]; }; then
        echo "ok   $name (from ${dir:-.}: rc=$rc)"
    else
        echo "FAIL $name (from ${dir:-.}: rc=$rc, expected $want)"
        failed=1
    fi
}

clean=$(make_repo clean)
for d in "" tests tools tools/ci; do expect ok clean "$clean" "$d"; done

untracked=$(make_repo untracked)
mkdir -p "$untracked/tests/sites-heldback/hosts"
for d in "" tests tests/sites tools/ci; do expect fail untracked-folder "$untracked" "$d"; done

tracked=$(make_repo tracked)
mkdir -p "$tracked/tests/sites-heldback/hosts"
echo x >"$tracked/tests/sites-heldback/hosts/x.json"
git -C "$tracked" add -A
git -C "$tracked" -c user.name=t -c user.email=t@example.test commit -q -m heldback
rm -rf "$tracked/tests/sites-heldback"
for d in "" tests tools; do expect fail tracked-but-deleted "$tracked" "$d"; done

mixed=$(make_repo mixed)
mkdir -p "$mixed/tests/Sites-HeldBack"
for d in "" tests; do expect fail mixed-case "$mixed" "$d"; done

if [ "$failed" -ne 0 ]; then
    echo "no-heldback self-test: FAILED" >&2
    exit 1
fi
echo "no-heldback self-test: ok"
