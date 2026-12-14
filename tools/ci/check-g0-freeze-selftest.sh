#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Self-test of check-g0-freeze.sh (ADR 0699): in a throwaway detached
# worktree of HEAD, a frozen change must fail uncommitted, committed without
# an SCR and with a missing SCR, and pass with an existing SCR.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tmp="$(mktemp -d)"
wt="$tmp/wt"
cleanup() {
  git -C "$root" worktree remove --force "$wt" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

git -C "$root" worktree add -q --detach "$wt" HEAD
cd "$wt"
base="$(git rev-parse HEAD)"
scr="$(git ls-tree --name-only HEAD docs/scr/ | grep -oE 'SCR-[0-9]+' | head -n1)"
check() { tools/ci/check-g0-freeze.sh "$base" >/dev/null 2>&1; }
commit() { git -c user.name=selftest -c user.email=selftest@invalid commit -q "$@"; }
fail=0
expect() { # expect <ok|fail> <label>
  if check; then got=ok; else got=fail; fi
  if [[ "$got" != "$1" ]]; then echo "g0-freeze-selftest: $2: expected $1, got $got" >&2; fail=1; fi
}

expect ok "clean tree"
echo " " >>design/tokens.json
expect fail "uncommitted frozen change"
commit -am "touch tokens"
expect fail "commit without SCR"
commit --amend -m "touch tokens SCR-9999"
expect fail "commit naming a missing SCR"
commit --amend -m "touch tokens $scr"
expect ok "commit naming $scr"

[[ $fail -eq 0 ]] && echo "g0-freeze-selftest: ok"
exit $fail
