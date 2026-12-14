#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# G0 freeze guard (docs/G0-freeze.md, ADR 0699): every commit in
# BASE..HEAD that touches a frozen path (tools/ci/g0-frozen.txt) must name a
# spec change request ("SCR-<number>") in its message, and that SCR file
# must exist under docs/scr/ at HEAD. Uncommitted changes to frozen paths
# fail as well (they would reach a commit unchecked).
#
#   check-g0-freeze.sh [BASE]     default BASE: $G0_BASE, else main
#   check-g0-freeze.sh --hashes   print the current hashes for the doc
#
# Works from any directory: it checks the repository the script belongs to.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
list="tools/ci/g0-frozen.txt"
frozen=()
read_list() {
  frozen=()
  while IFS= read -r line; do
    case "$line" in '' | '#'*) ;; *) frozen+=("$line") ;; esac
  done
}

if [[ "${1:-}" == "--hashes" ]]; then
  read_list <"$list"
  # Git object ids: a tree id covers every byte below a directory.
  for p in "${frozen[@]}"; do
    printf '| `%s` | `%s` |\n' "$p" "$(git rev-parse "HEAD:$p")"
  done
  exit 0
fi

base="${1:-${G0_BASE:-main}}"
if ! git rev-parse --verify --quiet "$base^{commit}" >/dev/null; then
  echo "g0-freeze: base $base not found" >&2
  exit 2
fi
# The list comes from the base, so a change cannot unfreeze a path by editing
# the list in the same range (h6 review). Fall back to HEAD only when the
# base predates the list.
if git cat-file -e "$base:$list" 2>/dev/null; then
  read_list < <(git show "$base:$list")
else
  read_list <"$list"
fi
fail=0

while read -r commit; do
  [[ -z "$commit" ]] && continue
  touched="$(git diff-tree --no-commit-id --name-only -r --cc "$commit" -- "${frozen[@]}")"
  [[ -z "$touched" ]] && continue
  msg="$(git log -1 --format=%B "$commit")"
  scr="$(grep -oE 'SCR-[0-9]+' <<<"$msg" | head -n1 || true)"
  if [[ -z "$scr" ]]; then
    echo "g0-freeze: $(git log -1 --format='%h %s' "$commit") changes frozen files without an SCR reference:" >&2
    sed 's/^/  /' <<<"$touched" >&2
    fail=1
  elif ! git ls-tree -r --name-only HEAD docs/scr | grep -q "^docs/scr/${scr}-"; then
    echo "g0-freeze: $(git log -1 --format='%h' "$commit") names $scr, but docs/scr/${scr}-*.md does not exist" >&2
    fail=1
  fi
done < <(git rev-list "$base..HEAD")

dirty="$(git status --porcelain -- "${frozen[@]}")"
if [[ -n "$dirty" ]]; then
  echo "g0-freeze: uncommitted changes to frozen files (commit them with an SCR reference):" >&2
  sed 's/^/  /' <<<"$dirty" >&2
  fail=1
fi

if [[ $fail -eq 0 ]]; then
  echo "g0-freeze: ok ($(git rev-list --count "$base..HEAD") commits since $base checked)"
fi
exit $fail
