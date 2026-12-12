#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
#
# Downloads the three OFL fonts from the pinned sources in sources.tsv,
# checks their SHA-256, and writes the WOFF2 subsets into design/fonts/.
# fonttools runs from a project-local venv (target/fonts-venv) installed from
# tools/fonts/requirements.txt with --require-hashes. Not part of `just ci`:
# the subsets are committed; run `just fonts` only to change them (ADR 0441).
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
here="$root/design/fonts"
venv="$root/target/fonts-venv"
src="$root/target/fonts-src"

python3 -m venv "$venv"
"$venv/bin/pip" install --quiet --disable-pip-version-check --no-deps \
    --require-hashes --only-binary=:all: -r "$root/tools/fonts/requirements.txt"

rm -rf "$src"
mkdir -p "$src"
grep -v '^#' "$here/sources.tsv" | while IFS=$'\t' read -r name sum url; do
    [ -n "$name" ] || continue
    curl -sSfL --proto '=https' -o "$src/$name" "$url"
    echo "$sum  $src/$name" | shasum -a 256 -c - >/dev/null
    echo "verified $name"
done

"$venv/bin/python" -I "$here/subset.py" "$src" "$here"
