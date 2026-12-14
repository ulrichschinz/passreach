#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
#
# E-12: build the Linux x86_64 release archive on the maintainers' build
# machine and copy it into dist/. The machine is reached through the local,
# untracked helper remote.sh (PR_REMOTE_SH, default: .claude/limit-watch/
# remote.sh beside the main checkout), whose HOST and KEY are reused for the
# copy back. Nothing is published.
set -euo pipefail
cd "$(dirname "$0")/../.."
repo=$PWD
main=$(cd "$(git rev-parse --git-common-dir)/.." && pwd)
remote=${PR_REMOTE_SH:-$main/.claude/limit-watch/remote.sh}
[ -x "$remote" ] || { echo "remote-native.sh: $remote not found (set PR_REMOTE_SH)" >&2; exit 1; }
host=$(sed -n 's/^HOST=//p' "$remote" | head -1)
key=$(sed -n 's/^KEY=//p' "$remote" | head -1 | tr -d '"')
key=${key/\$HOME/$HOME}
version=$(node -e 'import("./tools/release/version.mjs").then(m => process.stdout.write(m.readVersion()))')
name=passreach-$version-linux-x86_64
"$remote" "$repo" tools/release/native.sh
mkdir -p dist
rsync -a -e "ssh -i $key -o BatchMode=yes" "$host:pr-build/$(basename "$repo")/dist/$name.tar.gz" "$host:pr-build/$(basename "$repo")/dist/$name.tar.gz.sha256" dist/
( cd dist && shasum -a 256 -c "$name.tar.gz.sha256" )
