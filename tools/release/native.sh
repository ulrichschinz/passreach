#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
#
# E-12: release build of passreachd, passreach and passreach-admin for the
# machine it runs on, packed as a reproducible
#   dist/passreach-<version>-<os>-<arch>.tar.gz
# with the man page, shell completions, licence and README. Nothing is
# published or signed here (signing: docs/release.md).
# Usage: tools/release/native.sh            (from the repository root)
set -euo pipefail
cd "$(dirname "$0")/../.."
repo=$PWD
version=$(node -e 'import("./tools/release/version.mjs").then(m => process.stdout.write(m.readVersion()))')
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) label=macos-arm64 ;;
  Linux-x86_64) label=linux-x86_64 ;;
  Darwin-x86_64) label=macos-x86_64 ;;
  Linux-aarch64) label=linux-arm64 ;;
  *) echo "native.sh: unsupported platform $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
# Paths of this machine must not end up in the binaries (SEC-04).
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$repo=/passreach --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
export SOURCE_DATE_EPOCH=0
target_dir=${CARGO_TARGET_DIR:-target/release-dist}
cargo build --release --locked --target-dir "$target_dir" -p pr-server -p pr-cli -p pr-admin
bin=$target_dir/release
stage=$(mktemp -d "${TMPDIR:-/tmp}/pr-release.XXXXXX")
trap 'rm -rf -- "${stage:?}"' EXIT
"$bin/passreach" man > "$stage/passreach.1"
"$bin/passreach" completions bash > "$stage/passreach.bash"
"$bin/passreach" completions zsh > "$stage/_passreach"
"$bin/passreach" completions fish > "$stage/passreach.fish"
mkdir -p dist
name=passreach-$version-$label
node tools/release/tar.mjs "dist/$name.tar.gz" "$name" \
  "+$bin/passreachd" "+$bin/passreach" "+$bin/passreach-admin" \
  "$stage/passreach.1" "$stage/passreach.bash" "$stage/_passreach" "$stage/passreach.fish" \
  LICENSES/MPL-2.0.txt LICENSES/AGPL-3.0-or-later.txt README.md CHANGELOG.md
( cd dist && { shasum -a 256 "$name.tar.gz" 2>/dev/null || sha256sum "$name.tar.gz"; } > "$name.tar.gz.sha256" )
echo "native.sh: dist/$name.tar.gz"
cat "dist/$name.tar.gz.sha256"
