#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
#
# Downloads @phosphor-icons/core from the npm registry, checks the tarball
# against its published sha512 integrity, and builds sprite.svg (and the
# matching icon-name type) from the icons listed in icons.txt. Not part of
# `just ci`: the sprite is committed; run `just icons` after editing
# icons.txt (ADR 0442).
set -euo pipefail

version="2.1.1"
integrity="sha512-v4ARvrip4qBCImOE5rmPUylOEK4iiED9ZyKjcvzuezqMaiRASCHKcRIuvvxL/twvLpkfnEODCOJp5dM4eZilxQ=="

root="$(cd "$(dirname "$0")/../.." && pwd)"
here="$root/design/icons"
work="$root/target/phosphor-src"

rm -rf "$work"
mkdir -p "$work/x"
curl -sSfL --proto '=https' -o "$work/core.tgz" \
    "https://registry.npmjs.org/@phosphor-icons/core/-/core-$version.tgz"
have="sha512-$(openssl dgst -sha512 -binary "$work/core.tgz" | base64 | tr -d '\n')"
if [ "$have" != "$integrity" ]; then
    echo "integrity mismatch: $have" >&2
    exit 1
fi
tar -xzf "$work/core.tgz" -C "$work/x" package/assets/regular package/LICENSE
node "$here/sprite.mjs" "$work/x/package/assets/regular" "$here/icons.txt" "$here"
