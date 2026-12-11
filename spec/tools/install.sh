#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Install the pinned CDDL validator used by validate.py into spec/tools/.cargo
# (project-local, git-ignored). Needs cargo; nothing is installed system-wide.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
export PATH
exec cargo install --locked --version "=0.10.7" --root "$here/.cargo" cddl
