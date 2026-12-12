#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# pr-crypto's `test-vectors` feature (caller-chosen nonces and randomness,
# lax RFC-level verification; ADR 0541) must never reach a production
# build. Resolves the normal and build dependency graph of every workspace
# crate except the vector harness pr-crypto-kat (dev-dependencies are test
# code) and fails if the feature is enabled there. Positive control: the
# harness itself must show the feature, otherwise the query is broken.
# Run from the repository root (`just crypto-feature-gate`).

set -euo pipefail

control="$(cargo tree -p pr-crypto-kat -e normal,build,features -i pr-crypto --locked)"
if ! grep -q 'pr-crypto feature "test-vectors"' <<<"$control"; then
    echo "crypto-feature-gate: FAIL: positive control (pr-crypto-kat) does not show the feature" >&2
    exit 1
fi

production="$(cargo tree --workspace --exclude pr-crypto-kat -e normal,build,features -i pr-crypto --locked)"
if grep -q 'test-vectors' <<<"$production"; then
    echo "$production" >&2
    echo "crypto-feature-gate: FAIL: a production crate enables pr-crypto/test-vectors" >&2
    exit 1
fi
echo "crypto-feature-gate: ok, no production crate enables pr-crypto/test-vectors"
