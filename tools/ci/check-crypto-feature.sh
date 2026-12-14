#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Feature gate of pr-crypto (`just crypto-feature-gate`), run from the
# repository root:
#
# 1. `test-vectors` (caller-chosen nonces and randomness, lax RFC-level
#    verification; ADR 0541) never reaches a production build. Resolves the
#    normal and build dependency graph of every workspace crate except the
#    vector harness pr-crypto-kat (dev-dependencies are test code), on the
#    host and for wasm32-unknown-unknown, and fails if the feature is
#    enabled there. Positive control: the harness itself must show it.
# 2. `wasm-kdf` (Argon2id on wasm32; ADR 0304, 0544) is enabled only by
#    pr-crypto-kdf-wasm and the harness, never by the core instance
#    (pr-wasm) or any other crate. Positive control: kdf-wasm shows it.
# 3. The test-only helper pr-test-dit (ADR 0547) is in no production graph.
# 4. Feature unification: one `cargo build` over several packages enables a
#    feature for all of them, so `cargo build --workspace` would build every
#    binary with `test-vectors` (pr-crypto-kat is a member). Release
#    artifacts are therefore built one package at a time: no `cargo build`
#    or `cargo install` line in the justfile or the CI workflows may use
#    `--workspace` or `--all` (C-01 critique round 1, minor 5).

set -euo pipefail

fail() {
    echo "crypto-feature-gate: FAIL: $*" >&2
    exit 1
}

wasm=wasm32-unknown-unknown

# 1. test-vectors
control="$(cargo tree -p pr-crypto-kat -e normal,build,features -i pr-crypto --locked)"
grep -q 'pr-crypto feature "test-vectors"' <<<"$control" ||
    fail "positive control (pr-crypto-kat) does not show test-vectors"
for target in host "$wasm"; do
    args=()
    [ "$target" = host ] || args=(--target "$target")
    production="$(cargo tree --workspace --exclude pr-crypto-kat ${args[@]+"${args[@]}"} -e normal,build,features -i pr-crypto --locked)"
    if grep -q 'test-vectors' <<<"$production"; then
        echo "$production" >&2
        fail "a production crate enables pr-crypto/test-vectors (target $target)"
    fi
done

# 2. wasm-kdf
control="$(cargo tree -p pr-crypto-kdf-wasm --target "$wasm" -e normal,build,features -i pr-crypto --locked)"
grep -q 'pr-crypto feature "wasm-kdf"' <<<"$control" ||
    fail "positive control (pr-crypto-kdf-wasm) does not show wasm-kdf"
others="$(cargo tree --workspace --exclude pr-crypto-kat --exclude pr-crypto-kdf-wasm --target "$wasm" -e normal,build,features -i pr-crypto --locked)"
if grep -q 'wasm-kdf' <<<"$others"; then
    echo "$others" >&2
    fail "a crate other than pr-crypto-kdf-wasm enables pr-crypto/wasm-kdf"
fi
# pr-wasm, the long-lived core instance, must not reach pr-crypto with it either.
# Every feature combination of it (fake, real) is checked; the former
# dev-only `dev-inproc-kdf` is gone (ADR 0696 resolved).
for feats in "" "--features real" "--all-features"; do
    # shellcheck disable=SC2086
    core="$(cargo tree -p pr-wasm $feats --target "$wasm" -e normal,build,features --locked)"
    if grep -q 'wasm-kdf' <<<"$core"; then
        fail "pr-wasm (the core instance, ${feats:-default features}) enables pr-crypto/wasm-kdf"
    fi
done

# 3. pr-test-dit
dit="$(cargo tree --workspace -e normal,build -i pr-test-dit --locked)"
if [ -n "$(grep -v '^pr-test-dit ' <<<"$dit" | grep -v '^$' || true)" ]; then
    echo "$dit" >&2
    fail "a crate depends on pr-test-dit outside dev-dependencies"
fi

# 4. no multi-package release builds
offending="$(grep -nE 'cargo (\+[^ ]+ )?(build|install)\b.*(--workspace|--all\b)' justfile .github/workflows/*.yml || true)"
if [ -n "$offending" ]; then
    echo "$offending" >&2
    fail "a cargo build over several packages unifies features; build release artifacts per package"
fi

echo "crypto-feature-gate: ok (test-vectors only in pr-crypto-kat; wasm-kdf only in pr-crypto-kdf-wasm; pr-test-dit dev-only; no --workspace builds)"
