#!/usr/bin/env bash
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Enforces the lint policy of ADR 0002 as configuration instead of convention:
#   1. the workspace denies `unsafe_code` and `clippy::allow_attributes_without_reason`;
#   2. every workspace crate inherits the workspace lints (`[lints] workspace = true`);
#   3. every lib and bin crate root says `#![forbid(unsafe_code)]` outside
#      comments, except pr-wasm and pr-test-dit, which say
#      `#![deny(unsafe_code)]` (documented exceptions);
#   4. no Rust file of a crate other than these two lowers the lint with
#      allow/expect/warn(... unsafe_code ...), also not inside cfg_attr.
# Needs cargo, jq and perl. Run from the repository root (`just lint-config`).

set -euo pipefail

# Crates allowed to use `deny` instead of `forbid` (works with bash 3.2).
#   pr-wasm: generated wasm-bindgen code may need item-level allows (ADR 0002).
#   pr-test-dit: test-only, sets ARM DIT with one msr instruction (ADR 0547)
#     and speaks to Valgrind (ADR 0702);
#     `just crypto-feature-gate` checks that no shipped crate depends on it.
uses_deny() {
    case "$1" in
        pr-wasm | pr-test-dit) return 0 ;;
        *) return 1 ;;
    esac
}

fail=0
err() {
    printf 'lint-config: %s\n' "$*" >&2
    fail=1
}

# Prints the body of TOML section [$2] in file $1 (until the next header).
section() {
    awk -v want="[$2]" '
        /^[[:space:]]*\[/ { in_s = ($0 ~ "^[[:space:]]*\\[" && $1 == want) ; next }
        in_s { print }
    ' "$1"
}

# Prints a Rust file without // and /* */ comments (string literals are not
# special-cased; a false positive there only makes the check stricter).
strip_comments() {
    perl -0777 -pe 's{/\*.*?\*/}{}gs; s{//[^\n]*}{}g' "$1"
}

root_manifest=Cargo.toml
ws_rust="$(section "$root_manifest" workspace.lints.rust)"
ws_clippy="$(section "$root_manifest" workspace.lints.clippy)"
grep -Eq '^[[:space:]]*unsafe_code[[:space:]]*=[[:space:]]*"(deny|forbid)"' <<<"$ws_rust" ||
    err "$root_manifest: [workspace.lints.rust] must set unsafe_code = \"deny\""
grep -Eq '^[[:space:]]*allow_attributes_without_reason[[:space:]]*=[[:space:]]*"(deny|forbid)"' <<<"$ws_clippy" ||
    err "$root_manifest: [workspace.lints.clippy] must set allow_attributes_without_reason = \"deny\""

metadata="$(cargo metadata --format-version 1 --no-deps --locked --offline 2>/dev/null ||
    cargo metadata --format-version 1 --no-deps --locked)"

count=0
while IFS=$'\t' read -r name manifest; do
    count=$((count + 1))
    if ! section "$manifest" lints | grep -Eq '^[[:space:]]*workspace[[:space:]]*=[[:space:]]*true'; then
        err "$manifest: missing '[lints] workspace = true'"
    fi
    while IFS= read -r root; do
        if uses_deny "$name"; then
            want='#![deny(unsafe_code)]'
        else
            want='#![forbid(unsafe_code)]'
        fi
        # Strip comments first, so a commented-out attribute does not count.
        # Read the whole output before matching: with `pipefail`, `grep -q`
        # leaving early kills perl with SIGPIPE on larger files and the
        # pipeline then counts as failed.
        stripped="$(strip_comments "$root")"
        if ! grep -Fxq "$want" <<<"$stripped"; then
            err "$root: crate root of $name must contain the line $want (outside comments)"
        fi
    done < <(jq -r --arg n "$name" '
        .packages[] | select(.name == $n) | .targets[]
        | select(any(.kind[]; . == "lib" or . == "bin" or . == "cdylib" or . == "rlib" or . == "proc-macro"))
        | .src_path' <<<"$metadata" | sort -u)
    if ! uses_deny "$name"; then
        while IFS= read -r -d '' rs; do
            if strip_comments "$rs" | perl -0777 -ne \
                'exit 1 if /\b(?:allow|expect|warn)\s*\([^)]*\bunsafe_code\b/s'; then
                :
            else
                err "$rs: $name must not allow, expect or warn unsafe_code (ADR 0002)"
            fi
        done < <(find "$(dirname "$manifest")" -name target -prune -o -name '*.rs' -type f -print0)
    fi
done < <(jq -r '.packages[] | [.name, .manifest_path] | @tsv' <<<"$metadata")

if [[ "$count" -eq 0 ]]; then
    err "no workspace crates found"
fi
if [[ "$fail" -ne 0 ]]; then
    exit 1
fi
echo "lint-config: $count crates inherit the workspace lints and forbid unsafe code without exceptions (pr-wasm, pr-test-dit: deny)."
