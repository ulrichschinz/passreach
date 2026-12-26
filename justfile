# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# PassReach task runner. `just --list` shows every recipe; `just ci` runs
# exactly what CI runs. Tool versions are pinned here and in
# rust-toolchain.toml; docs/dev-setup.md explains the one-time installation.

set shell := ["bash", "-euo", "pipefail", "-c"]

# Homebrew's rustup and cargo-installed tools are not on PATH by default on
# macOS; adding the directories is harmless where they do not exist.
export PATH := "/opt/homebrew/opt/rustup/bin:" + home_directory() + "/.cargo/bin:" + env("PATH")

# Pinned versions of the cargo-installed tools (`just setup` installs these).
nextest_version := "0.9.152"
deny_version := "0.22.3"
audit_version := "0.23.0"
vet_version := "0.10.4"
fuzz_version := "0.13.2"
llvm_cov_version := "0.9.4"
wasm_bindgen_version := "0.2.130"

# Dated nightly for cargo-fuzz (`just fuzz-long`); never a floating "nightly".
nightly_toolchain := "nightly-2026-12-10"

ext := "apps/extension"
wasm_out := "target/wasm-pkg"
wasm_fake_out := "target/wasm-pkg-fake"

# List all recipes.
default:
    @just --list --unsorted

# --- Setup -------------------------------------------------------------------

# Verify the toolchain and install missing pinned tools (idempotent).
setup:
    #!/usr/bin/env bash
    set -euo pipefail
    missing=0
    need() {
        if command -v "$1" >/dev/null 2>&1; then
            printf '  ok       %-16s %s\n' "$1" "$(command -v "$1")"
        else
            printf '  MISSING  %-16s %s\n' "$1" "$2"
            missing=1
        fi
    }
    echo "System tools (install them yourself, see docs/dev-setup.md):"
    need rustup   "brew install rustup  (or https://rustup.rs)"
    need cargo    "comes with rustup"
    need node     "Node.js >= 22.12"
    need npm      "comes with Node.js"
    need reuse    "brew install reuse  (or pipx install reuse)"
    need wasm-opt "brew install binaryen"
    need age      "brew install age"
    if [ "$missing" -ne 0 ]; then
        echo "Install the missing system tools, then run 'just setup' again." >&2
        exit 1
    fi

    echo "Rust toolchain (rust-toolchain.toml):"
    rustup toolchain install >/dev/null
    rustup show active-toolchain
    # cargo-fuzz needs nightly; it is used by 'just fuzz-long' only.
    rustup toolchain install {{ nightly_toolchain }} --profile minimal >/dev/null
    printf '  ok       %-16s %s\n' "{{ nightly_toolchain }}" "$(rustup run {{ nightly_toolchain }} rustc --version)"

    echo "Cargo tools (pinned):"
    # ensure <binary> <crate> <version> <command printing the version>
    ensure() {
        local bin="$1" crate="$2" want="$3"; shift 3
        local have=""
        if command -v "$bin" >/dev/null 2>&1; then
            have="$("$@" 2>/dev/null | head -n 1 | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
        fi
        if [ "$have" = "$want" ]; then
            printf '  ok       %-16s %s\n' "$crate" "$have"
        else
            printf '  install  %-16s %s (found: %s)\n' "$crate" "$want" "${have:-none}"
            cargo +stable install --locked "$crate" --version "$want"
        fi
    }
    ensure cargo-nextest  cargo-nextest    {{ nextest_version }}      cargo nextest --version
    ensure cargo-deny     cargo-deny       {{ deny_version }}         cargo deny --version
    ensure cargo-audit    cargo-audit      {{ audit_version }}        cargo audit --version
    ensure cargo-vet      cargo-vet        {{ vet_version }}          cargo vet --version
    ensure cargo-fuzz     cargo-fuzz       {{ fuzz_version }}         cargo fuzz --version
    ensure cargo-llvm-cov cargo-llvm-cov   {{ llvm_cov_version }}     cargo llvm-cov --version
    ensure wasm-bindgen   wasm-bindgen-cli {{ wasm_bindgen_version }} wasm-bindgen --version

    echo "Extension tools (project-local, from the lockfiles, no install scripts):"
    just ext-browsers >/dev/null
    echo "  ok       {{ ext }}/node_modules, Playwright Chromium and Firefox (macOS: Firefox wrapper, ADR 0008)"
    (cd tools/web-ext && npm ci --ignore-scripts --no-audit --no-fund >/dev/null)
    echo "  ok       tools/web-ext/node_modules"
    echo "Setup complete. Next: just ci"

# --- Rust ----------------------------------------------------------------------

# Format all Rust code.
fmt:
    cargo fmt --all

# Check formatting without changing files (CI).
fmt-check:
    cargo fmt --all --check

# Clippy on every target, warnings are errors.
lint:
    # -F unsafe_code on the command line cannot be undone by allow() in the
    # source, so the forbid holds even if a crate root is edited (ADR 0002).
    # --no-deps: every other member is selected anyway; it only keeps the
    # forbid off pr-test-dit when pr-crypto's tests pull it in (ADR 0547).
    cargo clippy --workspace --exclude pr-wasm --exclude pr-test-dit --no-deps --all-targets --all-features --locked -- -D warnings -F unsafe_code
    # The two documented exceptions of tools/ci/check-lint-config.sh (deny, not forbid).
    cargo clippy -p pr-wasm -p pr-test-dit --all-targets --all-features --locked -- -D warnings
    # The browser build of the same crates: code behind target_arch = "wasm32".
    cargo clippy -p pr-client -p pr-wasm --target wasm32-unknown-unknown --features pr-wasm/real --locked -- -D warnings

# Lint policy is configuration: workspace lints, `[lints] workspace = true`
# in every crate, `#![forbid(unsafe_code)]` in every crate root (ADR 0002).
lint-config:
    tools/ci/check-lint-config.sh

# G0 freeze (docs/G0-freeze.md, ADR 0699): a commit since `base` that
# touches a frozen contract (tools/ci/g0-frozen.txt) must name an existing
# SCR ("SCR-nn") in its message. `just g0-freeze-hashes` prints the hashes.
g0-freeze base="main":
    tools/ci/check-g0-freeze-selftest.sh
    tools/ci/check-g0-freeze.sh {{ base }}

g0-freeze-hashes:
    tools/ci/check-g0-freeze.sh --hashes

# The held-back T-03b pages (tests/sites-heldback/) never reach main.
no-heldback:
    tools/ci/check-no-heldback-selftest.sh
    tools/ci/check-no-heldback.sh

# The API contract tests (tests/api-contract) are part of this run, each test
# against its own in-process mock, so `ci` and the Rust CI job cover them.
# Unit and integration tests (nextest) plus doc tests.
test: (test-part "1" "1") test-doc

# One of `of` disjoint parts of the unit and integration tests (CI runs four
# machines); all parts together are the whole suite.
test-part part of:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p target
    cargo nextest run --workspace --all-features --locked --no-fail-fast \
        --partition hash:{{ part }}/{{ of }} 2>&1 | tee target/test-part.log

test-doc:
    cargo test --workspace --all-features --locked --doc

# The server as it is released, without the feature `test-control` that
# --all-features turns on (ADR 0739): it must not answer /mock/*.
test-release-server:
    cargo nextest run -p pr-server -p pr-admin --locked
    cargo build -p pr-server -p pr-cli -p pr-admin --locked
    ! grep -q /mock/reset "${CARGO_TARGET_DIR:-target}/debug/passreachd"

# Linux with systemd only (not part of `ci`): runs deploy/systemd/* as
# transient user units against a release passreachd (no root, no system
# changes); see deploy/README.md.
deploy-test:
    cargo build --release --locked -p pr-server
    deploy/test-user-unit.sh target/release/passreachd

# Without a URL each test starts its own in-process mock; with one (e.g.
# `just contract http://127.0.0.1:8787` against `just mock`, later passreachd)
# the suite runs serially against that server and resets a mock before each
# test. A test that skips for a missing capability fails the run unless
# PASSREACH_CONTRACT_ALLOW_SKIP=1 is set; the run ends with
# "contract: N of M tests skipped" (ADR 0506).
# API contract tests only, against the mock or a server URL.
contract url="":
    tools/ci/contract.sh {{ url }}

# Self-check of the contract harness: against a `--no-admin` mock the run
# must fail, and pass only with PASSREACH_CONTRACT_ALLOW_SKIP=1 (ADR 0506).
contract-selfcheck:
    tools/ci/check-contract-skips.sh

# Extra arguments go to pr-mock-server, e.g. `just mock --page-size 5`.
# Start the in-memory mock API server (F-05) on 127.0.0.1:8787 until Ctrl-C.
mock *args:
    cargo run --locked -p pr-mock-server -- {{ args }}

# Licences, advisories, banned crates and sources (cargo-deny).
deny:
    cargo deny --locked check

# Known vulnerabilities in Cargo.lock (cargo-audit).
audit:
    cargo audit --deny warnings

# Every third-party crate needs an audit or exemption in supply-chain/; the
# pr-crypto and pr-format fuzz workspaces (own lockfiles, ADR 0525) each in
# their own store at safe-to-run. The other fuzz workspaces may only lock
# packages that one of these three has (ADR 0760).
vet:
    python3 -I tools/fuzz/fuzz.py check
    cargo vet --locked
    cargo vet --locked --manifest-path crates/pr-crypto/fuzz/Cargo.toml
    cargo vet --locked --manifest-path crates/pr-format/fuzz/Cargo.toml

# Without the attack tests and the tests that cut or lock at every single step:
# they walk the same lines hundreds of times and took CI over its 90 minutes.
# `just test` runs them all; the limits below hold without them.
# Line coverage; writes coverage/lcov.info and prints a summary.
coverage:
    mkdir -p coverage target
    bash -o pipefail -c 'cargo llvm-cov nextest --workspace --exclude pr-evil-server --all-features --locked --no-fail-fast --lcov --output-path coverage/lcov.info -E "not binary(real_lock_steps)" 2>&1 | tee target/test-part.log'
    cargo llvm-cov report --summary-only
    tools/ci/check-coverage.sh coverage/lcov.info crates/pr-i18n 85
    tools/ci/check-coverage.sh coverage/lcov.info crates/pr-crypto/src 90
    tools/ci/check-coverage.sh coverage/lcov.info crates/pr-format 90
    tools/ci/check-coverage.sh coverage/lcov.info crates/pr-client 90
    tools/ci/check-coverage.sh coverage/lcov.info crates/pr-client 90 crates/pr-client/src/fake
    tools/ci/check-coverage.sh coverage/lcov.info crates/pr-store/src 85

# Build pr-wasm for wasm32 (release, without the fake) and generate the
# JS/TS bindings into target/wasm-pkg; then check that no fake ships.
wasm:
    cargo build --package pr-wasm --target wasm32-unknown-unknown --release --locked
    rm -rf {{ wasm_out }}
    wasm-bindgen --target web --out-dir {{ wasm_out }} target/wasm32-unknown-unknown/release/pr_wasm.wasm
    @ls -l {{ wasm_out }}
    tools/ci/check-no-fake.sh {{ wasm_out }}

# Build pr-wasm with the fake (feature `fake`) into target/wasm-pkg-fake, for
# the smoke test and the example page only (ADR 0576).
wasm-fake:
    cargo build --package pr-wasm --target wasm32-unknown-unknown --release --locked --features fake
    rm -rf {{ wasm_fake_out }}
    wasm-bindgen --target web --out-dir {{ wasm_fake_out }} target/wasm32-unknown-unknown/release/pr_wasm.wasm
    # The KDF module the extension bundles in every build (ADR 0544).
    cargo build -p pr-crypto-kdf-wasm --target wasm32-unknown-unknown --release --locked
    wasm-bindgen --target web --out-dir {{ wasm_fake_out }}/kdf target/wasm32-unknown-unknown/release/pr_crypto_kdf_wasm.wasm
    # The no-fake check must recognise the fake, or it proves nothing.
    tools/ci/check-no-fake.sh --expect-fake {{ wasm_fake_out }}

# Sprint (C-07): pr-wasm with the real client into target/wasm-pkg-real.
# Argon2id is not in this module (ADR 0304/0544): the extension runs it in a
# fresh pr-crypto-kdf-wasm instance per derivation (`kdf` slot callback);
# the KDF module is built alongside into target/wasm-pkg-real/kdf/.
wasm-real:
    cargo build --package pr-wasm --target wasm32-unknown-unknown --release --locked --features real
    cargo build -p pr-crypto-kdf-wasm --target wasm32-unknown-unknown --release --locked
    rm -rf target/wasm-pkg-real
    wasm-bindgen --target web --out-dir target/wasm-pkg-real target/wasm32-unknown-unknown/release/pr_wasm.wasm
    wasm-bindgen --target web --out-dir target/wasm-pkg-real/kdf target/wasm32-unknown-unknown/release/pr_crypto_kdf_wasm.wasm

# Sprint: Node smoke of `WasmClient.real()` against a running mock
# (`just mock` prints the base URL and server_id).
wasm-real-smoke base server_id: wasm-real
    node crates/pr-wasm/example/real-smoke.mjs target/wasm-pkg-real {{ base }} {{ server_id }}

# The browser transport stops reading an answer that never ends (Node).
wasm-real-endless: wasm-real
    node crates/pr-wasm/example/real-endless.mjs target/wasm-pkg-real

# Node smoke test of the WASM bindings against the fake (ADR 0575).
wasm-smoke: wasm-fake
    node crates/pr-wasm/example/smoke.mjs {{ wasm_fake_out }}

# The example page lists the fake vault in headless Chromium (F-04 acceptance).
wasm-example: wasm-fake ext-install
    cd {{ ext }} && npx playwright install chromium
    node crates/pr-wasm/example/page-check.mjs {{ ext }}

# The one entry point for test vectors (ADR 0010, tools/vectors/README.md):
# every registered pr-vectors suite natively, as wasm32-wasip1 in Node and in
# headless Chromium and Firefox, with identical reports and the negative
# control; then the check that every vector file is read by something, the
# external harnesses of tools/vectors/external.json, and the coverage of the
# rule parts pr-format hands off (tools/vectors/handed-off-rules.json,
# ADR 0521). `targets` is a comma list of native, node, chromium, firefox
# (pr-vectors only).
vectors targets="native,node,chromium,firefox": ext-browsers
    cargo build --package pr-vectors --release --locked
    cargo build --package pr-vectors --target wasm32-wasip1 --release --locked
    node tools/vectors/js/run.mjs --targets {{ targets }} --native target/release/pr-vectors --wasm target/wasm32-wasip1/release/pr-vectors.wasm
    node tools/vectors/js/external.mjs --native target/release/pr-vectors --just "{{ just_executable() }}"
    node tools/vectors/js/handed-off.mjs

# Self-test entry of tools/vectors/external.json: an external harness that
# runs the example suite natively.
vectors-external-selftest:
    cargo run --quiet --package pr-vectors --release --locked -- run --suite example/sha2

# External entry of tools/vectors/external.json: pr-format's profile against
# the spec's reference decoder spec/tools/strict_cbor.py (ADR 0306; native
# only, it spawns python3).
format-reference-decoder:
    cargo test --locked -p pr-format --test reference_decoder

# The four reports (native, Node, headless Chromium and Firefox) must be
# byte-identical: the C-01 acceptance criterion.
# pr-crypto's known-answer vectors natively, in Node and in browsers.
crypto-vectors: ext-browsers
    cargo test -p pr-crypto-kat --locked --test native
    cargo build -p pr-crypto-kat --target wasm32-unknown-unknown --release --locked
    rm -rf target/pr-crypto-kat/pkg
    wasm-bindgen --target web --out-dir target/pr-crypto-kat/pkg target/wasm32-unknown-unknown/release/pr_crypto_kat.wasm
    node crates/pr-crypto/kat/run/node.mjs target/pr-crypto-kat/pkg target/pr-crypto-kat/node.json
    node crates/pr-crypto/kat/run/browser.mjs target/pr-crypto-kat/pkg target/pr-crypto-kat chromium firefox
    for r in node chromium firefox; do cmp target/pr-crypto-kat/native.json "target/pr-crypto-kat/$r.json"; done
    @echo "crypto-vectors: native, Node, Chromium and Firefox reports are identical."

# The Argon2id module for browsers (ADR 0304): layout check, KATs, residue scan.
crypto-kdf-wasm:
    cargo build -p pr-crypto-kdf-wasm --target wasm32-unknown-unknown --release --locked
    rm -rf target/pr-crypto-kdf
    wasm-bindgen --target web --out-dir target/pr-crypto-kdf target/wasm32-unknown-unknown/release/pr_crypto_kdf_wasm.wasm
    node --expose-gc crates/pr-crypto/kdf-wasm/host/acceptance.mjs target/pr-crypto-kdf/pr_crypto_kdf_wasm_bg.wasm crates/pr-crypto/vectors/passreach/argon2id-kat.json

# --- pr-crypto gates (C-01) ----------------------------------------------------

# libcrux-ml-kem is built portable-only: demangled symbols, with a positive control.
simd-gate:
    tools/ci/check-libcrux-portable.sh

# No production crate enables pr-crypto's test-only `test-vectors` feature.
crypto-feature-gate:
    tools/ci/check-crypto-feature.sh

# Differential tests (10 000 cases each) and exhaustive byte-change tests, optimised.
crypto-diff:
    PR_CRYPTO_DIFF_N=10000 cargo nextest run --release -p pr-crypto --all-features --locked --test differential --test negative

# Timing tests, single-threaded, with Arm DIT off (as in browsers): 4 seeds
# per test, a finding is >= 3 seeds with |t| > 3 of one sign (ADR 0545).
# A crossing of the harness control fails the run: the harness is biased.
crypto-timing n="100000":
    uptime
    mkdir -p target
    PR_CRYPTO_TIMING_N={{ n }} bash -o pipefail -c 'cargo test --release -p pr-crypto --all-features --locked --test timing -- --ignored --test-threads=1 --nocapture 2>&1 | tee target/crypto-timing.log'
    uptime

# No branch and no address depends on a secret (ADR 0702): the optimised code
# under Valgrind's memcheck with the secrets marked as undefined memory.
crypto-secret-flow:
    CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=none CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="valgrind -q --error-limit=no" cargo test --release -p pr-crypto --all-features --locked --test secret_flow -- --ignored --test-threads=1 --nocapture

# Control run: every timing test with Arm DIT on (aarch64 with FEAT_DIT
# only; elsewhere each test fails, a control not measured is no pass;
# ADR 0547).
crypto-timing-dit n="100000":
    uptime
    PR_CRYPTO_TIMING_DIT=on PR_CRYPTO_TIMING_N={{ n }} cargo test --release -p pr-crypto --all-features --locked --test timing -- --ignored --test-threads=1 --nocapture
    uptime

# Fuzz every pr-crypto target for the given seconds each (dated nightly).
# Fails on a target that does not build, does not run, or finds something.
crypto-fuzz seconds="300":
    PR_FUZZ_NIGHTLY={{ nightly_toolchain }} crates/pr-crypto/fuzz/run.sh {{ seconds }}

# --- pr-store gates (C-05) ------------------------------------------------------

# The IndexedDB store in headless Chromium and Firefox (ADR 0643, 0644): the
# shared suite, transaction-abort tests, the load measurement and the kill
# test (SIGKILL of the browser while it commits); reports in
# target/pr-store-browser/. PR_STORE_PORT picks the local port (default: any).
store-browser: ext-browsers
    cargo build -p pr-store-browser --target wasm32-unknown-unknown --release --locked
    rm -rf target/pr-store-browser/pkg
    wasm-bindgen --target web --out-dir target/pr-store-browser/pkg target/wasm32-unknown-unknown/release/pr_store_browser.wasm
    node crates/pr-store/browser/run/browser.mjs target/pr-store-browser/pkg target/pr-store-browser chromium firefox

# C-05 acceptance, optimised: 50 000 records load natively in under a
# second (ADR 0645); prints the measurements.
store-load:
    cargo test --release -p pr-store --features suite --locked --test load -- --nocapture

# No production crate enables pr-store's test-only features (ADR 0643).
store-feature-gate:
    crates/pr-store/tools/check-features.sh

# --- Extension -----------------------------------------------------------------

# Install the extension's pinned dependencies from the lockfile.
ext-install:
    cd {{ ext }} && npm ci --ignore-scripts --no-audit --no-fund

# Build the extension into apps/extension/dist.
ext-build: ext-install
    cd {{ ext }} && npm run build

# Build the extension on the REAL client (E-01 sprint): `pkg` is a directory
# with the wasm-bindgen output of pr-wasm built with `--features real` (`just wasm-real`, with the KDF module in `kdf/`)
# (branch sprint-core). Example: just ext-build-real target/wasm-pkg-real
ext-build-real pkg: ext-install
    cd {{ ext }} && PR_CLIENT=real PR_WASM_PKG={{ pkg }} npm run build

# Sprint alpha: build the real pr-wasm package and the extension on it in one go.
ext-build-alpha: wasm-real
    just ext-build-real target/wasm-pkg-real

# Install the pinned web-ext (Mozilla's runner and add-on linter) from its lockfile.
webext-install:
    cd tools/web-ext && npm ci --ignore-scripts --no-audit --no-fund

# ESLint (no warnings allowed), then Mozilla's add-on linter on the built
# extension (errors and unaccepted warnings fail, see ADR 0006).
ext-lint: ext-build webext-install
    cd {{ ext }} && npm run lint
    cd tools/web-ext && npm run lint

# TypeScript strict type check.
ext-typecheck: ext-install
    cd {{ ext }} && npm run typecheck

# Every npm dependency is pinned to an exact version (no ^ or ~).
npm-pins:
    node tools/ci/check-npm-pins.mjs {{ ext }}/package.json tools/web-ext/package.json

# Vulnerabilities in the extension's npm dependencies.
ext-audit:
    cd {{ ext }} && npm audit --audit-level=low

# Vulnerabilities in tools/web-ext: high/critical always fail, lower ones
# only when not on the reviewed allow-list (ADR 0007).
webext-audit: webext-install
    cd tools/web-ext && node check-audit.mjs

# Playwright's browsers, and on macOS the Firefox wrapper of ADR 0008.
ext-browsers: ext-install
    cd {{ ext }} && npx playwright install chromium firefox
    tools/playwright-firefox-macos/setup.sh {{ ext }}

# Playwright tests against the built extension, headless Chromium and Firefox:
# smoke test and pattern book (axe in both themes, keyboard, 200 % text);
# writes the pattern-book screenshots to target/pattern-book/.
#
# The specs that fill pages need a build with access to the test sites
# (PR_DEV_HOSTS=1); they run on it first. The normal build comes last, so
# that no build with those rights stays behind.
ext-test: ext-build ext-browsers
    #!/usr/bin/env bash
    set -euo pipefail
    cd {{ ext }}
    failed=0
    PR_DEV_HOSTS=1 npm run build
    PR_EXPECT_DEV_HOSTS=1 npx playwright test --project=ext-chromium --project=ext-firefox \
        tests/ext/fill-safety.spec.ts tests/ext/passkeys.spec.ts tests/ext/passkeys-privacy.spec.ts \
        tests/ext/save-offer.spec.ts tests/ext/daily-offline.spec.ts || failed=1
    npm run build
    npm test || failed=1
    exit "$failed"

# The first day on the build people get (ADR 0822): sign up, pairing, kit
# sign-in and recovery with the real client and a real passreachd, without
# PR_DEV_HOSTS, so that every way in must ask the browser for the server.
# Leaves that build in dist; `just ext-test` builds the demo again.
ext-first-day: ext-build-alpha ext-browsers
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build -p pr-server -p pr-cli --locked
    cd {{ ext }}
    PR_EXPECT_NORMAL=1 npx playwright test --project=ext-chromium --project=ext-firefox tests/ext/first-day.spec.ts

# Rebuild on change and run the extension in a browser (firefox or chromium).
ext-dev browser="firefox": ext-build
    #!/usr/bin/env bash
    set -euo pipefail
    just webext-install >/dev/null
    (cd {{ ext }} && npm run watch) &
    watcher=$!
    trap 'kill "$watcher" 2>/dev/null || true' EXIT
    (cd tools/web-ext && npm run {{ browser }})

# --- Release chain (E-12, docs/release.md; prepares, never publishes) -----------

# Store packages of the real-client extension into dist/release/: reproducible
# Chromium and Firefox zips, Mozilla's source package, release notes, SHA256SUMS.
ext-package: ext-build-alpha
    node tools/release/ext-package.mjs

# The same from the demo build (fake client): to try the chain, never to upload.
ext-package-demo: ext-build
    node tools/release/ext-package.mjs --allow-demo

# Release notes of the workspace version from CHANGELOG.md (stdout).
release-notes:
    node tools/release/notes.mjs

# Release build of passreachd, passreach and passreach-admin for this machine
# into dist/passreach-<version>-<os>-<arch>.tar.gz with a .sha256 file.
release-native:
    tools/release/native.sh

# The Linux x86_64 archive, built on the build machine and copied into dist/.
release-native-linux:
    tools/release/remote-native.sh

# dist/SHA256SUMS over every archive in dist/ and dist/release/.
release-sums:
    cd dist && find . -maxdepth 2 -type f \( -name '*.tar.gz' -o -name '*.zip' \) | LC_ALL=C sort | sed 's|^\./||' | xargs shasum -a 256 > SHA256SUMS && cat SHA256SUMS

# Arguments go to the generator, for example --base-url https://<host>/<version>/ --out FILE.
# Homebrew formula draft (never published) for the archives in dist/ into dist/homebrew/passreach.rb.
release-homebrew *args:
    node tools/release/homebrew.mjs {{ args }}

# Arguments go to tools/release/install.sh: --prefix DIR, --service, --uninstall, --dry-run.
# Install passreach, passreachd and passreach-admin for this user into ~/.local (dist/ archive, else from source).
install *args:
    tools/release/install.sh {{ args }}

# Tests of the release tools (version mapping, reproducible zip/tar, notes, installer).
release-test:
    node --test tools/release/

# --- Design (docs/09, work package D-01) ----------------------------------------

# Generate design/dist (CSS variables, TypeScript constants, terminal colours) from design/tokens.json.
design:
    node design/build.mjs

# Fail if design/dist is stale or a contrast pair in design/tokens.json is below WCAG AA.
design-check:
    node design/build.mjs --check

# No raw colours, lengths or durations in the extension outside the tokens (docs/09 §11 point 5); the self-test plants faults first.
design-lint:
    node design/check-ui-values.mjs --self-test
    node design/check-ui-values.mjs {{ ext }}

# Re-render the pattern book's demo sigils and home seals with pr-sigil (D-02).
demo-sigils:
    cargo run -q -p pr-sigil --example render target/sigil-preview
    node design/demo-sigils.mjs target/sigil-preview

# Rebuild the WOFF2 font subsets (downloads, checks SHA-256, pinned fonttools in a venv below target/).
fonts:
    design/fonts/build-fonts.sh

# Rebuild the Phosphor icon sprite from design/icons/icons.txt (checks the npm integrity hash).
icons:
    design/icons/build-icons.sh

# --- Repository ------------------------------------------------------------------

# User texts in i18n/: same keys and variables in de and en, no exclamation
# marks, terms from i18n/terms.toml (ADR 0421).
i18n:
    cargo run --quiet --locked --package pr-i18n --features check --bin pr-i18n-check -- i18n

# Every file has licence and copyright information (REUSE).
reuse:
    reuse lint

# Two CLI instances pair against a real passreachd (F-pairing).
pair-e2e:
    cargo build --release -p pr-cli -p pr-server
    python3 -I tools/ci/pair-e2e.py target/release

# Every attack of a malicious server (T-01) on the real client, with a real
# passreachd behind tools/evil-server. `just test` runs these tests too.
attack-test:
    cargo build --locked -p pr-server --bin passreachd
    cargo nextest run --locked -p pr-evil-server

# End-to-end recovery code (R-01) of CLI instances against a real passreachd.
recovery-e2e:
    cargo build --release -p pr-cli -p pr-server
    python3 -I tools/ci/recovery-e2e.py target/release

# --- Long runs (docs/05 §2.5) -----------------------------------------------------

# Soak test with three clients against a real passreachd (T-02,
# tools/soak/README.md): 24 hours by default. An interrupted run continues
# when started again; report: target/soak/report.jsonl.
soak seconds="86400" *args="": _soak-build
    target/release/pr-soak run --seconds {{ seconds }} --dir target/soak {{ args }}

# The fixed scenarios (G1, restore, ...) and ten minutes of soak, as in CI.
soak-short: _soak-build
    target/release/pr-soak scenario all --dir target/soak-short
    target/release/pr-soak run --seconds 600 --round 200 --checkpoint 20 --fresh --dir target/soak-short

_soak-build:
    cargo build --release --locked -p pr-soak -p pr-server -p pr-cli

# Fuzz every target of every crate (tools/fuzz/targets.toml), one hour each by
# default, `jobs` at a time (0: one per core); report in target/fuzz/report.md
# (ADR 0760). Needs the dated nightly and cargo-fuzz (nightly_toolchain above).
fuzz-long seconds="3600" jobs="0":
    PR_FUZZ_NIGHTLY={{ nightly_toolchain }} python3 -I tools/fuzz/fuzz.py run --seconds {{ seconds }} --jobs {{ jobs }}

# Whether the fuzz oracles work: plants the bugs of tools/fuzz/plants.toml one
# by one in a copy of the tree; its target must find each. After a change to an
# oracle, a fixture or a corpus (ADR 0760).
fuzz-plants seconds="120":
    PR_FUZZ_NIGHTLY={{ nightly_toolchain }} python3 -I tools/fuzz/fuzz.py plants --seconds {{ seconds }}

# Short fuzz run for CI (docs/05 §2.5: five minutes per target), after the
# known findings (crates/*/fuzz/known): each must still be open. The pr-crypto
# targets get theirs from crypto-fuzz in the CI crypto job and in `just ci`.
fuzz-short seconds="300" jobs="0":
    PR_FUZZ_NIGHTLY={{ nightly_toolchain }} python3 -I tools/fuzz/fuzz.py known
    PR_FUZZ_NIGHTLY={{ nightly_toolchain }} python3 -I tools/fuzz/fuzz.py run --seconds {{ seconds }} --jobs {{ jobs }} --skip pr-crypto

# Reports new and changed tests that are green without the change since `base`
# (committed changes, own worktree; a report, never a gate; ADR 0701).
# Do the new tests prove the change? Lists those that do not.
red-probe base="main":
    python3 tools/red-probe.py {{ base }}

# --- Everything CI runs -------------------------------------------------------------

# Run every check CI runs. The fast repository checks come first.
ci: reuse lint-config release-test no-heldback g0-freeze npm-pins i18n design-check design-lint fmt-check lint test test-release-server contract-selfcheck deny audit vet coverage simd-gate crypto-feature-gate crypto-diff crypto-timing crypto-fuzz store-feature-gate store-load store-browser wasm wasm-smoke wasm-real-endless wasm-example vectors ext-build ext-lint ext-typecheck ext-audit webext-audit ext-first-day ext-test
    @echo "ci: all checks passed."

# Refreshes the bundled Public Suffix List of pr-match (C-08) from its only
# source and updates LIST_VERSION; review the diff, run the pr-match tests.
psl-update:
    curl -fsS -m 60 -o crates/pr-match/data/public_suffix_list.dat.new https://publicsuffix.org/list/public_suffix_list.dat
    grep -q '===END PRIVATE DOMAINS===' crates/pr-match/data/public_suffix_list.dat.new
    mv crates/pr-match/data/public_suffix_list.dat.new crates/pr-match/data/public_suffix_list.dat
    v=$(sed -n 's|^// VERSION: ||p' crates/pr-match/data/public_suffix_list.dat) && sed -i.bak "s|^pub const LIST_VERSION: &str = \".*\";|pub const LIST_VERSION: \&str = \"$v\";|" crates/pr-match/src/psl.rs && rm crates/pr-match/src/psl.rs.bak
    cargo test -p pr-match
# Generate the CLI man page and shell completions into dist/ (L-02).
cli-docs:
    mkdir -p dist/completions
    cargo run -q -p pr-cli -- man > dist/passreach.1
    cargo run -q -p pr-cli -- completions bash > dist/completions/passreach.bash
    cargo run -q -p pr-cli -- completions zsh > dist/completions/_passreach
    cargo run -q -p pr-cli -- completions fish > dist/completions/passreach.fish
