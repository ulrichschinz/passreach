# Development setup

How to get from a fresh checkout to a green `just ci`. Written for and
verified on macOS (Apple Silicon, macOS 27.2.1) on 2026-12-11; Linux differs
only in how the system tools are installed.

## Short version

```sh
just setup   # verifies system tools, installs the pinned cargo and npm tools
just ci      # everything CI runs
```

`just setup` is idempotent: it reports what is present, installs what is
missing or has the wrong version, and changes nothing else. It never
installs system tools itself; it tells you which are missing.

## 1. System tools

Needed: `rustup`, `just`, Node.js (>= 22.12) with `npm`, `reuse`, `binaryen`
(`wasm-opt`), `age`, and for manual testing Firefox and a Chromium browser.
Docker and `sqlite3` are used by later work packages. Python 3 is needed only by `just fonts`.

Commands used on the reference machine:

```sh
brew install rustup just binaryen age reuse
brew install --cask firefox
rustup toolchain install stable --profile default --component llvm-tools-preview
rustup default stable
rustup target add wasm32-unknown-unknown wasm32-wasip1
```

`just setup` additionally installs the dated nightly `nightly-2026-12-10`
(variable `nightly_toolchain` in the `justfile`), used only by cargo-fuzz.

CI installs `reuse` 6.3.0 from `tools/reuse/requirements.txt` with
`pip install --require-hashes`; locally any `reuse` 6.3.0 will do.

### PATH note for Homebrew's rustup

Homebrew's `rustup` is keg-only and does not put `cargo` on the `PATH`, and
`cargo install` places binaries in `~/.cargo/bin`. Add both to your shell:

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
```

The `justfile` prepends the same two directories itself, so `just` recipes
work without this line; you need it for calling `cargo` directly.

### The pinned Rust toolchain

`rust-toolchain.toml` pins Rust **1.100.1** with `rustfmt`, `clippy`,
`llvm-tools-preview` and the `wasm32-unknown-unknown` and `wasm32-wasip1` targets
(the second runs the vector harness `pr-vectors` in Node and browsers, ADR 0010). rustup
installs it automatically on the first `cargo` call inside the repository
(as a toolchain named `1.100.1-…`, separate from `stable`).

## 2. Cargo tools

Installed by `just setup` with `cargo install --locked <crate> --version
<version>`; the versions are pinned at the top of the `justfile` and are the
same ones CI installs.

| Tool | Version | Used by |
|---|---|---|
| cargo-nextest | 0.9.152 | `just test`, `just coverage` |
| cargo-deny | 0.22.3 | `just deny` |
| cargo-audit | 0.23.0 | `just audit` |
| cargo-vet | 0.10.4 | `just vet` |
| cargo-llvm-cov | 0.9.4 | `just coverage` |
| wasm-bindgen-cli | 0.2.130 | `just wasm` |
| cargo-fuzz | 0.13.2 | `just fuzz-long` (needs nightly) |

`wasm-bindgen-cli` must always have exactly the version of the
`wasm-bindgen` crate in `Cargo.lock`; change both together.

## 3. npm tools (project-local)

Nothing is installed globally. Two packages, each with a committed lockfile
and an `.npmrc` that sets `ignore-scripts=true` and `save-exact=true`:

| Directory | Contents |
|---|---|
| `apps/extension` | Vite 8.4.2, Preact 11.3.0, TypeScript 6.0.3, ESLint 10.16.0, typescript-eslint 8.75.0, @playwright/test 1.66.0, @axe-core/playwright 4.14.1 (ADR 0444), @types/node 22.20.8 |
| `tools/web-ext` | web-ext 10.10.0: `just ext-dev`, and Mozilla's add-on linter in `just ext-lint` (ADRs 0003, 0006, 0007) |

```sh
cd apps/extension
npm ci --ignore-scripts                    # always from the lockfile
npx playwright install chromium firefox    # browsers go to ~/Library/Caches/ms-playwright
```

`just ext-browsers` does the browser install and, on macOS, also builds the
Firefox wrapper described in section 6. `just npm-pins` fails on any
dependency that is not pinned to an exact version.

`just ext-test` serves the built extension on `127.0.0.1:4173`. To run it in
several checkouts at once, give each its own port: `PR_EXT_PORT=4273 just
ext-test` (or `just ci`). The preview server, the Playwright config and the
network test read the same variable.

To add or update a dependency use `npm install --ignore-scripts --save-exact
<name>@<version>`, commit the lockfile, and give the reason in the commit.

## 4. Versions on the reference machine

Output of the `--version` commands on 2026-12-11:

```
rustc 1.100.1 (20ddd0171 2026-11-25)
cargo 1.100.1 (3acc79c0c 2026-11-05)
rustup 1.29.3 (2026-11-02)
just 1.59.0
cargo-nextest 0.9.152 (26ebeda79 2026-11-13)
cargo-deny 0.22.3
cargo-audit-audit 0.23.0
cargo-vet 0.10.4
cargo-fuzz 0.13.2
cargo-llvm-cov 0.9.4
wasm-bindgen 0.2.130
wasm-opt version 134
age v1.4.0
reuse, version 6.3.0
node v26.12.1
npm 11.20.0
bun 1.3.14
playwright Version 1.66.0
web-ext 10.10.0 (updated after this list was taken)
Mozilla Firefox 162.0
Google Chrome 158.0.8127.108
Docker version 29.5.2, build 79eb04c
sqlite3 3.54.0
Python 3.15.3
Homebrew 7.0.20
```

## 5. Daily use

| Command | What it does |
|---|---|
| `just ci` | every check CI runs, in order; must be green before a merge |
| `just fmt` / `just fmt-check` | format / check formatting |
| `just lint` | Clippy, warnings are errors |
| `just test` | nextest plus doc tests |
| `just deny` / `just audit` / `just vet` | supply-chain checks for Rust |
| `just coverage` | line coverage, writes `coverage/lcov.info` |
| `just wasm` | builds `pr-wasm` and its bindings into `target/wasm-pkg` |
| `just ext-build` / `ext-lint` / `ext-typecheck` / `ext-audit` / `ext-test` | extension checks; `ext-lint` includes `web-ext lint`, `ext-test` runs Chromium and Firefox |
| `just webext-audit` | `npm audit` for `tools/web-ext` with the allow-list of ADR 0007 |
| `just i18n` | user texts in `i18n/`: same keys and variables in de and en, no exclamation marks, term list (ADR 0421) |
| `just lint-config` / `just npm-pins` | lint policy and exact npm pins are in place (ADR 0005) |
| `just no-heldback` | `tests/sites-heldback/` (the held-back T-03b pages) is neither present nor tracked on this branch |
| `just ext-dev [firefox\|chromium]` | rebuild on change and run the extension in a browser |
| `just reuse` | licence and copyright information for every file |
| `just design` / `design-check` / `design-lint` | regenerate `design/dist` from `design/tokens.json` / check it is current and contrast holds / no raw colours, lengths or durations in the extension (ADRs 0440, 0444) |
| `just fonts` / `just icons` / `just demo-sigils` | rebuild font subsets (pinned fonttools in a venv below `target/`) / the icon sprite / the pattern book's sigils from pr-sigil; not part of `ci` |
| `just vectors` | every pr-vectors suite natively and as wasm32-wasip1 in Node, Chromium and Firefox, the external harnesses (including `pr-format`'s reference-decoder check, needs python3) and the hand-off check of `tools/vectors/handed-off-rules.json` (`tools/vectors/README.md`) |
| `just fuzz-long [seconds]` / `just fuzz-short` | every fuzz target, one hour each by default (the pr-crypto targets via `just crypto-fuzz`, then the pr-format targets in parallel) / the pr-format targets for five minutes each, as in CI (pr-crypto's short run is `just crypto-fuzz`); needs the dated nightly |
| `just soak [seconds]` / `just soak-short` | soak test with three clients against a real `passreachd`, 24 hours by default, continues after an interruption / the fixed end-to-end scenarios (G1, restore) and ten minutes of soak, as in CI (`tools/soak/README.md`) |

`just deny`, `just audit` and the first `cargo` call need network access
(advisory database, crates.io index, toolchain download).

## 6. Known problems

- **Playwright's Firefox on macOS needs a wrapper (ADR 0008).** macOS
  app-data protection blocks Playwright's own Firefox from creating
  `~/Library/Application Support/Firefox` (only the Mozilla-signed
  `/Applications/Firefox.app` may create it); Firefox then exits with
  `Could not find profile folder.`.
  `tools/playwright-firefox-macos/setup.sh` (run by `just setup`,
  `just ext-browsers` and `just ext-test`) builds a symlink mirror of
  Playwright's Firefox in `target/playwright-firefox-macos/` whose
  `application.ini` names the profile root `PassReachPlaywrightFirefox`, and
  a wrapper that `playwright.config.ts` uses as the Firefox executable.
  **The first Firefox test run creates the directory
  `~/Library/Application Support/PassReachPlaywrightFirefox`.** It may be
  deleted at any time. No system setting is changed. Linux needs nothing.
- `just ext-dev` was not run end to end by the build agent because it opens a
  browser window. Its parts were run separately: `vite build --watch`, the
  `tools/web-ext` install, and `web-ext lint` on the built extension.
- `reuse lint` consults git for ignored files. In a checkout where a whole
  directory is still untracked, ignored directories below it (such as
  `node_modules`) are scanned and reported; commit or `git add` first.
