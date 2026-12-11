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
Docker, `sqlite3` and Python 3 are used by later work packages.

Commands used on the reference machine:

```sh
brew install rustup just binaryen age reuse
brew install --cask firefox
rustup toolchain install stable --profile default --component llvm-tools-preview
rustup default stable
rustup target add wasm32-unknown-unknown
rustup toolchain install nightly --profile minimal   # only for cargo-fuzz
```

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
`llvm-tools-preview` and the `wasm32-unknown-unknown` target. rustup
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
| `apps/extension` | Vite 8.4.2, Preact 11.3.0, TypeScript 6.0.3, ESLint 10.16.0, typescript-eslint 8.75.0, @playwright/test 1.66.0 |
| `tools/web-ext` | web-ext 10.9.0, only for `just ext-dev` (see ADR 0003) |

```sh
cd apps/extension
npm ci --ignore-scripts                    # always from the lockfile
npx playwright install chromium firefox    # browsers go to ~/Library/Caches/ms-playwright
```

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
web-ext 10.9.0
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
| `just ext-build` / `ext-lint` / `ext-typecheck` / `ext-audit` / `ext-test` | extension checks |
| `just ext-dev [firefox\|chromium]` | rebuild on change and run the extension in a browser |
| `just reuse` | licence and copyright information for every file |
| `just vectors`, `just soak`, `just fuzz-long` | placeholders until their work packages land; they succeed and say so |

`just deny`, `just audit` and the first `cargo` call need network access
(advisory database, crates.io index, toolchain download).

## 6. Known problems

- **Firefox does not start headless on the reference machine.** Both
  Playwright's Firefox and the installed Firefox 162.0 exit immediately with
  `Could not find profile folder.` when started with `-headless -profile
  <dir>` from the agent's shell, for profile directories in three different
  places. The cause is not found; it may be specific to the sandboxed shell
  the build agent ran in. Therefore `just ext-test` and CI run Chromium only,
  and `just ext-test-firefox` exists but has never passed. Try it in a normal
  terminal first; work packages F-03g–i and T-04 need Firefox.
- `just ext-dev` was not run end to end by the build agent because it opens a
  browser window. Its parts were run separately: `vite build --watch`, the
  `tools/web-ext` install, and `web-ext lint` on the built extension.
- `reuse lint` consults git for ignored files. In a checkout where a whole
  directory is still untracked, ignored directories below it (such as
  `node_modules`) are scanned and reported; commit or `git add` first.
