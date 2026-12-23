# Building and testing

How to build and test everything, what each `just` recipe checks, what CI
runs, how to run the server, the CLI and the extension from source, and how
work is reviewed before it reaches `main`. The one-time machine set-up is
described in more detail in [docs/dev-setup.md](../dev-setup.md); this page
summarises it.

> PassReach is an **alpha** (0.1.0-alpha.1): no external audit, no security
> review of the alpha sprint code. Run it with test data only.

## Prerequisites

| Tool | Notes |
|---|---|
| `rustup` | `rust-toolchain.toml` pins Rust **1.100.1** with `rustfmt`, `clippy`, `llvm-tools-preview` and the targets `wasm32-unknown-unknown` and `wasm32-wasip1`; rustup installs it on the first `cargo` call in the repository |
| `just` | task runner; every check is a recipe |
| Node.js ≥ 22.12 and `npm` | extension, vector harness in Node and browsers, design tools |
| `reuse` 6.3.0 | licence check (CI installs it hash-pinned from `tools/reuse/requirements.txt`) |
| `binaryen` (`wasm-opt`), `age` | listed by `just setup` |
| `python3` | spec tools, `just vectors` (reference decoder), `just fonts` |
| Firefox and a Chromium browser | manual testing; Playwright downloads its own browsers for tests |

Cargo tools, installed by `just setup` at the versions pinned at the top of
the `justfile`: `cargo-nextest` 0.9.152, `cargo-deny` 0.22.3, `cargo-audit`
0.23.0, `cargo-vet` 0.10.4, `cargo-llvm-cov` 0.9.4, `wasm-bindgen-cli`
0.2.130 (must equal the `wasm-bindgen` crate version in `Cargo.lock`),
`cargo-fuzz` 0.13.2 with the dated nightly `nightly-2026-12-10` (fuzzing only).

The reference set-up is macOS on Apple Silicon with Homebrew; Linux differs
only in how the system tools are installed. On macOS, Homebrew's `rustup` is
keg-only; for calling `cargo` directly add it and `~/.cargo/bin` to your
`PATH` (the `justfile` does this for its own recipes):

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
```

## First build

```sh
git clone <repository-url> passreach
cd passreach
just setup      # verifies system tools, installs the pinned cargo and npm tools (idempotent)
just ci         # everything CI runs; takes about an hour on a laptop
```

`just setup` never installs system tools itself; it tells you which are
missing. `just deny`, `just audit` and the first `cargo` call need network
access.

Optional, for faster rebuilds across several checkouts:

```sh
export RUSTC_WRAPPER=sccache CARGO_INCREMENTAL=0
```

`CARGO_INCREMENTAL=0` lets sccache cache workspace crates too.

## Running from source

Use **release builds** for anything that derives keys: Argon2id runs with
256 MiB and is very slow in a debug build.

### Server and CLI

```sh
cargo build --release -p pr-server -p pr-cli      # target/release/passreachd and target/release/passreach
```

Start a local server with throwaway data and one invitation:

```sh
./target/release/passreachd --data ./tmp/server --new-invite
```

It prints `server_id`, the invitation token and an invitation link
(`passreach:invite?u=…&f=…&t=…`), and listens on `http://127.0.0.1:8787`
until Ctrl-C. Options:

| Option | Meaning |
|---|---|
| `--data DIR` | required; state in `DIR/passreachd.sqlite3` (mode 0600; the server seed is stored there **unencrypted** unless `--seed-key` is given) |
| `--port N` | port on 127.0.0.1 (default 8787) |
| `--listen ADDR` | full address; only loopback addresses are accepted |
| `--new-invite` | create one invitation (good for exactly one account) and print it |
| `--no-rate-limits` | tests only; not needed: `passreach unlock` keeps a session for read commands |
| `--seed-key FILE` | wrap the server seed with the 32-byte key in `FILE` (or a systemd credential) |
| `--trusted-proxy` | take the client address from the last entry of `X-Forwarded-For` (behind `tailscale serve`) |
| `--test-control` | only in a build with `--features test-control` (never a release): opens the mock's `/mock/*` control endpoints and accepts placeholder client signatures; it needs a data directory of its own (ADR 0739) |

Create an account and use it (each command asks for the master password;
`shell` stays unlocked between commands):

```sh
P=./target/release/passreach
$P --data-dir ./tmp/cli-1 init 'passreach:invite?u=…'      # the link from the server
$P --data-dir ./tmp/cli-1 add Example --url https://example.test --username alice
$P --data-dir ./tmp/cli-1 ls
$P --data-dir ./tmp/cli-1 get Example --show
$P --data-dir ./tmp/cli-1 sync
$P --data-dir ./tmp/cli-1 unlock     # session agent: read commands need no password until `lock`
$P --data-dir ./tmp/cli-1 import --bitwarden ./export.json
$P --data-dir ./tmp/cli-1 lock
$P --data-dir ./tmp/cli-1 shell
```

Server backups: `passreachd backup-key --out KEYFILE`, then
`passreachd backup --data DIR --key KEYFILE --out FILE [--seed-key FILE]` and
`passreachd restore --from FILE --key KEYFILE --data DIR [--seed-key FILE]`.
A restore rolls the server back to the backup's state.

`init` shows the server fingerprint and then the emergency kit with the
Account Secret Key and a **kit link** (`passreach:kit?…`). A second device
joins with the kit link and the master password:

```sh
$P --data-dir ./tmp/cli-2 login --device-name second-device
```

Other useful switches: `--lang en|de`, `PASSREACH_DEBUG=1` (prints the
technical cause of an error), `PASSREACH_DIR` (default data directory instead
of `~/.passreach`), and `--fake` (pr-client's in-memory demo vault; nothing is
kept). The CLI reads secrets from the terminal with echo off, or line by line
from standard input when that is not a terminal.

This flow (server start, `init`, `add`, `ls`, `get --show`, `login` of a
second CLI device with the kit link, `edit` on one device, the change visible
on the other, server restart with data and `server_id` kept) was run against
the release binaries on 2026-12-14 while writing this page.

### Browser extension

```sh
PR_DEV_HOSTS=1 just ext-build-alpha
```

This builds the real `pr-wasm` package into `target/wasm-pkg-real` (feature `real`;
the Argon2id module `pr-crypto-kdf-wasm` goes to its `kdf/` directory) and the extension "PassReach (alpha)" on
top of it: Firefox build in `apps/extension/dist`, Chromium build in
`target/extension-chromium`. `PR_DEV_HOSTS=1` adds `http://127.0.0.1/*` as a
host permission so the setup page can reach a local server without a
permission prompt; only this variant was tested. `just ext-build` (without
`-alpha`) builds the demo on the fake client.

- Chromium: open `chrome://extensions`, switch on developer mode, "Load
  unpacked", choose `target/extension-chromium`.
- Firefox: open `about:debugging#/runtime/this-firefox`, "Load Temporary
  Add-on", choose `apps/extension/dist/manifest.json`.

On the setup page (it opens after installation) choose **"I already have an account"**, enter
`http://127.0.0.1:8787`, the kit link (a bare Account Secret Key is not enough
for the real client) and the master password. `Ctrl+Shift+L` (`Cmd+Shift+L`
on macOS) opens the popup. Firefox has not been re-tested with the real core.

`just ext-dev [firefox|chromium]` rebuilds on change and runs the demo
extension in a browser through `web-ext`.

### Mock server

```sh
just mock                 # pr-mock-server on 127.0.0.1:8787, in memory, until Ctrl-C
just mock --page-size 5   # extra arguments go to pr-mock-server
```

The mock serves every endpoint of `spec/api.md` without checking client
signatures and has fault switches. It is for tests and UI work only.

## The `just` recipes

`just` alone lists the recipes in file order; `just ci` runs the set CI runs.
Recipes with parameters take the next word as their argument.

### Repository and policy

| Recipe | Checks |
|---|---|
| `reuse` | every file has licence and copyright information (`reuse lint`) |
| `lint-config` | workspace lints in place, every crate has `[lints] workspace = true`, every crate root says `#![forbid(unsafe_code)]` (ADR 0002, 0005) |
| `no-heldback` | the held-back T-03b test pages are neither present nor tracked (with a self-test) |
| `npm-pins` | every npm dependency is pinned to an exact version |
| `i18n` | `i18n/` texts: same keys and variables in de and en, no exclamation marks, fixed terms from `i18n/terms.toml` (ADR 0421) |
| `design-check` | `design/dist` is current and every contrast pair in `design/tokens.json` meets WCAG AA |
| `design-lint` | no raw colours, lengths or durations in the extension outside the tokens (with a self-test) |

### Rust

| Recipe | Checks |
|---|---|
| `fmt` / `fmt-check` | `cargo fmt` / check only |
| `lint` | Clippy on every target with all features, warnings are errors, unsafe code forbidden (`pr-wasm` and `pr-test-dit` are linted separately) |
| `test` | `test-part 1 1` (`cargo nextest run --workspace --all-features`) plus `test-doc`; CI runs `test-part` 1 to 4 of 4 on four machines; includes the API contract tests against in-process mocks |
| `contract [url]` | the API contract tests only; with a URL, serially against that server (see below) |
| `contract-selfcheck` | the contract harness fails when tests are skipped (against a `--no-admin` mock) unless `PASSREACH_CONTRACT_ALLOW_SKIP=1` (ADR 0506) |
| `coverage` | line coverage with `cargo llvm-cov`, writes `coverage/lcov.info`; thresholds: `pr-crypto/src` and `pr-format` 90 %, `pr-client` 90 % (and its fake 90 %), `pr-store/src` 85 %, `pr-i18n` 85 % |
| `deny` | cargo-deny: licences, advisories, banned crates, sources |
| `audit` | cargo-audit on `Cargo.lock`, warnings are errors |
| `vet` | cargo-vet: every third-party crate has an audit or exemption in `supply-chain/` (also for the two fuzz workspaces) |

### WASM and vectors

| Recipe | Checks |
|---|---|
| `wasm` | builds `pr-wasm` for `wasm32-unknown-unknown` (release, no fake) and the JS/TS bindings into `target/wasm-pkg`; checks that no fake ships |
| `wasm-fake` | the same with the fake, into `target/wasm-pkg-fake` |
| `wasm-smoke` | Node smoke test of the bindings against the fake |
| `wasm-example` | the example page lists the fake vault in headless Chromium |
| `wasm-real` | alpha: `pr-wasm` with the real client into `target/wasm-pkg-real`, the KDF module into its `kdf/` |
| `wasm-real-smoke base server_id` | alpha: Node smoke of `WasmClient.real()` against a running mock |
| `vectors [targets]` | every registered `pr-vectors` suite natively and as wasm32-wasip1 in Node, Chromium and Firefox with byte-identical reports and a negative control; that every vector file is read by something; the external harnesses of `tools/vectors/external.json` (including `pr-format` against the reference decoder); the hand-off coverage of `tools/vectors/handed-off-rules.json` |
| `crypto-vectors` | `pr-crypto` known-answer vectors natively, in Node, Chromium and Firefox; the four reports must be identical |
| `crypto-kdf-wasm` | the separate Argon2id WASM module: layout, KATs, residue scan |

### pr-crypto gates

| Recipe | Checks |
|---|---|
| `simd-gate` | `libcrux-ml-kem` is built portable-only (symbol scan with a positive control) |
| `crypto-feature-gate` | no production crate enables `pr-crypto`'s test-only feature |
| `crypto-diff` | 10 000-case differential tests and exhaustive byte-change tests, optimised |
| `crypto-timing [n]` | timing tests, single-threaded, Arm DIT off: four seeds per test; a finding is ≥ 3 seeds with \|t\| > 3 of one sign; a crossing of the harness control fails the run (ADR 0545) |
| `crypto-secret-flow` | no branch and no address depends on a secret: optimised code under Valgrind (x86_64 Linux with Valgrind; in CI always, not part of `just ci`) (ADR 0702) |
| `crypto-timing-dit [n]` | control run with Arm DIT on (aarch64 with FEAT_DIT only) (ADR 0547) |
| `crypto-fuzz [seconds]` | every `pr-crypto` fuzz target for the given time (default 300 s), dated nightly; fails if a target does not build, does not run or finds something |

### pr-store gates

| Recipe | Checks |
|---|---|
| `store-feature-gate` | no production crate enables `pr-store`'s test-only features |
| `store-load` | 50 000 records load natively in under a second |
| `store-browser` | the IndexedDB store in headless Chromium and Firefox: shared suite, transaction aborts, load measurement, kill test |

### Extension

| Recipe | Checks |
|---|---|
| `ext-install` | `npm ci --ignore-scripts` from the lockfile |
| `ext-build` | builds the demo extension (fake client) |
| `ext-build-real pkg` / `ext-build-alpha` | builds on a real `pr-wasm` package / builds that package first |
| `ext-lint` | ESLint with no warnings allowed, then Mozilla's add-on linter on the built extension (ADR 0006) |
| `ext-typecheck` | TypeScript strict type check |
| `ext-audit` | `npm audit` of the extension's dependencies |
| `webext-audit` | `npm audit` of `tools/web-ext` with the reviewed allow-list (ADR 0007) |
| `ext-browsers` | Playwright's Chromium and Firefox, and on macOS the Firefox wrapper (ADR 0008) |
| `ext-test` | Playwright tests in headless Chromium and Firefox: first the specs that fill pages, on a build with access to the test sites (`PR_DEV_HOSTS=1`), then everything on the normal build: smoke test, pattern book with axe in both themes, keyboard, 200 % text; screenshots to `target/pattern-book/` |
| `ext-dev [browser]` | rebuild on change and run in a browser (not part of CI) |

`ext-test` serves the built extension on `127.0.0.1:4173`. To run it in
several checkouts at once give each its own port: `PR_EXT_PORT=4273 just
ext-test`.

### Design assets (not part of CI)

`design` regenerates `design/dist` from the tokens; `fonts`, `icons` and
`demo-sigils` rebuild the font subsets, the icon sprite and the pattern book's
sigils.

### Long runs

| Recipe | What it does |
|---|---|
| `fuzz-short [seconds] [jobs]` | the known findings (each must still be open), then every fuzz target but those of `pr-crypto` for five minutes (as in CI) |
| `fuzz-long [seconds] [jobs]` | every fuzz target of every crate (`tools/fuzz/targets.toml`, ADR 0760), one hour each by default; report in `target/fuzz/report.md` |
| `fuzz-plants [seconds]` | plants the bugs of `tools/fuzz/plants.toml` in a copy of the tree; each must be found |
| `soak`, `soak-short` | three real clients against a real `passreachd` for 24 hours (continues after an interruption) / the fixed scenarios and ten minutes of it, as in CI (`tools/soak/README.md`, ADR 0761) |

## Contract tests against a real server

```sh
cargo build --release -p pr-server --features test-control
./target/release/passreachd --data ./tmp/contract --port 8799 --test-control --no-rate-limits
just contract http://127.0.0.1:8799
```

The suite resets the server through `/mock/*` before each test. On
2026-12-22 this ran 167 tests against `passreachd`: 165 passed, and the two
that need the mock's test signature were skipped. A skipped test fails the
run unless `PASSREACH_CONTRACT_ALLOW_SKIP=1` is set.

## CI

[.github/workflows/ci.yml](../../.github/workflows/ci.yml) runs on pushes to
`main`, on pull requests and in merge queues. Every check step is a `just`
recipe, so `just ci` reproduces CI locally. Actions are pinned by commit SHA,
tools by exact version, permissions are read-only and no job uses secrets.

| Job | Recipes |
|---|---|
| Rust | `lint-config`, `no-heldback`, `i18n`, `fmt-check`, `lint`, `test-release-server`, `contract-selfcheck`, `store-feature-gate`, `store-load` |
| Rust tests (four parts) | `test-part`, `test-doc` |
| Rust coverage | `coverage` |
| Supply chain | `deny`, `audit`, `vet` |
| WASM | `wasm`, `wasm-smoke`, `wasm-example`, `vectors`, `store-browser` |
| pr-crypto gates | `simd-gate`, `crypto-feature-gate`, `crypto-secret-flow`, `crypto-diff`, `crypto-timing`, `crypto-fuzz 300` |
| Fuzz | `fuzz-short` (findings are uploaded as an artefact) |
| Soak | `soak-short` (findings are named in the annotations and uploaded) |
| Extension | `npm-pins`, `design-check`, `design-lint`, `ext-build`, `ext-lint`, `ext-typecheck`, `ext-audit`, `webext-audit`, `ext-test` |
| REUSE | `reuse` |
| CI passed | fails unless every job succeeded; this is the status to require on `main` |

State: the workflow has not run on a hosted runner yet, because the
repository has not been pushed to a public host. Before the alpha sprint,
`just ci` was green locally on two machines. After the sprint merges it has
not been run on `main`; this is a known gap.

## Practical notes

- **Tiers of checks while working.** The full `just ci` takes about an hour.
  During work and in fix rounds run `just fmt-check lint` plus the tests,
  coverage and vectors of the crates you touch (for example
  `cargo nextest run -p <crate>`), the extension recipes if you touch
  `apps/extension`, and `just reuse lint-config i18n` if you touch licences,
  lint configuration or texts. Run the crypto gates (`crypto-diff`,
  `crypto-timing`, `crypto-fuzz`, `simd-gate`, `crypto-feature-gate`) when you
  touch `crates/pr-crypto`, `.cargo` or its dependencies, and `fuzz-short`
  when you touch `crates/pr-format`. Run the full `just ci` before asking for
  review and before a merge.
- **Heavy runs on a bigger machine.** If you have a many-core Linux machine,
  run the full `just ci`, the fuzz recipes, `vectors`, `coverage` and long
  Playwright suites there. Run the timing recipes on the machine whose CPU you
  care about: timing results depend on the CPU (the Apple CPU is the reference
  of ADR 0545/0547).
- **Known failures on x86_64 until the x86 bring-up lands:** `just simd-gate`
  reports a false positive from RustCrypto keccak AVX2 symbols, and
  `cargo clippy -p pr-test-dit` warns about an unused parameter. If `just ci`
  stops at one of these on x86_64, run the remaining recipes one by one there
  and these two on an Apple Silicon machine.
- **Playwright's Firefox on macOS** needs a wrapper because macOS app-data
  protection blocks it from creating its profile folder (ADR 0008).
  `tools/playwright-firefox-macos/setup.sh` builds it; the first test run
  creates `~/Library/Application Support/PassReachPlaywrightFirefox`, which
  may be deleted at any time.
- **`reuse lint` in a fresh directory:** it consults git for ignored files;
  `git add` new directories before running it.
- **Disk:** `target/` grows quickly with WASM, fuzz and coverage builds;
  delete extra clones and `node_modules` you no longer need.

## How work reaches `main`

The process is defined in [docs/05 §2](../05-implementierungsplan.md)
(German). In English:

### Work packages

One work package is one branch in its own git worktree and one person or
agent. Every package names the directories it owns; packages that run at the
same time own disjoint directories. From checkpoint G0, `spec/`, the public
API of `crates/pr-client`, `spec/api.md` and `design/tokens.json` are frozen
contracts: they change only through a spec change package (SCR-nn) with a
reason, the affected packages and updated vectors, merged before everything
else. Fakes come first (`FakeClient`, the mock server), so user interfaces and
the sync engine never wait for the slowest strand. A package is rebased onto
`main` (linear history) as soon as it passes critique.

### Build, critique, fix (mandatory for every package)

1. **Build.** The builder gets the package card, the named sections of
   docs/03, docs/08 and docs/09, and the directories it owns. It writes code
   **and** tests and meets the finish criteria below.
2. **Critique.** A fresh critic who did not see the builder's reasoning gets
   the package card, the spec sections and the diff. The critic **runs
   everything itself** (build, tests, and for user interfaces the app) and
   actively tries to break the result. Findings have a level: *Blocker* (goal
   missed, security problem, data loss), *Major* (deviation from spec or
   design, missing test, poor usability), *Minor*.
   - Packages marked 🔐 also get a **security critique** against docs/02:
     which goals Z1–Z12 are affected, new attack surface, error paths fail
     closed, no secrets in logs, constant time, and new attacks for the attack
     server T-01.
   - Packages marked 🎨 also get a **design critique** from screenshots in
     both themes (made automatically with Playwright) against the checklist of
     docs/09 §11, and a **usability critique**: the critic walks through the
     flows of docs/07 §4 and measures against docs/07 §3.
3. **Fix.** The builder fixes every Blocker and Major. Back to step 2.
4. **End** of the loop when a critique round finds no Blocker and no Major.
   After four rounds without an end, the coordinator decides: split the
   package, change the spec (SCR), or record the goal as a deliberate deviation
   in `docs/adr/`.
5. **Phase critique** at every checkpoint: a parity critic goes through the
   parity matrix of docs/07 §1 line by line and compares behaviour on the test
   sites (T-03) with Bitwarden's documented behaviour; a stability critic
   evaluates the soak run and crash reports.

The packages of batch 1 (finished 2026-12-14) also had an independent
**pre-merge verification** after the last critique round. The alpha sprint of 2026-12-14
deliberately skipped steps 2 to 5 for the sprint packages (owner decision);
they are marked "critique pending" in [docs/STATUS.md](../STATUS.md) and will
go through the loop before real data.

### Finish criteria (every package)

- Build and all tests green (`just ci`); affected test vectors green natively
  **and** in WASM.
- `cargo clippy -D warnings`, `cargo fmt --check`, `cargo deny check`; no new
  dependency without a cargo-vet entry in `supply-chain/` or a reason; for the
  extension `npm ci --ignore-scripts` and an unchanged lockfile unless
  justified.
- Core crates: `#![forbid(unsafe_code)]`, no `unwrap`/`expect`/`panic!`
  outside tests (Clippy lints), line coverage ≥ 85 % (`pr-crypto`,
  `pr-format`, `pr-vault`, `pr-account`: ≥ 90 %).
- Public functions documented; user texts in German and English.
- The merge request names the goals from docs/02 it touches and every
  deviation from the specification (none without an SCR).

### Decisions without asking

Contributors and agents resolve unclear points themselves in this order of
priority: security (goals of docs/02) before keeping data before ease of use
before simplicity of code before features. Each such decision gets a short
ADR in `docs/adr/NNNN-title.md` (format and number ranges in
[docs/adr/README.md](../adr/README.md)). Ask the project owner only when a
decision of [docs/06](../06-entscheidungen.md) part A would change, for
outward actions (publishing, registering, spending money, creating
accounts), or when a security goal seems unreachable.

### What "secure and stable" means at a checkpoint

- **Long runs** (24-hour soak, fuzzing for hours) run overnight on a
  developer machine or an own runner (`just soak`, `just fuzz-long`), and their
  report is committed. Hosted CI runs a short version per merge (five minutes
  per fuzz target, ten minutes of soak).
- **Soak (T-02):** three clients, random operations (create, change, delete,
  go offline, kill the process, restart the server) for 24 hours: the same
  `state_root` everywhere at the end, no lost field value, no crash. Planned.
- **Attack server (T-01):** every scenario is detected and leads to "server
  untrusted", never to taking over data. Planned.
- **No crashes:** fuzzers run without finding; no panic in the core on bad
  input.
- **Restart safety:** killing the process at any point of a write leaves a
  consistent local store (kill tests).

See [ROADMAP.md](../../ROADMAP.md) for the checkpoints G0 to G5 and the state
of every package.
