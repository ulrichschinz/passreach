# 2. Installation

PassReach 0.2.0-alpha.1 has **no published binary releases and no packages
yet**. You build it from source. The release chain that prepares archives
for macOS arm64 and Linux x86_64 and the store packages of the extension
exists ([release archives](#release-archives-prepared-not-published));
signed releases are planned (see the [roadmap](../../../ROADMAP.md)).

> Use test data only. See the [alpha warning](index.md).

## What you build

| Program | Built from | What it is |
|---|---|---|
| `passreachd` | `crates/pr-server` | the server |
| `passreach` | `crates/pr-cli` | the command-line client |
| browser extension "PassReach (alpha)" | `apps/extension` + `crates/pr-wasm` | the extension for Chromium-based browsers and Firefox |
| `passreach-admin` | `crates/pr-admin` | admin tool; in the alpha it only prints its version (planned) |

The programs report the release version (`passreach version` prints
`passreach 0.2.0-alpha.1`). The extension shows `0.2.0-alpha.1` in Chromium
and `0.2.0.1` in Firefox, which accepts only dotted numbers.

## Release archives (prepared, not published)

A maintainer can build the same archives a release will contain:

```sh
just release-native     # dist/passreach-0.2.0-alpha.1-macos-arm64.tar.gz (on a Mac)
just ext-package        # dist/release/: Chromium and Firefox zips, source zip, notes, SHA256SUMS
```

Each native archive holds `passreachd`, `passreach`, `passreach-admin`, the
man page and the shell completions. Check it with
`shasum -a 256 -c passreach-0.2.0-alpha.1-macos-arm64.tar.gz.sha256`, unpack
it with `tar xzf …` and put the programs on your `PATH`. The extension zips
can be loaded like the build output below (Chromium: unpack, then "Load
unpacked"; Firefox: `about:debugging`, "Load Temporary Add-on", choose the
zip). Details, the version mapping and the signing steps are in
[`docs/release.md`](../../release.md).

## Requirements

Verified on macOS (Apple Silicon) and on Linux (x86_64).

For the server and the CLI:

- **git**
- **rustup**. The repository pins Rust **1.100.1** in `rust-toolchain.toml`;
  rustup installs that toolchain (with the WebAssembly targets) on the first
  `cargo` call inside the repository.
- **A C compiler**. SQLite is compiled into the binaries (`rusqlite` with
  the `bundled` feature). On macOS the Xcode Command Line Tools
  (`xcode-select --install`), on Linux `gcc` or `clang` (for example the
  `build-essential` package on Debian/Ubuntu).

Additionally for the browser extension:

- **just** (command runner)
- **Node.js 22.12 or newer** with `npm`
- **wasm-bindgen-cli 0.2.130**, exactly the version of the `wasm-bindgen`
  crate in `Cargo.lock`
- Chrome/Chromium 121 or newer, or Firefox 140 or newer

For the clipboard (`passreach copy`): on macOS `pbcopy` (built in); on Linux
`wl-copy` (Wayland) or `xclip`.

On macOS with Homebrew:

```sh
brew install rustup just node
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"   # Homebrew's rustup is keg-only
cargo install --locked wasm-bindgen-cli --version 0.2.130            # only for the extension
```

On Debian or Ubuntu (package names may differ on other distributions):

```sh
sudo apt install git build-essential curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # rustup, see rustup.rs
# for the extension: just, Node.js >= 22.12 from your distribution or nodejs.org, then
cargo install --locked wasm-bindgen-cli --version 0.2.130
```

Contributors who want to run the full test suite need more tools;
[`docs/dev-setup.md`](../../dev-setup.md) and `just setup` cover them.

## Get the source

```sh
git clone <repository-url> passreach
cd passreach
```

## Build the server and the CLI

Always use a **release build**. The key derivation (Argon2id with 256 MiB)
is very slow in a debug build.

```sh
cargo build --release -p pr-server -p pr-cli
```

The binaries are then in `target/release/`:

```sh
./target/release/passreachd --help
./target/release/passreach version
```

`passreachd --help` prints its usage line (and exits with status 2, as for
every argument error):

```
usage: passreachd --data DIR [--port N] [--listen ADDR] [--new-invite] [--no-rate-limits] [--test-control] [--seed-key FILE]
```

You can copy the two binaries anywhere on your `PATH`, for example
`~/.local/bin`. The rest of this handbook writes `passreachd` and
`passreach` for them.

A release build of both binaries took about 1.5 minutes on a 32-core Linux
machine with a warm compiler cache; a first build takes longer.

## Build the browser extension

The extension has two variants:

| Variant | Command | Extension name | What it runs on |
|---|---|---|---|
| **alpha** (real client) | `just ext-build-alpha` | "PassReach (alpha)" | your `passreachd` |
| demo | `just ext-build` | "PassReach (pre-alpha, demo data)" | built-in sample data; stores nothing |

For the alpha, build the real variant:

```sh
PR_DEV_HOSTS=1 just ext-build-alpha
```

This compiles `crates/pr-wasm` to WebAssembly with the real client
(`target/wasm-pkg-real`), installs the extension's pinned npm dependencies
and builds the extension twice:

- `target/extension-chromium/`: the Chromium build
- `apps/extension/dist/`: the Firefox build

Build options (environment variables):

| Variable | Effect |
|---|---|
| `PR_DEV_HOSTS=1` | Grants the extension access to `http://127.0.0.1` at install time, so signing in to a local `passreachd` needs no permission prompt. **This is the only variant that was tested in the alpha.** Without it, the sign-in form asks the browser for permission to reach your server. |
| `PR_CLIENT=real`, `PR_WASM_PKG=<dir>` | Set by `just ext-build-alpha` itself (via `just ext-build-real <dir>`); you do not need them directly. |

The extension may reach `https://` servers and plain `http://` only on
`localhost` and `127.0.0.1` (its content security policy). `passreachd`
speaks plain HTTP on loopback only: either run the extension on the
**same machine**, or put HTTPS in front of the server with `tailscale serve`
([chapter 3](03-server.md)) and use `https://<machine>.<tailnet>.ts.net`;
the setup and sign-in pages then ask the browser for access to that host.

### Load the extension in Chrome or Chromium

1. Open `chrome://extensions`.
2. Switch on **Developer mode** (top right).
3. Click **Load unpacked** and choose the folder `target/extension-chromium`.
4. The setup page opens in a new tab. Continue with
   [chapter 4](04-first-account.md) or [chapter 6](06-extension.md#sign-in).

Other Chromium-based browsers (Edge, Brave, Vivaldi) have the same page
under their own name; they were not tested.

### Load the extension in Firefox

1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…** and choose the file
   `apps/extension/dist/manifest.json`.

Firefox removes a temporary add-on when it closes, so you load it again after
each restart. Firefox with the real client was **not re-tested** in the alpha
run. If the sign-in form says that PassReach needs your permission to reach
the server, allow it.

### After a rebuild

After you rebuild the extension, click the reload button of the extension
(Chrome: on its card in `chrome://extensions`; Firefox: **Reload** in
`about:debugging`). Reloading ends the background, so you must sign in again
(the alpha keeps the account only in memory).

## Updating

```sh
git pull
cargo build --release -p pr-server -p pr-cli
PR_DEV_HOSTS=1 just ext-build-alpha   # if you use the extension
```

Before you update a server that holds data you care about, read
[upgrading the server](03-server.md#upgrading). There is no promise yet that
the data format of the alpha stays readable by later versions.

## Uninstalling

- Remove the extension in `chrome://extensions` or `about:addons`.
- Delete the binaries you copied.
- Delete the server's data directory and the CLI's data directory
  (default `~/.passreach`). Both hold keys; delete them securely if they
  ever held anything other than test data.
