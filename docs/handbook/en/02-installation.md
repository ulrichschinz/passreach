# 2. Installation

PassReach 0.2.0-alpha.1 has **no published binary releases and no packages
yet**. You build it from source. The release chain that prepares archives
for macOS arm64 and Linux x86_64 and the store packages of the extension
exists ([release archives](#release-archives-prepared-not-published)),
as do an [install script](#install-script-cli-and-server) for the CLI and
the server and a [Homebrew formula draft](#homebrew-formula-draft-not-published);
signed releases are planned (see the [roadmap](../../../ROADMAP.md)).

> PassReach is an alpha. Read the [alpha warning](index.md) before you store
> real passwords.

## What you build

| Program | Built from | What it is |
|---|---|---|
| `passreachd` | `crates/pr-server` | the server |
| `passreach` | `crates/pr-cli` | the command-line client |
| browser extension "PassReach (alpha)" | `apps/extension` + `crates/pr-wasm` | the extension for Chromium-based browsers and Firefox |
| `passreach-admin` | `crates/pr-admin` | admin tool: invitations, accounts, server info, backup, `doctor` (see the server chapter) |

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

## Install script (CLI and server)

`tools/release/install.sh` (or `just install`) puts `passreach`,
`passreachd` and `passreach-admin` into `~/.local/bin`, the man page into
`~/.local/share/man/man1` and the completions for bash, zsh and fish below
`~/.local/share`. It needs no root.

```sh
just install                                   # dist/ archive of this version if present, else a release build
tools/release/install.sh --archive dist/passreach-0.2.0-alpha.1-macos-arm64.tar.gz
tools/release/install.sh --from-source         # always build from this checkout
tools/release/install.sh --prefix /opt/passreach   # another place (absolute path)
tools/release/install.sh --dry-run             # show the steps, change nothing
```

- An archive is only installed if the checksum file `<archive>.sha256` lies
  next to it and matches. There is no option to skip the check. Paths in the
  archive outside its own top directory are refused.
- Building from source needs the [requirements](#requirements) for the
  server and the CLI.
- If `~/.local/bin` is not on your `PATH`, the script says so and prints the
  `export` line for your shell profile.
- The zsh completion is found when `~/.local/share/zsh/site-functions` is in
  your `fpath`; bash-completion and fish find theirs on their own.
- Running the script again updates the programs (and restarts the user
  service, if you set one up); it never touches keys or data.

### The server as a user service

```sh
tools/release/install.sh --service
```

also starts `passreachd` on `http://127.0.0.1:8787` under your user: on
macOS as the launchd agent `org.passreach.passreachd`
(`~/Library/LaunchAgents/org.passreach.passreachd.plist`), on Linux as the
systemd user unit `passreachd.service` (`~/.config/systemd/user/`). The
server keeps its data in `~/.passreach-server` (mode 0700; on macOS the log
is `passreachd.log` there, on Linux `journalctl --user -u passreachd`) and
starts with the [seed key](03-server.md#the-seed-key)
`~/.config/passreachd-seed-key`. The script creates that key once (0600) and
never overwrites it: **copy it off the machine**; without it the server
identity is lost. `PASSREACH_SERVER_DATA` and `PASSREACH_SEED_KEY` choose
other paths.

The service starts without an invitation. To create one for the
[first account](04-first-account.md), stop the service, create it with
[`passreach-admin`](03-server.md#managing-invitations-with-passreach-admin)
(it prints the link once) and start the service again:

```sh
launchctl bootout gui/$(id -u)/org.passreach.passreachd          # Linux: systemctl --user stop passreachd
passreach-admin --data ~/.passreach-server invite create --seed-key ~/.config/passreachd-seed-key
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.passreach.passreachd.plist   # Linux: systemctl --user start passreachd
```

For a home server that other devices reach through Tailscale, use the
system service of [chapter 3](03-server.md#running-as-a-service) instead.

### Uninstall with the script

```sh
tools/release/install.sh --uninstall
```

stops and removes the user service and deletes exactly the files listed in
`~/.local/share/passreach/install-manifest`. The server data, the seed key
and the CLI data (`~/.passreach`) stay; delete them yourself if you want to
(securely, if they ever held anything other than test data).

## Homebrew formula (draft, not published)

There is no PassReach tap yet. `packaging/homebrew/passreach.rb` is a draft
of the formula a release will use. It installs the native archive (programs,
man page, completions) and offers `brew services start passreach`, with the
data in `$(brew --prefix)/var/passreach/data` and a seed key created once in
`$(brew --prefix)/etc/passreach/seed-key`. A maintainer generates it from the
archives in `dist/`:

```sh
just release-native
just release-homebrew                                  # dist/homebrew/passreach.rb with file:// URLs
just release-homebrew --base-url https://<host>/0.2.0-alpha.1/ --out packaging/homebrew/passreach.rb
```

The generator re-computes the SHA-256 of every archive and stops if it
differs from the `.sha256` file. Installing the draft with Homebrew was **not
tested** (it is only checked with `ruby -c` and the release tests); until a
tap exists, use the install script.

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
usage: passreachd --data DIR [--port N] [--listen ADDR] [--new-invite] [--trusted-proxy] [--no-rate-limits] [--no-request-log] [--seed-key FILE]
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

For your own server, build the real variant:

```sh
just ext-build-alpha                  # server with an https:// address
PR_DEV_HOSTS=1 just ext-build-alpha   # server on http://127.0.0.1, same machine
```

This compiles `crates/pr-wasm` to WebAssembly with the real client
(`target/wasm-pkg-real`), installs the extension's pinned npm dependencies
and builds the extension twice:

- `target/extension-chromium/`: the Chromium build
- `apps/extension/dist/`: the Firefox build

Build options (environment variables):

| Variable | Effect |
|---|---|
| `PR_DEV_HOSTS=1` | Grants the extension access to `http://127.0.0.1` at install time, so signing in to a local `passreachd` needs no permission prompt. Without it, the sign-in form asks the browser for permission to reach your server. For a server with an `https://…ts.net` address build **without** this variable. |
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

The browser knows the extension by the path of this folder and keeps the
account under it. Leave the folder where it is: loaded from another path, it is
a new extension without an account. `cargo clean` deletes the folder; build
again before you start the browser. If the account is gone, sign in again with
the kit link.

Brave has the same page as `brave://extensions`, with the same buttons. The
extension was tried in Google Chrome 159 and Brave 159 (2026-12-30: create an
account, import, lock, unlock, fill). Edge and Vivaldi have such a page too; they
were not tested.

### Load the extension in Firefox

1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…** and choose the file
   `apps/extension/dist/manifest.json`.

Firefox removes a temporary add-on when it closes, so you load it again after
each restart. The add-on ID is fixed, but whether Firefox keeps the stored
account when a temporary add-on goes away was not tested: keep the kit link at
hand. If the sign-in form says that PassReach needs your permission to reach
the server, allow it.

### After a rebuild

After you rebuild the extension, click the reload button of the extension
(Chrome: on its card in `chrome://extensions`; Firefox: **Reload** in
`about:debugging`). Reloading locks the vault; the account stays, and you
unlock with the master password. **Removing** the extension deletes its local
data: afterwards you need the kit link again.

## Updating

```sh
git pull
cargo build --release -p pr-server -p pr-cli
just ext-build-alpha   # if you use the extension; with PR_DEV_HOSTS=1 for http://127.0.0.1
```

If you installed with the script, run `just install` (or
`tools/release/install.sh --from-source`) after `git pull` instead of the
`cargo build` line; it replaces the programs and restarts the user service.

Before you update a server that holds data you care about, read
[upgrading the server](03-server.md#upgrading). The databases are upgraded by
tested migrations (ADR 0699), and the specification is frozen (G0). Still
make a backup and an [export](05-cli.md#export) first.

## Uninstalling

- Remove the extension in `chrome://extensions` or `about:addons`.
- Delete the binaries you copied, or run `tools/release/install.sh --uninstall`
  if you installed with the [script](#uninstall-with-the-script).
- Delete the server's data directory and the CLI's data directory
  (default `~/.passreach`). Both hold keys; delete them securely if they
  ever held anything other than test data.
