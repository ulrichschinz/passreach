<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

# Release chain (E-12)

How a PassReach release is prepared. The chain **prepares** everything and
**publishes nothing**: no upload to a store, no tag, no signature is made by a
script or by CI. Uploading and signing are manual steps of a maintainer on
an offline-capable machine (sections 5 and 6). Store keys never live in CI
(plan `05`, E-12).

## 1. One version

The release version is `[workspace.package] version` in the root
`Cargo.toml` (currently `0.2.0-alpha.1`). Every crate inherits it
(`version.workspace = true`), so `passreach version`, `passreachd --version`
and `passreach-admin --version` print it. The extension takes it from the
same place (`tools/release/version.mjs`); `apps/extension/package.json` and
its lockfile must carry the same string, or the extension build stops.

To bump: change `Cargo.toml`, `apps/extension/package.json`, the two
`version` fields at the top of `apps/extension/package-lock.json`, run
`cargo metadata --format-version 1 >/dev/null` (updates `Cargo.lock`), then
`just release-test`.

Browsers accept only dotted integers as the manifest `version`, and both
stores refuse an update that is not higher. SemVer pre-releases are mapped
to a fourth component below the final release:

| Release version | Manifest `version` |
|---|---|
| `X.Y.Z-alpha.N` | `X.Y.Z.N` |
| `X.Y.Z-beta.N` | `X.Y.Z.(100+N)` |
| `X.Y.Z-rc.N` | `X.Y.Z.(500+N)` |
| `X.Y.Z` | `X.Y.Z.1000` |

Chromium shows the SemVer string through `version_name`; Firefox does not
support that key and shows the dotted version.

## 2. Release notes

`CHANGELOG.md` is the only source. `just release-notes` prints the section
`## [<version>]`; while that heading does not exist yet it takes
`## [Unreleased]` and says so at the top. Before publishing, rename the
Unreleased section to `## [<version>] - <date>` and open a new empty
Unreleased section above it.

## 3. Extension packages

```sh
just ext-package        # real client; needs wasm-bindgen-cli (just setup)
```

builds the real-client extension (`just ext-build-alpha`) and writes into
`dist/release/`:

| File | For |
|---|---|
| `passreach-<version>-chromium.zip` | Chrome Web Store, Microsoft Edge Add-ons |
| `passreach-<version>-firefox.zip` | addons.mozilla.org (AMO) |
| `passreach-<version>-source.zip` | source code for Mozilla's review: the committed tree at `HEAD` (without `spikes/`) |
| `RELEASE-NOTES.md` | text for the store listings and the release page |
| `SHA256SUMS` | checksums of the four files |

The archives are reproducible: sorted entries, one fixed timestamp
(1980-01-01), fixed permissions, no extra fields (`tools/release/zip.mjs`).
Two runs on the same commit give the same bytes. The packager refuses a
demo build (fake client), a test build with `host_permissions`
(`PR_DEV_HOSTS=1`) and a build whose version is stale.
`just ext-package-demo` packages the demo build to try the chain; never
upload it.

### Rebuild instructions for Mozilla's reviewers

Put this in the AMO "Notes to reviewer" field together with the source
package:

1. Unpack `passreach-<version>-source.zip`.
2. Install the tools of `docs/dev-setup.md` (`just setup`): rustup (the
   toolchain is pinned in `rust-toolchain.toml`), Node.js 22.12 or newer,
   `just`, `wasm-bindgen-cli` at the version pinned in `Cargo.lock`.
3. Run `just ext-package`.
4. Compare `dist/release/passreach-<version>-firefox.zip` with the
   uploaded file: `shasum -a 256` must match `SHA256SUMS`.

## 4. Native programs

```sh
just release-native         # this machine (macOS arm64 on the maintainers' Mac)
just release-native-linux   # Linux x86_64, built on the build machine, copied back
just release-sums           # dist/SHA256SUMS over everything in dist/
```

Each writes `dist/passreach-<version>-<os>-<arch>.tar.gz` and a `.sha256`
file. The archive contains `passreachd`, `passreach`, `passreach-admin`,
the man page, the bash/zsh/fish completions, the two licences (MPL-2.0 for
the CLI, AGPL-3.0-or-later for the server and admin tool), `README.md` and
`CHANGELOG.md`. The build uses `--locked`, remaps the checkout and cargo
paths out of the binaries and packs the archive with mtime 0 and uid/gid 0
(`tools/release/tar.mjs`). Byte-identical binaries across two independent
machines are the goal of SEC-04 and are not yet verified.

`release-native-linux` needs the maintainers' local helper
`.claude/limit-watch/remote.sh` (not in the repository) or another script
given in `PR_REMOTE_SH` that runs a command in a copy of the checkout on a
Linux x86_64 machine.

### Install script and Homebrew draft

`tools/release/install.sh` (`just install`) installs an archive (only with a
matching `.sha256` next to it) or a source build into `~/.local` and can set
up a launchd/systemd user service; handbook chapter 2 documents it for users.

```sh
just release-homebrew                                   # dist/homebrew/passreach.rb, file:// URLs (local try)
just release-homebrew --base-url https://<host>/<version>/ --out packaging/homebrew/passreach.rb
```

`tools/release/homebrew.mjs` writes one `on_macos`/`on_linux` block per
archive found in `dist/`, re-computes each SHA-256 and stops on a mismatch.
The formula installs programs, man page and completions, creates the seed
key once in `etc/passreach/seed-key` (0600, `File::EXCL`) and runs
`passreachd` as a `brew services` service on loopback. `packaging/homebrew/`
holds the current draft with a placeholder host; publishing means copying it
into a tap after the archives are uploaded, and is not done yet. `brew
install` of the draft and `brew audit` were not run.

## 5. Signing (manual, offline)

Until SEC-05 (SLH-DSA root, signed manifest, `passreach verify-release`)
is done, releases are signed like this:

**Checksums.** Sign the two `SHA256SUMS` files with the maintainer's
release key, on a machine without network access, for example with
minisign:

```sh
minisign -Sm dist/SHA256SUMS
minisign -Sm dist/release/SHA256SUMS
```

The public key is published in `SECURITY.md` once it exists. Users check
with `minisign -Vm SHA256SUMS -P <public key>` and then
`shasum -a 256 -c SHA256SUMS`.

**Chrome Web Store, verified uploads.** PassReach uses its own CRX key for
verified uploads (plan `05`, E-12). The private key is generated once,
offline, and kept on an encrypted medium, never in the repository or CI:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out passreach-crx.pem
openssl rsa -in passreach-crx.pem -pubout -outform DER | openssl base64 -A   # public key for the store dashboard
```

Each upload is then packed as a signed CRX from the unpacked Chromium zip
(for example with `chrome --pack-extension=<dir> --pack-extension-key=passreach-crx.pem`)
and uploaded by hand in the developer dashboard.

**AMO.** Mozilla signs the Firefox package itself. Upload the Firefox zip
and the source package by hand, as a listed add-on, with the rebuild
instructions of section 3. API keys for `web-ext sign` are not used.

**Native archives** are signed only through the signed `SHA256SUMS`;
macOS notarisation is not part of the alpha (users start the programs from
the terminal).

## 6. Checklist

1. `CHANGELOG.md`: section `## [<version>] - <date>`.
2. Version bumped everywhere (section 1); `just release-test` green.
3. Green `just ci` on the release commit, or a green CI run started by hand
   (`workflow_dispatch`): a normal push may skip the long crypto gates (ADR 0701).
4. `just ext-package`, `just release-native`, `just release-native-linux`,
   `just release-sums`.
5. Rebuild once more and compare the extension checksums (reproducibility).
6. Sign offline (section 5).
7. Tag `v<version>` and upload by hand: stores, release page with
   `RELEASE-NOTES.md`, the archives and the signed checksums.
