<!-- TODO(design): replace with the PassReach logo once D-01/D-02 deliver it -->
<p align="center"><em>[ logo placeholder ]</em></p>

# PassReach

PassReach is an open-source, self-hosted password manager whose vault stays
closed and tamper-evident even if your own server is compromised or a future
quantum computer attacks today's traffic.

**Status: pre-alpha.** Planning is complete; this repository currently holds
the skeleton only. Nothing here protects a password yet. Do not use it.

## Layout

```
spec/            protocol, CDDL, test vectors, threat model            (CC-BY-4.0)
crates/
  pr-crypto      cryptographic suite, traits, key types               (MPL-2.0)
  pr-format      deterministic CBOR, all wire structures
  pr-account     account chain, password envelope, devices, emergency kit
  pr-vault       item model, item encryption, commits, merge
  pr-sync        sync engine, outbox, conflicts, HTTP client
  pr-store       local persistence (SQLite / IndexedDB adapter)
  pr-client      public client API
  pr-match       URL matching, Public Suffix List, form classification
  pr-import      importers (Bitwarden, KeePass, CXF, 1PUX, CSV)
  pr-sigil       computed sigils and home seal
  pr-gen         password and passphrase generator
  pr-totp        TOTP / HOTP / Steam
  pr-wasm        wasm-bindgen bindings for the extension
  pr-cli         `passreach`, the command-line client
  pr-server      `passreachd`, the server                             (AGPL-3.0-or-later)
  pr-admin       `passreach-admin`, local server administration      (AGPL-3.0-or-later)
apps/extension   browser extension for Chromium and Firefox           (MPL-2.0)
design/          design tokens, fonts, icon sprite
i18n/            Fluent files (de, en)
tests/           test sites, contract tests
tools/           mock-server, evil-server, vectors runner
deploy/          systemd units, container file, backup
docs/            analysis, architecture, plan (German), ADRs          (CC-BY-4.0)
```

The Android app (`apps/android`) and its UniFFI bindings (`crates/pr-ffi`)
are planned for a later wave and are intentionally absent.

## Build

You need `rustup` and [`just`](https://just.systems); the Rust version is
pinned in `rust-toolchain.toml`. Everything else is installed by:

```sh
just setup   # verify / install the pinned tools (idempotent)
just ci      # everything CI runs: fmt, clippy, tests, deny, audit, vet,
             # coverage, WASM, extension build/lint/typecheck/smoke test, reuse
just --list  # all recipes
```

Details, including the exact tool versions, are in
[docs/dev-setup.md](docs/dev-setup.md).

## Documentation

The planning documents live in [docs/](docs/README.md) (German). Decisions
taken during implementation are recorded as ADRs in [docs/adr/](docs/adr/README.md).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Please report vulnerabilities privately
as described in [SECURITY.md](SECURITY.md), never in a public issue.

## Licence

- Server (`crates/pr-server`, `crates/pr-admin`): AGPL-3.0-or-later
- Core crates, CLI, browser extension, tooling: MPL-2.0
- Specification and documentation: CC-BY-4.0

The repository follows the [REUSE specification](https://reuse.software);
full texts are in `LICENSES/`, per-path rules in `REUSE.toml`.
