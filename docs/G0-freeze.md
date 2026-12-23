# G0 freeze: what is frozen, and how it changes

Status 2026-12-22 (package H6, ADR 0699; brought up to date with SCR-12).
Prepares checkpoint G0 of [plan `05` §1](05-implementierungsplan.md).
**G0 is not declared.** The owner declares it.

## Readiness

| Point | State |
|---|---|
| Provisional items of `spec/protocol.md` §15 | settled by [SCR-12](scr/SCR-12-provisional-items-settled.md) |
| Device rename | in the formats and implemented ([SCR-10](scr/SCR-10-device-rename.md)) |
| Recovery code text form | in `spec/protocol.md` §4.4 with vectors ([SCR-11](scr/SCR-11-recovery-code-text.md)) |
| AAD of the server backup and of the wrapped server seed | registered (`ServerSealHeader`, SCR-12) |
| Owner decisions on unlock, save prompt, field mark and passkeys | recorded 2026-12-22 (SCR-12) |
| Characters of a device name | rule `device-name-text` in the formats (SCR-10) |
| Warning before a second passkey replaces the first | rule in `spec/protocol.md` §7.1, implemented in the client and the extension ([SCR-17](scr/SCR-17-passkey-replacement.md)); no format change |
| Words of the safety number | list, extraction and vectors settled by [SCR-16](scr/SCR-16-safety-number.md) |
| **Open:** SCR-08 and SCR-09 are applied, but their status still reads "proposed" | owner review |
| **Open:** hashes of the freeze commit | the owner records them when declaring G0 (below) |

## What is frozen

The contracts between packages ([plan §2.1](05-implementierungsplan.md),
[CONTRIBUTING](../CONTRIBUTING.md#frozen-contracts-and-spec-change-requests-scr)):

| Contract | Paths |
|---|---|
| Specification (protocol, errors, labels, threat model, CDDL, vectors) | `spec/` |
| Server API | `spec/api.md` (part of `spec/`) |
| Public API of the client core | the public modules of `crates/pr-client/src` listed below; `fake/` and `real/` are implementations, not contract |
| Design tokens | `design/tokens.json` |

**Reserved, not part of the freeze** although the files are below `spec/`:
attachments, the passkey PRF slot (`PrfSlot`) and sharing. Their vector files
carry the reason in `"provisional"`. They still change only through an SCR,
because the guard works on paths; the difference is that no compatibility is
promised. Attachments are already usable, so a change to their format needs a
migration of stored data.

The machine-readable list is [`tools/ci/g0-frozen.txt`](../tools/ci/g0-frozen.txt).
Changing that list is a contract change too: it needs an SCR.

## Version hashes

**Outdated:** these are the git object ids at `main` = `1ec85c57` (2026-12-14),
before SCR-09 to SCR-12 (a tree id covers every byte below a directory). They
are kept until the owner replaces them. Recompute with `just g0-freeze-hashes`; when G0 is declared, the
owner records the hashes of that commit here.

| Path | Git object id |
|---|---|
| `spec` | `e0099a94601c51510ea2da0eff10215de81bce5d` |
| `design/tokens.json` | `729c336fd0efa5b4ed2137fb779afc643f43979d` |
| `crates/pr-client/src/lib.rs` | `6dd101f8cb3562071fa923acdfe28badeadaf6e2` |
| `crates/pr-client/src/api.rs` | `5aff9ebc5615d64cba4f08a8c3eb50b59b3f0c3e` |
| `crates/pr-client/src/autofill.rs` | `938b03c282cc5a4ad8b65ed5a1fb9fd31401c991` |
| `crates/pr-client/src/error.rs` | `8150d1c396ff3cb643725089f3d3cb0b647d54bf` |
| `crates/pr-client/src/future.rs` | `e525d834713ecfa23716728275369c244652baa6` |
| `crates/pr-client/src/ids.rs` | `0c97ff2429859dfc5ed9d0c1a1609e75bdbc3489` |
| `crates/pr-client/src/item.rs` | `790c58efc9a7291fd32930b7bd540659bba81aca` |
| `crates/pr-client/src/model.rs` | `3d080d4b74bbdaa3b985b811cc776d3dbb2a7980` |
| `crates/pr-client/src/platform.rs` | `94c2285a892aa0bf90b3ef56fb8cdad4a48c9a83` |
| `crates/pr-client/src/secret.rs` | `df85e825a76902a004f26a5669e2909c9e0f85f8` |
| `crates/pr-client/src/status.rs` | `0196e4409fccf73b90f7dc301634aa6c7cd9fcae` |

## The change-package rule

A frozen file changes only through a **spec change request**
(`docs/scr/SCR-nn-short-title.md`: reason, affected packages, exact edits to
`spec/` and `docs/08`, changed vectors and counts). The SCR is critiqued like
code and merged **before** the packages that depend on it.

Every commit that touches a frozen path names its SCR in the commit message
(`SCR-nn`), and that SCR file must exist. `just g0-freeze [base]`
(default base `main`; it first runs its self-test; CI job `g0-freeze` uses the pull request's target
branch) checks every commit in `base..HEAD` and refuses uncommitted changes
to frozen paths. It is part of `just ci`.

## Persisted formats (not frozen, but versioned)

Stored data is not a G0 contract, but it must stay readable: every persisted
structure carries a format version, and any change ships with a tested
migration (ADR 0699, CONTRIBUTING "Persisted formats"):

| Structure | Version carrier | Migration |
|---|---|---|
| Local store (`pr-store`, SQLite) | `PRAGMA user_version` (`SCHEMA_VERSION`), `application_id` "PRst" | `MIGRATIONS` in `crates/pr-store/src/sqlite.rs`, fixtures `store-v1.sqlite3` and `store-v2.sqlite3` in `crates/pr-store/tests/fixtures/` |
| Local outbox (rows of `outbox`, `pr-client`) | version byte of each sealed row and of its plaintext (ADR 0720) | none yet. Version 1 only exists beside an account row of version 1, which is refused |
| Account row and key rows (rows of `meta`, `pr-client`) | first byte of `account` (`ACCOUNT_VERSION` in `crates/pr-client/src/real/persist.rs`); `vault-roots`, `rekey-grant` and `rekey-pending/…` hold structures of `pr-format` or sealed rows with a version byte | version 1 (before SCR-22) is refused with `AccountFormatOld` and left untouched (ADR 0804), fixture `crates/pr-client/tests/fixtures/client-v1.sqlite3` |
| Server database (`passreachd.sqlite3`) | `PRAGMA user_version`, `application_id` "PRsv" | `MIGRATIONS` in `crates/pr-server/src/store.rs`, fixtures `passreachd-v0-alpha.sqlite3`, `passreachd-v1.sqlite3` and (schema 2) `backup-v1.prdbak` |
| Server state snapshot (row in `state`) | `SNAPSHOT_VERSION`, element 0 of the CBOR array (`tools/mock-server/src/persist.rs`) | version 1 is converted by schema step 3 (`convert_snapshot`), fixture `backup-v1.prdbak`; an unknown version is refused, the server does not start |
| Server backup (`*.prbak`) | magic `PRDBAK2` (`crates/pr-server/src/backup.rs`) | `PRDBAK1` can still be restored, fixture `backup-v1.prdbak` |
| Wire and record formats (`pr-format`, `spec/cddl`) | version fields per `spec/` | frozen; change only by SCR |
| Local store in the browser (`pr-store`, IndexedDB) | IndexedDB database version (`SCHEMA_VERSION` in `crates/pr-store/src/idb.rs`); a newer one is refused | upgrade handler (version 2 changes no object store), browser test `version_1_database_opens_and_keeps_its_content` |
