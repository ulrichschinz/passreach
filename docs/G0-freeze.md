# G0 freeze: what is frozen, and how it changes

**The owner declared G0 on 2026-12-28**, checkpoint G0 of
[plan `05` §1](05-implementierungsplan.md) (package H6, ADR 0699, SCR-12). The
reviews of the release candidate from 2026-12-24 to 2026-12-26 stand in for the
phase critique. No external audit has taken place; until then suite 0 applies.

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
| Proposals SCR-01, SCR-07 to 09, SCR-13 to 16, SCR-18 and SCR-20 to 24 | accepted by the owner 2026-12-28 |
| SCR-25 and SCR-26 | accepted 2026-12-28, not built; they change frozen files later, as SCRs do |
| Hashes of the freeze commit | recorded below |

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

The git object ids of the freeze commit `1286d5c2` (2026-12-28); a tree id
covers every byte below a directory. They stay as the record of G0. A later SCR
changes the files, not this table; `just g0-freeze-hashes` prints the present ids.

| Path | Git object id |
|---|---|
| `spec` | `9ae01f7776d696d790e25446addedf55c0a00256` |
| `design/tokens.json` | `050838f85963548d642607ebe814070a4254ca5a` |
| `crates/pr-client/src/lib.rs` | `628a2c166cc3c5e709f590d83d11351bb75e1a73` |
| `crates/pr-client/src/api.rs` | `a2bb702e9604be5d576d886640d626a19b8e5ce3` |
| `crates/pr-client/src/autofill.rs` | `938b03c282cc5a4ad8b65ed5a1fb9fd31401c991` |
| `crates/pr-client/src/error.rs` | `fc99fac043d3142d622b815ad153621e157d285e` |
| `crates/pr-client/src/future.rs` | `e525d834713ecfa23716728275369c244652baa6` |
| `crates/pr-client/src/ids.rs` | `0c97ff2429859dfc5ed9d0c1a1609e75bdbc3489` |
| `crates/pr-client/src/item.rs` | `057f076e79a2616d257c219567d479bb363c9554` |
| `crates/pr-client/src/model.rs` | `6d3aa0c11558373d5efc4e3a9400b825ca47b425` |
| `crates/pr-client/src/platform.rs` | `c1eaef0eb3fc4002f8d604bd5648f5c0f370a157` |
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
