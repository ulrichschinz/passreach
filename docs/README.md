# PassReach documentation

The index of all PassReach documentation. PassReach is an open-source,
self-hosted password manager: a Rust server (`passreachd`), a Rust core
compiled natively and to WebAssembly, a CLI (`passreach`) and a browser
extension for Chromium and Firefox; a native Android app is planned.

> **Alpha (0.1.0-alpha.1).** No external audit, no security review of the
> code merged in the alpha sprint of 2026-12-14. Use test data only. See
> [SECURITY.md](../SECURITY.md) for the known alpha gaps.

English is the main language of the public documentation. The user handbook
also exists in German. The design documents written during planning
(01–09) and the alpha quick start `START.md` are in German, as marked
below; the working log `STATUS.md` is in English.

*Deutsch:* Das Handbuch gibt es auch auf Deutsch ([handbook/de/](handbook/de/index.md)).
Die Planungsdokumente 01–09 und der Alpha-Schnellstart [START.md](START.md)
sind deutsch.

## Where to start

| You want to | Read |
|---|---|
| know what PassReach is and try the alpha | [README.md](../README.md) ([Deutsch](../README.de.md)), then the [handbook](handbook/en/index.md) |
| test it on your own machines (server behind Tailscale, extension in Chrome) | [TESTING.md](TESTING.md) |
| use the server, the CLI or the extension | [Handbook (English)](handbook/en/index.md) · [Handbuch (Deutsch)](handbook/de/index.md) |
| see what works, what is planned and what is out of scope | [ROADMAP.md](../ROADMAP.md) · [CHANGELOG.md](../CHANGELOG.md) |
| understand how PassReach is built | [Architecture overview](architecture/overview.md) |
| build, test or change the code | [CONTRIBUTING.md](../CONTRIBUTING.md) · [Building and testing](architecture/building-and-testing.md) · [Development setup](dev-setup.md) |
| report a vulnerability | [SECURITY.md](../SECURITY.md) |
| implement a compatible client or review the protocol | [Protocol summary](architecture/protocol.md) · [`spec/`](../spec/protocol.md) |

## User documentation

| Document | Language | Content |
|---|---|---|
| [README.md](../README.md) | English | Project entry: what PassReach is, alpha state, quick start, licences |
| [README.de.md](../README.de.md) | German | The same in German |
| [handbook/en/](handbook/en/index.md) | English | User handbook: installation from source, server, CLI, extension, known gaps |
| [handbook/de/](handbook/de/index.md) | German | Translation of the handbook |
| [START.md](START.md) | German | Quick start of the alpha sprint (server, CLI, extension with test data), as written on 2026-12-14 |

## Contributor documentation

| Document | Content |
|---|---|
| [architecture/overview.md](architecture/overview.md) | The system at a glance: components, trust boundaries, data flow |
| [architecture/components.md](architecture/components.md) | Every crate, app and tool with its state |
| [architecture/protocol.md](architecture/protocol.md) | Summary of the protocol (docs/08 and `spec/`) with links |
| [architecture/security-model.md](architecture/security-model.md) | Summary of the threat model and the security architecture (docs/02, docs/03), including what is and is not proven |
| [architecture/building-and-testing.md](architecture/building-and-testing.md) | Building, testing and running the server, CLI and extension from source; `just` recipes |
| [dev-setup.md](dev-setup.md) | Tool installation and pinned versions, from a fresh checkout to a green `just ci` |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | How to contribute: DCO, licences, work packages, SCRs, critique loop, checks |
| [../GOVERNANCE.md](../GOVERNANCE.md) | Roles, decision rules, decision records |
| [../SECURITY.md](../SECURITY.md) | Reporting vulnerabilities, supported versions, scope, known alpha gaps |
| [../CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | Contributor Covenant 2.1 |
| [../.github/pull_request_template.md](../.github/pull_request_template.md) | What every pull request must state |

## Specification (`spec/`, English, draft suite 0)

The specification is the binding contract between the components. It is
frozen since checkpoint G0 (2026-12-28) and
changes only through spec change requests ([scr/](#spec-change-requests-scr)).

| Document | Content |
|---|---|
| [spec/protocol.md](../spec/protocol.md) | Protocol v1: encoding, keys, account chain, vault commit chain, pairing, recovery, rotation, sharing, local storage, matching and fill rules |
| [spec/api.md](../spec/api.md) | HTTP API `/v1`: endpoints, bodies, paging, limits, edge cases |
| [spec/errors.md](../spec/errors.md) | API error codes and client verification states |
| [spec/labels.md](../spec/labels.md) | Register of domain-separation labels |
| [spec/threat-model.md](../spec/threat-model.md) | Threat model: assets, attackers A1–A11, goals Z1–Z12, non-goals, residual risks (English version of docs/02) |
| [spec/cddl/](../spec/cddl/) | CDDL schemas of every structure |
| [spec/vectors/](../spec/vectors/) | Test vectors (valid and invalid), with `manifest.json` |
| [spec/tools/](../spec/tools/) | Generator and validators for the vectors |

## Design documents (German)

Written during planning (2026-12-10 to 2026-12-11). Spec change requests
have since amended 02, 04, 07 and 08; 01 is a snapshot of its date. Read in
this order:

| Document | Language | Content |
|---|---|---|
| [01-analyse-bitwarden.md](01-analyse-bitwarden.md) | German | How Bitwarden is built (server, cryptography, extension, Android), its weaknesses including the ETH Zurich analysis of 2026, licences, what PassReach adopts, improves or leaves out |
| [02-bedrohungsmodell.md](02-bedrohungsmodell.md) | German | Threat model: assets, attackers, security goals, non-goals, trust boundaries, mapping of the ETH attacks to countermeasures (English: [spec/threat-model.md](../spec/threat-model.md)) |
| [03-sicherheitsarchitektur-krypto.md](03-sicherheitsarchitektur-krypto.md) | German | Cryptographic suite (hybrid post-quantum), key hierarchy, formats, account chain, pairing, sharing, recovery, local storage, supply chain |
| [04-systemarchitektur.md](04-systemarchitektur.md) | German | All products, repository layout, core API, server (data model, API, admin tool), extension, Android, Tailscale deployments |
| [07-produkt-und-paritaet.md](07-produkt-und-paritaet.md) | German | Parity matrix with Bitwarden, usability bar, key user flows, extension points |
| [08-protokoll-praezisierung.md](08-protokoll-praezisierung.md) | German | Binding protocol details: formats, commit chain, merge, matching, pairing, the complete API; takes precedence over 03 and 04 |
| [09-design-system.md](09-design-system.md) | German | Visual design of every surface ("Messing & Tinte") |
| [05-implementierungsplan.md](05-implementierungsplan.md) | German | Implementation plan: waves, phases, checkpoints G0–G5, the build → critique → correct loop, every work package with deliverables and acceptance |
| [06-entscheidungen.md](06-entscheidungen.md) | German | Owner decisions (part A, D-nn) and architecture decisions of the plan (part B) |

## Project state and history

| Document | Language | Content |
|---|---|---|
| [STATUS.md](STATUS.md) | English | Working log: state of every work package and checkpoint, critique rounds, open findings, decisions waiting for the owner, the alpha sprint and its known gaps |
| [START-PROMPT.md](START-PROMPT.md) | German | The original brief for the implementation agents (historical) |
| [research/](research/README.md) | English reports, German index | Raw research reports with sources, verified on 2026-12-10: Bitwarden server, cryptography, extension, Android, post-quantum standards and libraries, Tailscale operations, published extension attacks |

## Spec change requests (SCR)

Every change to a frozen contract (`spec/`, the public API of
`crates/pr-client`, `design/tokens.json`) is an SCR. Process:
[CONTRIBUTING.md](../CONTRIBUTING.md#frozen-contracts-and-spec-change-requests-scr).

| SCR | Title |
|---|---|
| [SCR-01](scr/SCR-01-spike-and-spec-results.md) | Spike results and specification draft F-02 |
| [SCR-02](scr/SCR-02-matching-and-fill-rules.md) | Matching and fill rules made precise by T-03 |
| [SCR-03](scr/SCR-03-api-edge-cases.md) | API edge cases settled after the mock server |
| [SCR-04](scr/SCR-04-field-mark-popup.md) | Field mark and the popup it opens: input rules, a vault-blind page, keyboard targeting |
| SCR-05 | Passkey PRF unlock: on a spike branch, on hold, not on `main` (see [STATUS.md](STATUS.md), F-03i) |
| [SCR-06](scr/SCR-06-extension-key-holding.md) | Key holding in the browser extension |
| [SCR-07](scr/SCR-07-crypto-spec-alignment.md) | Align the specification with pr-crypto |
| [SCR-08](scr/SCR-08-spec-job-2.md) | Second spec job before G0 |
| [SCR-09](scr/SCR-09-encrypted-export.md) | Encrypted PassReach export PRX1 |
| [SCR-10](scr/SCR-10-device-rename.md) | Renaming a device |
| [SCR-11](scr/SCR-11-recovery-code-text.md) | Printed form of the recovery code |
| [SCR-12](scr/SCR-12-provisional-items-settled.md) | Provisional items settled for G0 |
| [SCR-13](scr/SCR-13-server-files-and-trusted-proxy.md) | Server files (sealed seed, chunked backup) and the trusted proxy |
| [SCR-14](scr/SCR-14-restore-needs-a-token-for-recovery-entries.md) | A recovery entry in a restore upload needs a token |
| [SCR-15](scr/SCR-15-the-user-confirms-the-devices-that-stay.md) | The user confirms the devices that stay after a revocation or rotation |
| [SCR-16](scr/SCR-16-safety-number.md) | Safety number: 66 bits from a fixed word list |
| [SCR-17](scr/SCR-17-passkey-replacement.md) | A registration never replaces a passkey silently |
| [SCR-18](scr/SCR-18-restore-phase.md) | Restore phase: an account waits for its devices |
| [SCR-19](scr/SCR-19-vault-keys-in-a-rotation.md) | Vault keys during and after a rotation |
| [SCR-20](scr/SCR-20-end-of-the-restore-phase.md) | A person ends the restore phase; a late device comes back |
| [SCR-21](scr/SCR-21-account-data-repaired.md) | Security log entry for repaired account data |
| [SCR-22](scr/SCR-22-vault-keys-from-the-urk.md) | Vault keys come from the URK, old ones travel in the key envelope |
| [SCR-23](scr/SCR-23-a-verifier-names-its-envelope.md) | A login verifier names the envelope it belongs to |
| [SCR-24](scr/SCR-24-kit-without-the-password-and-memory-on-disk.md) | The kit has no line for the master password; memory that reaches the disk |
| [SCR-25](scr/SCR-25-a-removal-and-the-kit-login-in-one-step.md) | A removal closes the way of the removed device in one step |
| [SCR-26](scr/SCR-26-a-server-replaces-a-line.md) | A restored server replaces commits by those the newer chain names |

Each SCR states its own status (accepted, applied, replaced or not built yet) in its header.

## Architecture decision records (ADR)

Short English records of decisions taken during implementation. Format,
rules and number ranges: [adr/README.md](adr/README.md). An accepted ADR is
not edited except for its status line; check the status line for
supersessions.

### Repository, build, CI, tooling, licensing (0001–0099)

- [0001](adr/0001-licence-boundaries-and-reuse.md) Licence boundaries and REUSE layout
- [0002](adr/0002-lint-policy-for-rust-crates.md) Lint policy for the Rust workspace
- [0003](adr/0003-extension-toolchain.md) Extension toolchain: TypeScript 6.0, no framework plugin, web-ext apart
- [0004](adr/0004-ci-design.md) CI design
- [0005](adr/0005-checks-instead-of-conventions.md) Licence headers and lint policy are checked, not assumed
- [0006](adr/0006-firefox-add-on-id-and-add-on-linter.md) Firefox add-on ID and Mozilla's add-on linter in CI
- [0007](adr/0007-audit-policy-for-tools-web-ext.md) Audit policy for tools/web-ext
- [0008](adr/0008-firefox-smoke-test-on-macos-and-in-ci.md) Firefox smoke test on macOS and in CI
- [0009](adr/0009-licences-for-spikes-and-third-party-data.md) Licences for spikes and third-party test data
- [0010](adr/0010-vector-harness.md) Vector harness: one Rust runner on four targets

### Specification (0100–0199)

- [0100](adr/0100-encoding-conventions.md) Encoding conventions of the v1 draft
- [0101](adr/0101-hash-of-signed-objects.md) Signed objects are embedded bytes; every hash link covers the unsigned content
- [0102](adr/0102-labelled-hash-separator.md) Labelled hashes use `label ‖ 0x00 ‖ data`
- [0103](adr/0103-aad-structures.md) Every AAD is a closed structure with its own struct type
- [0104](adr/0104-text-formats.md) Links, ASK text form and server fingerprint
- [0105](adr/0105-api-bodies-and-paging.md) API bodies, paging and limits
- [0106](adr/0106-response-signatures.md) Rule for signed server responses
- [0107](adr/0107-signature-length-bounds.md) Signature length 4635 to 4730 bytes
- [0108](adr/0108-additional-labels.md) Labels added by the specification draft
- [0109](adr/0109-passkey-prf-slot.md) Passkey PRF unlock slot
- [0110](adr/0110-attachment-stream.md) Attachment stream format (draft)
- [0111](adr/0111-grant-authentication.md) Authenticated rotation and recovery grants; `seal_to` info
- [0112](adr/0112-envelope-parameters-trust.md) Password-envelope parameters: chain anchor replaces "highest seen value"
- [0113](adr/0113-rotation-rules.md) Rotation: excluded devices, current identity key, order, mandatory new ASK
- [0114](adr/0114-pairing-inputs.md) Pairing MAC input includes the device id; hand-over names the existing device
- [0115](adr/0115-pairing-rate-limit.md) Rate limit for `POST /v1/pairing`
- [0116](adr/0116-recovery-flow.md) Recovery-code flow (draft)
- [0117](adr/0117-placeholder-signatures.md) Attributable placeholder signatures in the draft vectors
- [0118](adr/0118-atomic-rekey-and-recovery-gate.md) Atomic rekey, revocation by rotation, recovery-code gate
- [0119](adr/0119-limits-and-unsigned-503.md) Encoding depth, page and index limits, unsigned 503
- [0120](adr/0120-restore-reupload.md) Restore re-upload of chain entries with their envelopes
- [0121](adr/0121-rekey-write-ahead.md) Rekey write-ahead record and idempotent replay
- [0122](adr/0122-restore-auth-reanchor-rekey-record.md) Token-less restore upload, safe re-anchoring, rekey replay and record, F-03f decisions
- [0123](adr/0123-api-edge-cases.md) API edge cases: order of checks, cursors, repeats, error mapping
- [0124](adr/0124-pairing-confirmation-by-the-new-device.md) Pairing: the new device's decision travels, the hand-over waits for it
- [0125](adr/0125-recovery-login-on-an-enrolled-device.md) Recovery login on a device that is already in the account
- [0126](adr/0126-master-password-for-lasting-access.md) The master password guards every action that hands out lasting access
- [0127](adr/0127-remaining-api-edge-cases.md) Remaining API edge cases from F-05
- [0128](adr/0128-size-bounds-stages-and-vector-conventions.md) Size bounds, check stages and vector conventions before G0

### Test sites and fill rules (0200–0299)

- [0200](adr/0200-t03-hostnames-and-ports.md) T-03 test sites: `.test` hostnames, ports and browser-only name mapping
- [0201](adr/0201-t03-expectation-format.md) T-03 expectation files: format and self-check
- [0202](adr/0202-same-host-other-port-is-unrelated.md) Same host on another port is "unrelated", not "related"
- [0203](adr/0203-save-detection-logins-only.md) Save and update detection covers logins only
- [0204](adr/0204-default-fill-target.md) Fill target when no field is focused; destructive forms
- [0205](adr/0205-cross-site-form-action.md) Cross-site form submission target needs a confirmation
- [0206](adr/0206-http-page-for-https-item.md) http page on the host of an https item is "Kein Bezug"
- [0207](adr/0207-password-only-into-password-fields.md) Passwords only into fields that are password fields at fill time
- [0208](adr/0208-field-classification-convention.md) T-03 fields are classified by what they are

### Cryptography and extension spikes (0300–0399)

- [0301](adr/0301-ml-kem-primary-implementation.md) Primary ML-KEM-1024 implementation (spike F-03a, K-01)
- [0302](adr/0302-composite-signature.md) Composite signature: RFC 10073 MLDSA87-ECDSA-P384-SHA512 as own glue code
- [0303](adr/0303-seal-to-construction.md) `seal_to` construction (spike F-03c, K-03)
- [0304](adr/0304-argon2id-parameters.md) Argon2id parameters: m = 256 MiB, t = 3, p = 1
- [0305](adr/0305-aead-key-commitment.md) AEAD with context commitment (spike F-03e, K-05)
- [0306](adr/0306-deterministic-cbor.md) Deterministic CBOR: own strict tokenizer, minicbor as test oracle
- [0310](adr/0310-extension-key-holding.md) Key holding in the extension across background restarts (spike F-03g, BX-1)
- [0311](adr/0311-field-mark-popup.md) Field mark opens the popup with `action.openPopup()`; badge and hint as fallback (spike F-03h, BX-2)

### Sigils, languages and design system (0400–0499)

- [0400](adr/0400-sigil-input-and-grammar.md) Sigil input encoding and drawing grammar
- [0401](adr/0401-sigil-rehash-counter.md) Encoding of the sigil rehash counter
- [0402](adr/0402-sigil-rendering.md) Sigil rendering: SVG geometry and Braille raster
- [0403](adr/0403-home-seal.md) Home seal derivation, geometry and colours
- [0404](adr/0404-sigil-override-interface.md) Interface for user-chosen sigils (`sigil_override`)
- [0405](adr/0405-sigil-vectors-and-distribution.md) Sigil vectors, distribution results and the mod-12 bias
- [0420](adr/0420-rust-i18n-crate-and-fluent-bundle.md) User texts in Rust: crate `pr-i18n` on `fluent-bundle`
- [0421](adr/0421-i18n-check.md) The i18n check: a Rust binary behind the feature `check`
- [0422](adr/0422-fixed-terms-and-wording.md) Fixed terms, their English equivalents and the first strings
- [0423](adr/0423-typescript-i18n-loader.md) User texts in the extension: `@fluent/bundle`, bundled by Vite
- [0440](adr/0440-design-tokens-and-generator.md) Design tokens: one JSON source, a dependency-free generator, committed output
- [0441](adr/0441-bundled-fonts-and-reserved-font-names.md) Bundled fonts: sources, subsetting, Reserved Font Names
- [0442](adr/0442-icons-phosphor-sprite.md) Icons: Phosphor regular as a committed SVG sprite
- [0443](adr/0443-brass-line-in-papier.md) Brass in Papier: focus ring in brass.ink, lines as a "Messingband"
- [0444](adr/0444-design-checks-axe-lint-screenshots.md) Design checks in `just ci`: axe, hex/px lint, screenshots
- [0445](adr/0445-sigil-slot-until-pr-sigil.md) Sigils, Heimsiegel and Entfalten from pr-sigil
- [0446](adr/0446-ui-strings-interface-for-i18n.md) Component texts through I-01's localizer
- [0447](adr/0447-component-and-pattern-book-decisions.md) Component details the design spec leaves open

### Server contract and mock, pr-format, pr-crypto, client API (0500–0599)

- [0500](adr/0500-mock-server-architecture.md) Mock server: in-memory, axum on an own accept loop
- [0501](adr/0501-cbor-and-schemas-in-the-mock.md) Strict CBOR and closed schemas inside the mock until pr-format
- [0502](adr/0502-mock-response-signer.md) A labelled fake response signer
- [0503](adr/0503-what-the-mock-checks.md) What the mock checks, the zero-signature convention, unlisted errors
- [0504](adr/0504-fault-switches-and-control.md) Fault switches, control endpoints and the server-behind simulation
- [0505](adr/0505-paging-semantics.md) Paging and cursor semantics where api.md is open
- [0506](adr/0506-contract-test-harness.md) Contract tests that run against the mock now and passreachd later
- [0507](adr/0507-mock-and-contract-dependencies.md) Dependencies of the mock and the contract tests
- [0520](adr/0520-encoders-check-their-own-output.md) Encoders decode their own output
- [0521](adr/0521-rule-ownership-beyond-records-and-commits.md) Which structural rules pr-format enforces
- [0522](adr/0522-size-ceilings.md) Size bounds for every structure
- [0523](adr/0523-secrets-in-pr-format.md) Secrets in pr-format: redacted Debug, best-effort wiping
- [0524](adr/0524-pr-format-dev-dependencies.md) Test-only dependencies of pr-format
- [0525](adr/0525-fuzzing-pr-format.md) Fuzz targets, corpora and long runs for pr-format
- [0526](adr/0526-vectors-on-wasm-via-wasi.md) Vector tests on wasm32 through WASI under Node
- [0527](adr/0527-fuzz-findings-upload.md) CI uploads fuzz findings
- [0528](adr/0528-c02-spec-questions.md) Spec questions from C-02 for G0
- [0540](adr/0540-getrandom-on-wasm32.md) Randomness of pr-crypto on wasm32: `getrandom` with the `wasm_js` backend
- [0541](adr/0541-test-only-hazmat-feature.md) Test-only entry points of pr-crypto behind the `test-vectors` feature
- [0542](adr/0542-libcrux-portable-on-x86-64.md) libcrux portable-only also on x86_64 (`LIBCRUX_DISABLE_SIMD256`)
- [0543](adr/0543-aead-aad-limit-and-prefix.md) AAD of `aead_seal`: at most 64 KiB, registered `[suite, struct_type]` prefix
- [0544](adr/0544-argon2id-wasm-module.md) Argon2id in browsers: a separate module, one instance per derivation, whole memory wiped
- [0545](adr/0545-crypto-test-methods.md) How pr-crypto is tested: vectors on three platforms, oracles, timing, fuzzing
- [0546](adr/0546-optimised-crypto-dependencies-in-dev.md) Crypto dependencies optimised in dev and test builds
- [0547](adr/0547-dit-control-for-timing-tests.md) Timing tests get an Arm DIT control through a test-only helper crate with one `unsafe` exception
- [0570](adr/0570-client-api-shape.md) Shape of the client API: object-safe traits with namespaces
- [0571](adr/0571-boxed-futures.md) Boxed futures, `Send` only on native targets
- [0572](adr/0572-secrets-at-the-api.md) Secrets at the API: handles, `SecretString`, `SecretBytes`
- [0573](adr/0573-errors-and-user-texts.md) One typed error with I-01 message ids
- [0574](adr/0574-search-scope.md) Search covers non-sensitive values only
- [0575](adr/0575-wasm-boundary.md) The WASM boundary: serde + tsify behind a `wasm` feature
- [0576](adr/0576-fake-client.md) `FakeClient`: deterministic, in memory, behind a feature
- [0577](adr/0577-fake-simplifications.md) What the fake simplifies
- [0578](adr/0578-platform-interfaces.md) Platform interfaces: `Store`, `Transport`, `Platform`
- [0579](adr/0579-contract-suite.md) One contract suite for fake and real client

### Extension shell, pr-vault, pr-store, pr-account (0600–0699)

- [0600](adr/0600-extension-build-and-manifests.md) Extension build: two manifests, two Vite passes, WASM fake in the package
- [0601](adr/0601-message-channel-and-sender-checks.md) The message channel: sender kinds, allow-table, typed requests
- [0602](adr/0602-shell-views-and-what-they-do-not-do-yet.md) Shell views: navigation, data flow, and honest gaps
- [0603](adr/0603-demo-build-on-the-fake-client.md) The demo build: switches, scenario across restarts, no key holding
- [0604](adr/0604-driving-both-browsers-with-the-extension.md) Tests drive both browsers with the extension loaded
- [0605](adr/0605-popup-opening-time-measurement.md) How the popup opening time is measured, and the E-00 result
- [0620](adr/0620-vault-error-kinds-and-sub-codes.md) pr-vault errors: server faults, author faults and build faults are separate types
- [0621](adr/0621-author-checks-cutoffs-and-pins.md) Author checks through an `Authors` trait; revocation cut-offs pin the vault chain
- [0622](adr/0622-merge-on-canonical-bytes.md) Item merge on canonical bytes; precise readings of the merge table
- [0623](adr/0623-templates-as-toml-data.md) Item templates as TOML data files compiled into a static table
- [0624](adr/0624-local-replica.md) The local replica: outbox, merge on pull, purge, damaged and locked items
- [0625](adr/0625-vault-fuzzing-and-vectors.md) Fuzzing and vectors of pr-vault
- [0626](adr/0626-c04-spec-readings.md) C-04 readings of open points in §4/§5 of docs/08 (spec/protocol.md §6–7)
- [0627](adr/0627-c04-fix-round-1.md) C-04 fix round 1: exact page records, cut-offs ahead, early purges, singletons, defaults
- [0640](adr/0640-store-trait-home.md) The `Store` trait lives in pr-store, in the shape of ADR 0578
- [0641](adr/0641-sqlite-store.md) The native store: SQLite through rusqlite, one file per account
- [0642](adr/0642-indexeddb-store.md) The browser store: IndexedDB, one database per account
- [0643](adr/0643-kill-tests.md) Kill tests: abort after every write step, natively and in browsers
- [0644](adr/0644-shared-suite-and-browser-harness.md) One test suite for every store; Playwright harness for IndexedDB
- [0645](adr/0645-load-measurement.md) What "loading 50 000 records < 1 s" measures
- [0646](adr/0646-store-dependencies.md) Dependencies of pr-store
- [0660](adr/0660-account-error-kinds.md) Typed errors of pr-account
- [0661](adr/0661-verified-chain-state.md) The verified chain state, incremental checks and fork detection
- [0662](adr/0662-envelopes-anchor-before-work.md) Envelopes are used only when anchored, checked before any work
- [0663](adr/0663-placeholder-signature-feature.md) Placeholder signatures behind a feature, real ones by default
- [0664](adr/0664-password-normalisation-by-the-caller.md) Password normalisation (NFKC) is the caller's (superseded by 0743)
- [0665](adr/0665-ask-text-and-kit-link-readings.md) Readings for the ASK text and the kit link
- [0666](adr/0666-builders-verify-what-they-write.md) Builders verify what they write; rotation and grant readings
- [0667](adr/0667-account-fuzzing-and-vectors.md) Fuzzing and manipulation vectors of pr-account

### Protocol rules after the account review (0740–0744)

- [0740](adr/0740-restore-token-for-recovery-entries.md) A restore upload with a recovery entry needs a token
- [0741](adr/0741-devices-that-stay.md) The user confirms the devices that stay
- [0742](adr/0742-pairing-stores-after-the-head-check.md) A new device stores nothing before the heads are checked
- [0743](adr/0743-master-password-normalised-in-pr-account.md) `pr-account` normalises the master password
- [0744](adr/0744-safety-number-words.md) Safety number: six words of 11 bits, one list for all languages

### Vault keys (0800–0804)

- [0800](adr/0800-vault-keys-come-from-the-urk.md) Vault keys come from the URK, old roots travel in the key envelope
- [0801](adr/0801-a-root-counts-only-if-the-chain-says-so.md) A root counts only if the chain says so
- [0802](adr/0802-what-a-record-can-do-to-the-keys.md) No record touches a key; what does not open waits or is damaged
- [0803](adr/0803-the-end-of-a-rotation.md) The end of a rotation, replacing an open one, and write-ahead records
- [0804](adr/0804-accounts-of-older-test-versions.md) Accounts of older test versions are refused, not converted

## Documentation next to the code

| Document | Content |
|---|---|
| [crates/pr-server/README.md](../crates/pr-server/README.md) | `passreachd` in the alpha: options, how it is built, what it does not do yet |
| [crates/pr-client/pending-messages.md](../crates/pr-client/pending-messages.md) | User texts the client API still needs |
| [crates/pr-crypto/vectors/README.md](../crates/pr-crypto/vectors/README.md) | Sources and licences of pr-crypto's third-party test vectors |
| [crates/pr-format/fuzz/RESULTS.md](../crates/pr-format/fuzz/RESULTS.md) | Fuzzing results of pr-format |
| [crates/pr-vault/fuzz/RESULTS.md](../crates/pr-vault/fuzz/RESULTS.md) | Fuzzing results of pr-vault |
| [tools/mock-server/README.md](../tools/mock-server/README.md) | The in-memory mock API server used by the contract tests |
| [tools/vectors/README.md](../tools/vectors/README.md) | The vector harness `pr-vectors` (native, Node, Chromium, Firefox) |
| [tests/sites/README.md](../tests/sites/README.md) | The T-03 test sites: form pages and deliberately malicious attack pages on `.test` hosts |
| [design/fonts/README.md](../design/fonts/README.md) | Bundled fonts: sources and licences |

### Spike results

Throwaway research code that settled the cryptographic and extension
choices before implementation (ADR 0009). The results feed the ADRs in the
0300 range.

| Spike | Result |
|---|---|
| [spikes/f03a](../spikes/f03a/RESULTS.md) | ML-KEM-1024: `ml-kem` vs `libcrux-ml-kem` |
| [spikes/f03b](../spikes/f03b/RESULTS.md) | Composite signature ML-DSA-87 + ECDSA P-384 |
| [spikes/f03c](../spikes/f03c/RESULTS.md) | `seal_to` construction |
| [spikes/f03d](../spikes/f03d/RESULTS.md) | Argon2id timings and parameters |
| [spikes/f03e](../spikes/f03e/ANALYSIS.md) | AEAD with key commitment: analysis |
| [spikes/f03f](../spikes/f03f/RESULTS.md) | Deterministic CBOR |
| [spikes/f03g](../spikes/f03g/RESULTS.md) | Key holding in the extension across background restarts |
| [spikes/f03h](../spikes/f03h/RESULTS.md) | Field mark → popup |

## Licence of the documentation

The documentation in `docs/` and `spec/` and the top-level documents are
licensed CC-BY-4.0 (decision D-01; see [REUSE.toml](../REUSE.toml)). The
Code of Conduct is the Contributor Covenant 2.1 (CC-BY-4.0, by its authors).
