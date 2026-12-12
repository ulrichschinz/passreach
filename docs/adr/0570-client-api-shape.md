# 0570 — Shape of the client API: object-safe traits with namespaces

- Status: accepted
- Date: 2026-12-12
- Work package: F-04

## Context
`04` §3.1 sketches the client API as `client.vault.list(…)`, `client.autofill.…`
and so on, "for UniFFI and WASM alike". F-04 must freeze it at G0 so that the
UI packages (E-00 and later) build against a fake while C-07 builds the real
client, and one contract suite (`pr-client/tests/contract/`) must run against
both. `05` §6 adds that every phase-2A core extension owns exactly one file
`crates/pr-client/src/features/<name>.rs`.

## Decision
- `pr_client::Client` is a trait; its namespaces are traits too
  (`Onboarding`, `Account`, `Vault`, `Autofill`, `PendingSaves`, `Passkeys`,
  `Totp`, `SyncApi`, `Devices`, `Sharing`, `Transfer`, `Generator`,
  `Diagnostics`, `Health`, `Conflicts`, `Templates`, `SettingsApi`), reached
  through `client.vault()` etc. Every trait is object safe: apps and the
  contract suite use `&dyn Client`.
- Additions over `04` §3.1 required by the F-04 card: `sigil`, `home_seal`,
  `autofill().classify`, `pending_save()`, `health().report`,
  `vault().history`, `conflicts()`, `templates().list`, `events()`.
- Additions from the F-04 critique, round 1: `Site` (web origin with an
  optional page address, or a verified `AppIdentity`) for `classify`,
  `candidates` and `remember_site` (`04` §3.1 `candidates(origin |
  app_identity)`); the existing device's half of pairing
  (`devices().pairing_status`, `devices().confirm_pairing`,
  `PairingReady`/`PairingCompleted` events, `08` §7.1 steps 3–5);
  recovery-code login, removal and status (`spec/protocol.md` §4.4); an
  ordered endpoint list (`AccountInfo.server_urls`, `Settings.server_urls`,
  `04` §3.2); `sigil_override` on items (`spec/protocol.md` §7.1 key 16);
  import as plan, apply, discard (C-09); `reanchor` returns its safety
  export; settings for the timeout action and the default match mode.
- `Origin` is valid by construction: only `http`/`https`, a checked host,
  normalised default port, also when it arrives from JavaScript.
- The state machine has two independent axes: `LockState` (`NoAccount`,
  `Locked`, `Unlocked`) and `TrustState` (`Ok`, `ServerBehind`, `Restoring`,
  `ServerUntrusted{reason}`, `ServerIdentityMismatch`, `spec/errors.md` §2).
  "Server not trusted" is therefore not a lock state: local data stays usable
  in it, as the spec demands. `Status` bundles both with the connection and
  the pending-write and conflict counts that the status line needs.
- Identifiers are newtypes over lower-case hex strings, so they cross every
  binding as plain strings.
- A namespace trait is the seam for the phase-2A extensions: C-07's real
  client implements, say, `Generator` in `src/features/gen.rs` by delegating
  to `pr-gen`. Adding a function to a namespace is an API change (SCR).
  This reading of the `features/<name>.rs` seam of `05` §6 (one file per
  namespace implementation, not a separate plug-in interface) was accepted
  by the coordinator in the F-04 critique, round 1.
- Item types are templates over `fields[]` (`spec/protocol.md` §7.1); the API
  has no per-type structs.

## Consequences
- One trait object per namespace costs a vtable call; irrelevant next to
  crypto and I/O.
- The surface is large (17 namespaces) but each is small and mirrors a UI
  area, which keeps UI packages independent.
- Passkeys and sharing are provisional until C-11 and phase 4; their types
  carry that note.
