# 0807 — Fitting texts for a removed device and for missing keys

- Status: accepted
- Date: 2026-12-23
- Work package: client, extension, CLI
- Settles the open point on texts in ADR 0796

## Context
Since ADR 0796 a removed device that was only behind stays readable. It showed the texts
for a restored server, although nobody had restored one, and the banner "server not
trusted". The same banner appeared when a device got no valid new keys after a rotation.
Neither is the server's fault. The rotation also gave reasons as English text only.

## Decision
1. **A removed device has its own state** in the extension, the CLI and the handbook. The
   apps recognise it by the re-anchor preview (`deviceRemoved`); the trust state alone is
   the same for a server that shows a commit of a removed device, and that one keeps its
   warning. The texts fit with and without a restore, because the device cannot tell.
2. **Missing keys have their own state** (`GrantRejected`), and the error says the same
   (`ClientError::GrantRejected`), no longer "server not trusted".
3. **Reasons of the real client have catalogue texts.** `pr_client::real::message_of` maps
   them; `error.rs` is frozen and stays as it is. The CLI and the browser build use it.
4. **`just lint` also runs clippy for wasm32** on `pr-client` and `pr-wasm`.
   `arc_with_non_send_sync` is allowed there for `real`: browser stores and transports are
   not `Send`, that target has one thread, and the native build needs the `Arc`.

## Consequences
- The extension asks the background for these facts with each status (`app.concerns`).
- A text changed in `real` without its entry in `words.rs` falls back to the general
  message; a unit test lists the entries.
