# 0725 — A server that came back from a backup

- Status: accepted
- Date: 2026-12-22
- Work package: C-07, H-3 (review finding B3)

## Context
`spec/protocol.md` §6.9 describes what clients do when the server's head is
an ancestor of theirs. No client code did it: after a restore every device
that had seen a newer commit reported `ServerUntrusted` and could neither
sync nor unlock online.

## Decision
1. **Order.** Login, account chain, account vault, personal vault. Each step
   first proves that the server's head is an ancestor of the local one (the
   entry or commit this device verified at that position has the same hash),
   then sends what is missing in original form, then looks again.
2. **Account chain** (`real/chainstate.rs`): entries and envelopes come from
   the stored bootstrap pages and go to `POST /v1/account/restore`. A device
   whose own `device_add` was lost gets `UnknownDevice` at the login; it
   compares the server's bootstrap chain and uploads before it logs in. If
   it had signed in with the kit or a recovery code, the server wants a
   token for that entry (ADR 0740).
3. **Vaults** (`real/reupload.rs`): commits come from the stored pages, this
   device's own ones with exactly the records they were sent with (ADR 0720). A
   `409` means that another device was faster; the client pulls again.
4. **Records.** The server takes a commit only with every record of its ops,
   but a page of several commits carries only the latest record per item.
   The newest 200 commits of a vault are therefore fetched in pages cut
   before an item repeats (`limit`), planned from one look at the whole
   range: at most one request per recent commit. What is older comes first,
   in as few requests as possible; it can be supplied only by a device that
   fetched it singly, such as its author.
5. **Restoring.** If this device lacks a record, entry or envelope, or the
   account chain names a vault head the server does not reach, the sync ends
   with the state `Restoring` (error `Server { code: "Restoring" }`; there is
   no own variant in the frozen API) and tries again at the next sync.
6. **Fork.** A head that is not an ancestor stays `ServerUntrusted`. Nothing
   is taken over and nothing is sent; the local vault stays open.
7. **Kit login.** An upload that names a password envelope makes the server
   drop the `k_auth` verifier (ADR 0122). The uploading device notes this in
   `meta/k-auth-due` (one version byte; new key, no migration) and sets the
   verifier at its next unlock with the master password, if the envelope it
   opened is still the current one.
8. **Own chain changes** (revocation, password, recovery code, pairing, end
   of a rotation) go to disk with their envelope and the pinned head in one
   transaction before they are reported as done. The bootstrap page for that
   is built and verified before the request leaves; no sync runs in between.
   Otherwise a server restored before the next sync would lose the change
   for good, and a restart would silently go back behind it.

## Consequences
- Devices converge if the first ones to write after a restore hold the lost
  commits. A device that never saw them and writes first creates a real
  fork, which the others refuse. Preventing it needs the read-only phase
  after a restore that §6.9 recommends for the server; resolving it needs
  the deliberate re-anchoring of §6.9. Neither exists yet. The same holds if
  no device is left that has every record of the lost commits. The handbook
  (chapter 3, "What a restore means for clients") gives the order that avoids
  a fork and the way out by export, kit login and import, with its losses.
- Not brought back: attachments uploaded after the backup (clients keep no
  copy of blobs), rotation grants (a device that has not taken a rotation
  over yet signs in with the new kit) and the recovery-code verifier (the
  user sets a new code).
- A client without storage cannot re-upload and reports `Restoring`.
- More than 500 missing chain entries go up in several requests; that fails
  if a request would end at an envelope that was replaced since.
- Tests: `crates/pr-server/tests/restored_server.rs`, against passreachd with
  a copied data directory and with its own backup and restore.
