# 0710 — Locking waits for nothing

- Status: accepted
- Date: 2026-12-22
- Work package: security review before real use, finding X-LOCKHANG

## Context
Since ADR 0700 the real client's `lock` took the gate of the running sync,
and before that it sent the outbox. A server that accepted a request and
never answered therefore kept the keys in memory and the vault open for as
long as it liked: the button "Lock", the idle timeout and the lock with the
screen all hung.

## Decision
1. `lock` is one synchronous step: it raises a generation counter and ends
   every request under way (`real/cut.rs`), then drops the keys and
   everything decrypted. It does not take the gate and sends nothing.
2. Only waiting for the network is cut (`SyncError::Cancelled`, reported as
   `Locked`). A write to the local store always finishes, so the store is
   never left between two states.
3. Unsent changes stay in the outbox (ADR 0720) and go out after the next
   unlock. A push the server accepted but whose answer was cut is found again
   by the next sync, like any lost answer. A client without a store keeps the
   same sealed rows in memory over the lock, until an unlock has taken them
   back. (It also keeps its device keys, under which they are sealed; the
   products always have a store.)
4. A lock during an unlock wins: the unlock compares the generation before
   it installs any key.
5. A lock can cut an operation whose request the server has already
   accepted. What it changed on the server must then be found again at the
   next unlock, by the same process and after a restart:
   - **Key rotation.** The new keys go to the disk first, in the order of
     ADR 0722 (old account vault keys, key set with the chain, secure slot,
     device keys); a lock does not cut that. Then they are taken over in
     memory in one step. If the lock comes before that step, this process
     still has the old keys, whatever is on the disk: the next unlock opens
     the vaults with them, takes the new ones from the write-ahead record
     (ADR 0121) or the grant and switches again. An unlock never replaces
     keys on its own path: after a rotation it opens the vaults with the
     epoch its keys belong to and then takes the newer keys over like an
     unlocked device.
   - **A change of an item whose record needs a key that is gone** is sent if
     it was made on exactly that revision. There is nothing to merge then.
   - **Password change.** The client reports that the outcome is unknown
     (`InvalidState`; the extension and the CLI say to try the new password
     first). A refreshed chain is taken over only together with the envelopes
     it names. If a password does not open the envelope held, the client asks
     the server once for a newer one.
6. The end of the server session is sent on its own, after the lock
   (`Http::detach`). If it does not arrive, the session ends by itself on the
   server; the token is gone from the client's memory either way.

## Consequences
- A change saved just before the lock may reach the server only after the
  next unlock. Before, the lock sent it.
- A CLI process that ends right after the lock may not send the end of the
  session.
- A wrong password costs one request while the server is reachable.
- After a password change whose answer was lost, the old password still opens
  the vault once on this device, like on a device that has not synced yet.
- If the process ends instead of locking, ADR 0722 applies; the same key
  sets on the disk serve both.
- A client without a store has no write-ahead record. If it locks during its
  own rotation before the answer, the new keys are lost. The products always
  have a store.
- Tests: `tests/real_lock.rs`, `tests/real_lock_steps.rs` (a lock at every
  step of a rotation, a revocation, the kit confirmation, a password change,
  a take-over of another device's rotation and the unlock after each), `ext/real-lock.spec.ts`.
