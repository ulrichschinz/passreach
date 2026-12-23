# 0796 — A removed device closes only if nothing of it can be lost

- Status: accepted; ADR 0799 adds a reason of its own
- Date: 2026-12-23
- Work package: client, `spec/protocol.md` §6.9 (SCR-20)
- Changes decision 1 of ADR 0777 for the removal of the device itself

## Context
After a restore the others may go on without a device and remove it. ADR 0777 lets that
device stay readable if it holds something the others do not. The client decided this by
comparing counters: a vault head of its own below the one the removal names counted as
known to the server. That is wrong. If the others save two items before they remove the
device, their counter is higher than its own, and its commits are still on no server. The
device then closed for good, and what only it had was lost.

It cannot ask either: the server tells a removed device nothing about its vaults.

## Decision
1. **One rule, in one place** (`nothing_left_behind` in `real/branch.rs`): a removed device
   closes only if the removal in the server's chain names exactly its own vault heads
   (same counter and same hash, for both vaults) and no change waits to be sent. The
   signer of the removal had this history, so the others have everything the device holds.
2. **In every other case it stays open**: readable, with export, without a sync, and it
   says that it was removed. This covers a lower counter, a higher one, another hash, a
   server that names no head, and a server that calls the device removed but shows a chain
   that does not say so.
3. **Nothing about a fork is stored.** The rule needs only the server's chain and the
   device's own heads and is applied at every start, unlock and sync. A note "this device
   has seen a fork" would add nothing, and it would be missing in the case that matters: a
   device that learns of the fork and of its removal at the same time.
4. For other removed devices the check stays as it was: the client compares the commits
   of theirs it holds with the heads the removal names.

## Consequences
- A device that was merely behind when it was removed, without any restore, stays readable
  as well, with what it had. It held those data and keys before, and opened without a
  connection in any case. It receives nothing new. The normal case, a device in sync,
  closes as before.
- The text such a device shows speaks of the server's restore, which may not have happened.
  The way out it names (export, add the device again) is right in both cases.
- Rejected: asking the server whether it has the head. A removed device has no session, and
  an answer to anybody would tell strangers about the vault.
