# 0777 — Two branches of an account and removed devices

- Status: accepted; decision 1 changed by ADR 0796, decision 2 by ADR 0797
- Date: 2026-12-23
- Work package: client, server, `spec/protocol.md` §6.9 (SCR-20)

## Context
ADR 0776 lets a late device join the others again. An independent review showed four
ways in which removals broke it:

1. The app advised removing a device that was given up. If that device turned up, it
   took over the chain with its own removal and could no longer be opened. What only
   it had was lost.
2. A late device put a lost removal back on the server. The removal names the vault
   heads of the lost branch, so every device refused the vault from then on.
3. A second process of the late device still had the old branch in memory. It dropped
   or overwrote what the first one had brought over.
4. A removed device that signed entries on the restored server could let a further
   device in; the late one took both over.

## Decision
1. **A chain that cuts off what this device holds is not taken over.** The device keeps
   its branch, opens, shows it and exports it. That holds for its own removal as well,
   if it has commits or unsent changes the others do not have. Otherwise a removed
   device closes as before (ADR 0726). It cannot bring its changes over; the advice in
   the app says so before the user removes a device.
2. **A lost removal comes back only if it still fits.** The client compares the vaults
   before it uploads chain entries. The server refuses with `HeadsStale` if the heads
   are not in its history or the removed device wrote after them. The late device then
   asks for the device to be removed again on the current branch.
3. **The branch has a random id on disk**, written in the transaction that replaces it.
   Every process compares it before it reads or writes. If it differs, the process
   loads the new branch and merges its unsaved changes onto it. Revision numbers of the
   old branch name nothing on the new one, so an open form is merged without a base.
4. **Anything a removed device signed on the server's branch blocks the joining**:
   commits, chain entries, and what the devices it let in signed. The app names both.
   Removing them again does not help, because the late device cannot tell which of
   their changes the user wants. The way out is to remove them, change the keys, and
   use export and import.

## Consequences
- A device removed remotely can be read by whoever has it and its password, if it holds
  something the others do not. It held those data and keys before; a removal never
  deleted them. It receives nothing new.
- Outside the restore phase, a device the server does not know cannot put back a removal
  that names heads the server has not reached. It has to join again.
- Between the comparison in the client and the upload another device can write. The
  server's check closes that gap, except for heads it has not reached yet.
