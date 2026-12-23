# 0803 — The end of a rotation, replacing an open one, and write-ahead records

- Status: accepted; decision 3 is restricted by ADR 0809
- Date: 2026-12-23
- Work package: `spec/protocol.md` §5.3, §8.1; C-03, C-07, S-01 (SCR-22)
- Extends ADR 0118, 0121 and 0722

## Context
A rotation had to be ended before the next one could begin, and it could not be ended while a
record was left under an old key. A device that writes such records, or that never ends its
own rotation, could so keep itself from being removed. Separately, the write-ahead record of
a rotation was overwritten when the user tried again. If the first request still arrived at
the server, the only copy of the new keys was gone.

## Decision
1. `rotation_end` follows one full pass of re-encryption that the server took. What is left or
   arrives later stays readable and is re-encrypted at a later sync.
2. An item at the highest possible revision cannot be written again. It is left out and named,
   and holds up nothing else. A local change to it becomes a new item.
3. `rotation_begin` may follow an open rotation and **replaces** it. The older one is never
   ended. A client resumes an open rotation only for exactly the devices the user confirmed;
   for any other list it begins a new one.
4. There is **one write-ahead record per request**. None is overwritten. A client that looks
   for its keys tries all of them. A record goes only when the chain shows that its rotation is finished or
   its request cannot be accepted any more, and this device holds the keys of the chain's epoch.
5. The chain with a new rotation, the device's **own grant** for it and the new roots are
   stored in one transaction. A server restored from a backup may have lost the grant; the
   stored one serves then. A device with neither the keys nor its grant does not upload that
   rotation to a restored server.
6. The epoch of the URK a device holds is stored by itself and never concluded from the
   highest root: after a crash, or after a server has lost a rotation, there may be a root the
   URK does not belong to.

## Consequences
- The order of the local switch of keys (ADR 0722) stays.
- An account with one device that loses its disk between the server's answer and the printed
  kit is lost, as before.
