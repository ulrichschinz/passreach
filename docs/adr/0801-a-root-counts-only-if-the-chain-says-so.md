# 0801 — A root counts only if the chain says so

- Status: accepted
- Date: 2026-12-23
- Work package: `spec/protocol.md` §4.3, §5.6, §8.2; C-03, C-07 (SCR-22)

## Context
A device of the account that rotates writes the next envelope. It can put false old roots into
it, or leave them out. Without a check, every device that missed a rotation would take them,
and hand them on with its own next rotation. A server can also lose a rotation, and then a
device holds a root of an epoch that another rotation has made anew.

## Decision
1. `genesis` and each `identity_rotate` carry a commitment to the root of their epoch. A root
   counts only if it matches the commitment **in the chain this device uses now**. The check is
   made at every load and every use, not once.
2. A root that does not match is a missing root: never used, stored or written on. A device
   that lacks a root writes 32 zero bytes into the next envelope, and one that has it fills
   the gap again.
3. If the anchored envelope held it, the security log names the signer of that rotation. A
   gap this device has itself is no reason to accuse anyone.
4. An envelope with the wrong number of roots is opened all the same. It has the current keys;
   refusing it would lock the user out. Writers always write the exact number.
5. A grant whose URK does not give the committed root of its epoch is refused.

## Consequences
- Only the device that begins an epoch chooses its root, and nobody can change it later. False
  roots harm at most a device that never had the right one, until a device that has it
  rotates or re-encrypts.
- What stays possible for an active device that rotates by itself: list only itself, or
  anchor a key envelope and grants that nobody opens (a foreign *password* envelope is no
  such case, ADR 0808). The others keep and export their data and
  need a new account. The client says so. Who may rotate is left open (SCR-22).
- The commitment is a hash of a 256-bit value and gives nothing away.
- Rejected: refusing a grant whose URK equals the one already held. A hostile device can make
  any URK public anyway, so this only adds a way to lock others out.
