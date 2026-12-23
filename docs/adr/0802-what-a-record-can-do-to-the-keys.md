# 0802 — No record touches a key; what does not open waits or is damaged

- Status: accepted
- Date: 2026-12-23
- Work package: `spec/protocol.md` §6.4, §8.1; C-04, C-07 (SCR-22)
- Replaces ADR 0770 (8), 0785 (4, 5) and 0790 (4 to 6) as named there

## Context
ADR 0790 decided by the behaviour of other devices whether an unreadable record waits for a
key or is damaged. With keys from the envelope the question has a local answer.

## Decision
A record that does not open is
1. **damaged for good** if its epoch is above the epoch its author's account had at
   `author_chain_seq`. No honest device could seal it. It stays damaged when the account
   reaches that epoch, so nothing can be planted for the time after a rotation;
2. **waiting** if this device has no root for its epoch. The client neither repairs nor
   replaces nor re-encrypts it by itself, because another device can read it;
3. **damaged** otherwise.

Damaged items and settings are repaired as before (ADR 0785 no. 1, 2, 4 and 6): from the last
readable revision, with the author named in the log. A record of kind 1 counts as below every
epoch, so the next re-encryption repairs it whatever number it claims.

## Consequences
- The author table knows the epoch of the account at every entry of the chain.
- The client no longer collects keys, compares first uses or tries candidates. The items of
  type `vault-keys` have no meaning; a leftover one is an unknown item of the account vault.
- An active device can still damage records. It can no longer touch a key.
