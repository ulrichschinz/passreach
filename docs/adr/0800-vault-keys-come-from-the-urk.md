# 0800 — Vault keys come from the URK, old roots travel in the key envelope

- Status: accepted
- Date: 2026-12-23
- Work package: `spec/protocol.md` §4.3, §6.6; C-02, C-03, C-07 (SCR-22)
- Replaces ADR 0770 (1, 2, 4, 6, 7, 9), 0785 (3, 5) and 0790 (1, 2) as named there

## Context
The key of the personal vault lay in an item that every device of the account can write. No
rule of the client could make a record trustworthy that has no trustworthy author.

## Decision
1. Each account epoch has a **vault root**, derived from the URK of the epoch with the
   account id and the epoch bound in. The keys of the account vault and of the personal vault
   are derived from the root with the vault id bound in.
2. The **key envelope** of an epoch carries the roots of all earlier epochs. Its hash is in
   the chain, signed by the device and by the old and the new identity key.
3. The chain carries a **commitment** to each root, in the entry that begins its epoch
   (ADR 0801).
4. The genesis entry names the personal vault. No vault record and no server answer does.
5. Both vaults use the account's epochs. Neither genesis commit has a record.

Roots travel, not old URKs: a root opens records and nothing else, while an old URK would open
old identity keys, the old ASK and old device keys as well.

## Consequences
- Whoever holds the current URK and the newest envelope reads everything, however many
  rotations it missed. A new device can join during a rotation. A device resuming a rotation
  has no key to make, so two of them cannot disagree.
- An envelope grows by 34 bytes per rotation. The chain allows 4999 rotations, and the format
  has room for all of them, so size never refuses one.
- Old revisions of the account vault stay readable after a rotation. They hold settings.
- Who had the old keys has the old roots, as before; nothing leads from them to a newer one.
- Rejected: one root for all epochs (a removed device would read on); the vault keys
  themselves in the envelope (a list per vault instead of one value per epoch); the
  derivation without epoch and account id (two epochs with the same URK, which a hostile
  device could choose, would share keys).
