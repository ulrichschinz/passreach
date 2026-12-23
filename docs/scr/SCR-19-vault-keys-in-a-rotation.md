# SCR-19 — Vault keys during and after a rotation

- Status: **replaced by [SCR-22](SCR-22-vault-keys-from-the-urk.md)** 2026-12-23 (was proposed and implemented).
- Origin: final review, data loss (an item sent during a rotation became
  unreadable; a rotation whose device was lost could never be finished).
- Decision and proof: ADR 0770.
- Affected: `spec/protocol.md` §8.1, `spec/errors.md` §2 (`GrantRejected`). No wire format, CDDL, label, API or vector
  changes, no change to the chain rules or to the server.

## Change
1. §8.1 step 3 said that old epoch keys are deleted after `rotation_end`. The
   personal vault keys now stay in the `vault-keys` item for good; only the
   account vault's old key is deleted, on each device.
2. A key is used only once the server has it, and nothing new is sealed under
   an older key once a newer epoch is known.
3. Which device may make the key of the open epoch: every active one, not only
   the one that started the rotation.
4. Records that arrive under an old key after the end are re-encrypted.
5. A record under an unknown key is shown as damaged.
6. A device is paired only once the `vault-keys` item is under the new epoch.
7. A device that missed an account epoch and cannot open that item reports
   `GrantRejected` instead of a successful sync, and may name the server's
   verified head in a `device_revoke` without taking its records over.

## Compatibility
Clients from before this change read an item with more than one key as before.
At the end of a rotation they start themselves, they still remove the old keys;
a client with this change puts them back at its next sync.
