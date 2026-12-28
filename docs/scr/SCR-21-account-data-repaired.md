# SCR-21 — Security log entry for repaired account data

- Status: **accepted** by the owner 2026-12-28; proposed and implemented 2026-12-23.
- Origin: review of the client fixes, finding 1 (ADR 0785, 0790).
- Affected packages: C-07 (real client), CLI, extension, I-01.

## Why
A device can overwrite a record of the account's own data, such as the vault
keys, with one that nobody can read, or with a readable one that holds wrong
keys or none. The client now repairs that by itself. The user has to learn of it, and above all which device did it. The items of the
account vault appear in no list, so there was no place to say so.

## Change
`SecurityEventKind::AccountDataRepaired` in `crates/pr-client/src/model.rs`
(additive). `device_id` is the device that wrote the faulty record, not the
one that repaired it; `item_id` is empty. A record that cannot be repaired,
because no earlier content is known, gives the same entry once. The entry is local to the device that
made the repair, like `SecretRevealed`. Its code in the local log is 14.

Nothing in the wire format changes. An older program that reads the same
local store leaves an entry with an unknown code out.
