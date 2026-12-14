# SCR-09 — Renaming a device

- Status: **proposed, not implemented** 2026-12-14 (branch `f-pairing`). No
  spec, CDDL or vector is changed yet; this file only records the gap and a
  proposal for the owner.
- Origin: feature hour, lane F-pairing task 2 ("devices rename").
- Affected packages if accepted: C-02 (`pr-format`), C-03 (`pr-account`),
  F-05 / `passreachd` (chain checks), E-01 (real client), CLI, extension.

## Why
`Devices::rename_this_device` exists in the client contract (`04` §3.1) and
the fake answers it, but the wire format has no way to change a device's
name: the name is part of the signed `DeviceCert` in `device_add` /
`device_add_recovery` (`spec/protocol.md` §5.2), and every device shows the
name from the verified chain (`GET /v1/devices` is informational only).
A name kept only locally or only on the server would let devices disagree,
or let the server choose what the user sees. So the real client answers
`Unsupported` today, and the extension keeps the chain's name
(`apps/extension/src/background/handlers.ts`, `devices.list`).

## Proposal
A new chain entry type `device_rename`:

| Type | Payload | Meaning |
|---|---|---|
| `device_rename` | `DeviceRenamePayload {1: device_id, 2: name (text 1..64)}` | The device's display name changes |

- Signed by the renamed device itself (only a device names itself; another
  device cannot relabel a device to mislead the owner before a revoke).
- Valid only for an active device; the same name bounds as `DeviceCert.name`.
- Does not change keys, epochs or vault heads; not a security event (no
  rotation, no new kit). Clients show the latest name; the chain view keeps
  the name from `device_add` for the pairing record.
- The server applies it to `GET /v1/devices` like `device_add`.

## Work if accepted
`spec/protocol.md` §5.2 table and checks, CDDL, `pr-format` type + registry,
`pr-account::device_rename` and chain state, chain vectors (one valid
entry, one signed by another device → rejected), `passreachd` chain rule,
real client `rename_this_device`, CLI `passreach devices rename <name>`,
handbook chapters 5 and 7.
