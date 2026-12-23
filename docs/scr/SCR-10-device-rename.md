# SCR-10 — Renaming a device

- Status: **accepted and implemented** 2026-12-22 (proposed 2026-12-14).
- Origin: feature hour, lane F-pairing task 2 ("devices rename").
- Affected packages: C-02 (`pr-format`), C-03 (`pr-account`),
  F-05 / `passreachd` (chain checks), E-01 (real client), CLI, extension.

## Why
`Devices::rename_this_device` exists in the client contract (`04` §3.1) and
the fake answers it, but the wire format had no way to change a device's
name: the name is part of the signed `DeviceCert` in `device_add` /
`device_add_recovery` (`spec/protocol.md` §5.2), and every device shows the
name from the verified chain (`GET /v1/devices` is informational only).
A name kept only locally or only on the server would let devices disagree,
or let the server choose what the user sees. So the real client answered
`Unsupported` until this change.

## Change
A new chain entry type `device_rename`:

| Type | Payload | Meaning |
|---|---|---|
| `device_rename` | `DeviceRenamePayload {1: device_id, 2: name (text 1..64)}` | The device's display name changes |

- Signed by the renamed device itself (only a device names itself; another
  device cannot relabel a device to mislead the owner before a revoke).
- Valid only for an active device; the same name bounds as `DeviceCert.name`.
- A device name contains no control, line-separator or bidirectional formatting
  characters (rule `device-name-text`, for every structure with a device name).
- Does not change keys, epochs or vault heads; not a security event (no
  rotation, no new kit). Clients show the latest name; the chain view keeps
  the name from `device_add` for the pairing record.
- The server applies it to `GET /v1/devices` like `device_add`.

## What changed
| Where | Edit |
|---|---|
| `spec/protocol.md` | §5.2 table and "Device names", §5.3 rule 6, §5.4 list of entry types |
| `spec/api.md` | `POST /v1/account/chain` takes `device_rename`; `GET /v1/devices` returns the current name |
| `spec/cddl/10-account.cddl` | `DeviceRenamePayload`, `ChainDeviceRename` |
| `spec/vectors/` | `DeviceRenamePayload`, `ChainDeviceRename`, and new vectors in `ChainEntry`, `SignedChainEntry`, `ChainListResponse`, `ChainAppendRequest`, `RestoreUploadRequest` |
| `spec/tools/validate.py`, `pr-format`, mock server | rules `chain-rename-self` and `device-name-text`, with vectors in every structure that carries a name |
| `pr-account` | `device_rename` builder; `DeviceRecord::name` (current) next to `cert.name` (as added) |
| `passreachd`, mock server | accept the entry and update `GET /v1/devices` |
| real client | `Devices::rename_this_device`: syncs first, then appends; the same name again writes nothing |
| CLI, extension | `passreach devices rename <name>`; **Rename device** on the Devices page |

**Characters (added after review, before G0).** The first version said only "treat
the name as untrusted text", and the CLI printed it raw: a paired device could
rename itself to `x<newline>00000000  Phone …` and forge a line in the list the
owner reads before a revocation. The format now refuses such names, so no
server stores them and no client shows them. Second line of defence: the CLI
escapes these characters in every text output (`--json` stays as it is). The exact list is in
`spec/protocol.md` §5.2. An escape in one client alone would have left the
format open at G0; a later restriction would have made existing chains
unreadable.

`chain-rename-self` can be decided from one entry, so it is a request rule: the
server answers `BadRequest`, not `BadSignature`. A rename by a revoked or
excluded device is `BadSignature` (`chain-signer-valid`).

The extension used to set this device's name to "Firefox" or "Chromium" each
time the Devices page was opened. With a working rename that would have
overwritten the user's choice and written a chain entry each time, so it now
applies to the demo's sample name only and is never stored.

## Compatibility
Closed schemas refuse unknown entry types, so a client or server from before
this change **cannot read a chain that contains a `device_rename`**. Accounts
that never rename a device are not affected. Order for a running installation:
update the server, then every device, then rename. The handbook (chapters 5
and 7) and the extension's dialog say so.

`device-name-text` also applies to names given when a device joined. An account
whose chain already holds such a name (possible only with a build from before
this rule) can no longer be read. Clients never proposed one by themselves.
