# 0775 — A person ends the restore phase

- Status: accepted
- Date: 2026-12-23
- Work package: server and client, `spec/protocol.md` §6.9 (SCR-20)
- Changes: ADR 0765, decision 4 (the phase ended by itself)

## Context
ADR 0765 ended the phase when every active device **of the server's chain** had
reported. A device added after the backup with the emergency kit is not in that
chain. If no other device had seen it yet, the phase ended without it, another
device wrote, and the new device was forked off for good, with its changes. No
protocol can find this device: only the user knows that it exists.

The opposite case was a dead end too: a device in the chain that nobody has (an
enrolment that broke off, a lost laptop) kept the phase open until the
administrator acted, and the app did not name it.

## Decision
1. The phase ends only when a person confirms it, once per account: in the app or
   the CLI of an unlocked device, or as administrator with
   `passreach-admin accounts reopen`.
2. Before that, the person sees the time of the backup, every device the server
   knows with "connected" or "missing", and the question whether a device was added
   after the backup, with the advice to unlock that one first.
3. A missing device can be given up by name in the same step. That ends only the
   phase. Removing the device stays the normal, separate step with the master
   password, and the app asks for it next.
4. The confirmation is bound to what was shown: it carries the chain head and the
   given-up devices. If a device has connected or was added meanwhile, the server
   does not end the phase and the client asks again.
5. A backup states when it was made (`backup_at` in the copy). Older backups do
   not; the text then says so.
6. The answer of `reconcile` also says which login verifiers the server lacks.
   Before, only the device that had uploaded the chain knew, so the emergency kit
   could stay dead without notice when another device came first. Now any device
   that unlocks with the master password renews the kit login, and a recovery code
   that no longer signs in is shown as lost.

## Consequences
- After every restore somebody has to confirm once, even with a single device.
  That is the price for the one question the software cannot answer.
- Whoever confirms without checking can still leave a device behind. ADR 0776 is
  the way back for it.
- Any active device can end the phase. A device holds the account's keys anyway.
- Reading and saving keep working during the phase; changes wait in the outbox.

## Alternatives
- **End by itself after a time:** forks exactly the device that was switched off.
- **Only the administrator ends it:** the administrator does not know the devices
  of the people on the server.
