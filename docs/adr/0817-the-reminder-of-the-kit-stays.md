# 0817 — The reminder of the new emergency kit stays until a kit is confirmed

- Status: accepted
- Date: 2026-12-24
- Work package: extension, CLI (SCR-22)
- Extends ADR 0809

## Context
With ADR 0809 the extension treated an open rotation as none once a device had left after it
began. So after "revoke only" the reminder disappeared, although the printed kit had been
worthless since the rotation. Whoever then lost the last device was locked out.

## Decision
1. While a rotation is open, no kit of the newest keys is confirmed, and the interfaces say
   so. This also holds if a device has left since it began.
2. In that case they do not ask to confirm the kit, but to rotate the keys again, because the
   removed device has the present ones. The new rotation has a kit of its own to confirm.
3. `devices.rotation` of the extension says `outdated` instead of answering "none".
   `passreach status` and `passreach rotate status` say it in words.

## Consequences
- The reminder cannot be ended in the extension without new keys in that case. The CLI still
  takes `rotate confirm-kit`, for someone who decided on "revoke only" knowingly.
- Tests: `apps/extension/tests/ext/real-rotation.spec.ts`.
