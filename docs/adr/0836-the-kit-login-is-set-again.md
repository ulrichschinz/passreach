# 0836 — The kit login is set again with every kit and after every removal

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-26
- Work package: C-07, S-01 (SCR-23); proposes SCR-25
- Corrects ADR 0818 (items 1 to 3); extends ADR 0817 and 0825

## Context
ADR 0818 took the value of the kit login for safe because all honest devices send the same one.
The server cannot check that: it knows neither the password nor the Account Secret Key. Every
active device can put any value there if it names the present password envelope. Then
- the kit does not open the account, and a device that had noted "set" never repaired it: not
  when the kit was shown, not at an unlock, not after the hostile device was gone. It handed the
  kit out as one that works;
- a device removed with "revoke only" signed in at an honest server with the value it had set
  before, without the master password, and brought a helper device in.

A new kit was also taken for handed over although its output had been lost: `rotate --yes`,
`passwd` and `revoke` finished the rotation behind a full disk or a closed pipe.

## Decision
1. Whenever a kit is shown, the device sets the value, whatever it has noted. If the server
   refuses it, there is no kit (`kit-not-yet`).
2. If the server cannot be asked, a device that has set the value before still shows the kit,
   and so does one that does not fit the server: it may be the last one, and without a kit its
   owner would be locked out. `RealClient::kit_checked` then says `false`, and CLI and extension
   write `kit-unchecked` next to the kit, on the printed sheet and into the file. Such a kit
   does not finish a rotation.
3. After "revoke only" the device that removed sets the value again, once the removed ones can
   no longer write. It does so only if the password typed is the one of the present envelope.
   With the older password, which is enough to remove the device that replaced it (ADR 0805),
   the value would fit another envelope and refuse the right one.
4. The note `meta/k-auth-set` holds the envelope and the chain entry that removed a device
   last. So it goes out of date with every removal, on every device and whoever removed. If the
   work of item 3 is cut off at any point, or its answer is lost, the next master password typed
   on any device does it. Notes of older versions count for nothing, so each device sets the
   value once after this update.
5. In the CLI a kit counts as handed over only after it was written and flushed. Otherwise the
   command fails, the rotation stays open and the reminder with it. A closed pipe is an error
   here, unlike in ADR 0825 item 3. The same holds for a new recovery code and for the kit of
   `init`.

## A restore brings the value back
A backup may hold the value of a device that was removed with "revoke only" afterwards. The
devices bring the removal back, but not the right value: they do not keep it, it follows from the
master password. Until that is typed, the removed device can sign in and add a helper. The note
of item 4 does not stand in the way: every device that hears of the restore phase deletes it, so
its next unlock with the master password sets the value. A device that did not connect before the
phase ended (somebody ended it elsewhere, or on the server with `accounts reopen`) keeps its
note; there only showing the kit does it (item 1). The handbook says so. New keys leave no such
value, because it belongs to the password envelope. SCR-25 names what the server could do.

## Not done: the server drops the value with a removal
The frozen API would have room for it, because the answer of `reconcile` can already say that
there is no value. But if the removal is cut off right after it, the server would refuse the
good kit of an honest owner until somebody types the master password on a device, and there
may be no other device left. Today the kit keeps working in that case. It would also be a new
promise of `spec/api.md`, which names every case in which the value goes. SCR-25 proposes to do
both in one step instead.

## Consequences
- An **active** hostile device can put its value there again after the kit was shown. It could
  also renew the keys and shut everybody out (threat model no. 20). The cure is to remove it;
  the kit then works again without a new one.
- "Revoke only" leaves two ways in: with a master password the device has seen, and for five
  minutes with a token it had fetched right before the removal (threat model no. 9).
- Showing a kit costs two requests more, but no second wait: if the sync just before got no
  answer, the server is not asked for the value.
- If the kit after a key renewal cannot be confirmed, the CLI also says that the keys have changed
  and which commands finish the renewal.
- Tests: `tools/evil-server/tests/attacks/kit_value.rs` (attack, cut, replaced password, backup
  with a wrong value, restore after a removal, silent server),
  `the_kit_login_is_repaired_and_never_broken`, `a_kit_nobody_got_is_not_confirmed`,
  `a_kit_the_server_does_not_confirm`,
  `apps/extension/tests/unit/kit.spec.ts`, `apps/extension/tests/kit-sheet.spec.ts`.
