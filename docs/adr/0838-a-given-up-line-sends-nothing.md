# 0838 — A device on a line the others gave up sends no commits to a restored server

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-26
- Work package: client, `spec/protocol.md` §6.9 (seventh live check, seed 700013)
- Changes ADR 0797: what a device does while it owes an entry
- Extends ADR 0776 and 0818

## Context
B saves a change, and the server comes back from a backup made before it. The user goes on
without B and renews the keys. B hears of the new keys from the account chain and says that it
has fallen behind. Then the same backup comes back once more, and B is the first to connect.

The restored server lies before the point where the two lines part, so B took it for one that
is merely behind and sent its own commit again. It could not send the entry with the new keys,
because that entry names commits B does not have. From then on the server held B's commit in
the place of the first one of the others. The entry with the new keys can never go back to such
a server (ADR 0797), so every device answered `ChainFork`. Nobody could bring changes over,
since the keys differ, and the newest emergency kit opened nothing.

## Decision
1. **A device whose chain names vault heads that are not on its own line sends no commit** to a
   server that lacks that entry. It cannot tell whether the others went on from its commits or
   without them. In the restore phase it waits (`Restoring`), after the phase it reports
   `ChainFork`. Its changes stay on the device. They are on the server with the others' if they
   were part of that line, and come along with "Bring changes over" if not.
2. **The same holds for a device that has refused the others' chain.** If they removed a device,
   with or without new keys, that chain cuts off the commits of a device left behind, which
   therefore does not take it over (ADR 0777) and used to forget it. It now notes on its disk
   that the others went on without it (`given-up`). In the restore phase it then keeps its
   commits to itself. The note goes when the device joins the others, or when the user ends the
   phase **on this device** and gives the others up: then its line counts, and it sends what it
   has. Only a verified chain that continues the device's own one sets the note.
   - *The note also goes when a sync ends in order outside the restore phase.* Then the device
     has taken the server's chain, and both vaults have one line here and there, so nobody goes
     on without it any more. It may have got there without joining, because the user ended the
     phase on another device of the same line.
   - *It does not go too early.* A sync during which the phase ends is run again, because the
     device may still have commits of its own that it had kept back. It is run again only once:
     a server that says in turn that it waits and that it does not gets `Restoring`. Every refusal writes a new
     random value, and a sync removes only the value it found when it began: what another process
     has refused since stays noted. A restore ends every session, so no sync begun before it
     ends in order after it with anything still to ask. A hostile server gains nothing: to make
     such a sync succeed without a phase it must already have been given those commits.
   - *It is written only on the branch that was judged.* If another process has joined the
     others meanwhile, nothing is noted.
   - *While the user ends the phase, it stays until the server has confirmed the end.* If the end
     fails and nothing was sent, nothing has changed. If commits were sent, the error says so
     (`restored-maybe-sent`). They have to go first: after the end another device could write in
     their place.
3. **No kit that opens nothing.** A device that does not fit the server compares its chain with
   the server's before it shows its emergency kit. With another key envelope the kit opens
   nothing there, and the answer is the one of ADR 0818: the kit would not open the account yet.
   With the same key envelope but another password envelope the kit is right, because the Account
   Secret Key changes only with the keys, and it needs the password of that envelope. A blocked
   device can be the only one left, so the kit is shown, marked as not confirmed. The device
   tries the typed password on the server's envelope, which may be another one with the same
   password. If it does not open it, the time that password was set stands next to the kit
   (`kit-older-password`, `RealClient::kit_password_set`). If the server does not answer,
   nothing changes.
4. **An account that is stuck already gets going by one more restore**, with the device that has
   the newest state first. The handbook says so. A way out in the app needs a server that
   replaces commits; see below.

## Why there is no way out in the app without a new rule on the server
A device that has everything knows the server's chain as the beginning of its own. To go on
there it can take one of two ways, and both are closed:

- *The server takes the lost entries back.* `rotation_begin` names the heads of the vaults at
  that time. They are not in the server's history, and commits are never replaced there.
- *The device goes on from the server's older state* and makes new keys once more. That needs
  the identity key and the secret key of the older epoch. The device drops them once the new kit
  was confirmed, on purpose (`spec/protocol.md` §8.1), and everyone else who holds the newer
  keys would be locked out in turn.

SCR-26 proposes the missing rule. It is not built.

## Who is missing
While the phase is on, a device always states what it really has, also when it holds its commits
back or owes entries (`spec/protocol.md` §6.9). As long as the server lacks something of it, the
others list it as "not complete yet", although it is connected.

- **Rejected: stating only what the server has.** An earlier version of this decision did so,
  because two connected devices with the same line, whose newest device is gone, each name the
  other one, and the phase can be ended only without it. But the server keeps the last statement
  of a device. If the device comes first and the others then bring their line back, it has
  fallen behind, and the others called it connected although it alone had an acknowledged
  change. A device that had only the note could not say either that it waits for one the server
  does not know.
- **Words solve that case.** The list says "not complete yet" and to look at the device itself.
  There the device says that it is holding something back (`restored-keeps`,
  `RealClient::holds_back`), whom to unlock, and that the user can go on without it if that one
  is gone. The device left out so keeps everything. If it has the same line, it is in order
  after its next sync; otherwise it says that it has fallen behind and can join.
- Nothing suggests removing a device that is only incomplete: it could no longer join. The CLI
  therefore no longer prints a removal command with its name.
- Only for the end itself a device that owes entries states the heads the server has: the server
  asks whether it holds all this device has stated, and the device keeps the rest.

## Consequences
- A device that is merely behind waits with its own commits too, until another device brings the
  entry back. Before, it sent them at once. Nothing is lost by that; the others see them later.
- The user can still end the phase on such a device. The server asks whether it holds all the
  device has stated; one that owes entries then states only what the server has, because it
  keeps the rest, and one with the note sends what it has before.
- If the only device that has the commits never comes back, the user ends the phase without it,
  as before (ADR 0797, decision 6). After a removal the others can then go on: a device with the
  note sends its line, one that owes the entry joins what the server has.
- **That is not so if the others renewed the keys and only the newest device could bring them
  back.** A device that knows of those keys has no way on: it cannot go back to the older ones,
  and joining needs equal keys. `finish_restore` then ends the phase, because the server lets no
  new device in before, and reports an error that says what to do (`restored-keys-gone`): export,
  then sign in with the kit from the time of the backup, or use a new account.
- **Limit:** a device that has not connected since before the first restore knows nothing of the
  new keys. If it comes first after the second one, it brings its commits back like any other
  device, and the account goes on there with the older keys. It works and shows a kit that works;
  the devices with the newer keys stay readable and say that the keys differ. The user takes
  their items over with a file, or restores once more and opens the newer device first.
- Outside the restore phase the note has no effect: nobody can be asked there whose line counts.
  `passreachd restore` always starts the phase. A server that is set back without a phase, or that denies the phase
  when the device asks in a session, therefore gets the commits, and the note goes with that.
- Two devices that have both extended the chain on lines of their own have no older and newer
  side. Whoever comes first goes on, as before, and has working keys and a working kit.
- A hostile server that shows an entry, hides its commits and goes back gets no commits. It
  could always refuse them. The device says that it does not trust the server and keeps
  everything.
- That a held-back device goes on to read the second vault when the first one waits changes no
  result for a device with the note, only when it says that it has fallen behind: a commit that
  followed its own line would need the ones it keeps back, so all the second vault can show is a
  fork. For a device that owes entries it matters, and there it has tests.
- Tests: `a_given_up_line_*`, `a_device_that_never_heard_of_the_new_keys_comes_first` and the
  tests from `devices_that_wait_go_on_without_each_other_and_need_not_join` on in
  `crates/pr-server/tests/restored_server.rs`, `dead_branch_*` in
  `crates/pr-server/tests/final_loss.rs`, `tools/evil-server/tests/attacks/given_up.rs`. Each part
  of decisions 2 and 3 above and of "Who is missing" was removed once, and a test failed.
- Rejected for decision 1: remembering that a fork was seen, and sending otherwise. The connection may break
  between the chain and the commits; then the device has seen no fork, and one upload is enough
  to block the account.
