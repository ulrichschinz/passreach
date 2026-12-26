# 0838 — A device on a line the others gave up sends no commits to a restored server

- Status: proposed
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
3. **No kit that opens nothing.** A device that does not fit the server shows its emergency kit
   only if the server's chain names the same password envelope. Otherwise the answer is the one
   of ADR 0818: the kit would not open the account yet. If the server does not answer, nothing
   changes.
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

## Consequences
- A device that is merely behind waits with its own commits too, until another device brings the
  entry back. Before, it sent them at once. Nothing is lost by that; the others see them later.
- The user can still end the phase on such a device. The server asks whether it holds all the
  device has stated; the device then states only what the server has, because it keeps the rest.
- If the only device that has the commits never comes back, the user ends the phase without it,
  as before (ADR 0797, decision 6).
- **Limit:** a device that has not connected since before the first restore knows nothing of the
  new keys. If it comes first after the second one, it brings its commits back like any other
  device, and the account goes on there with the older keys. It works and shows a kit that works;
  the devices with the newer keys stay readable and say that the keys differ. The user takes
  their items over with a file, or restores once more and opens the newer device first.
- Outside the restore phase the note has no effect: nobody can be asked there whose line counts.
  `passreachd restore` always starts the phase.
- Two devices that have both extended the chain on lines of their own have no older and newer
  side. Whoever comes first goes on, as before, and has working keys and a working kit.
- A hostile server that shows an entry, hides its commits and goes back gets no commits. It
  could always refuse them. The device says that it does not trust the server and keeps
  everything.
- Tests: `a_given_up_line_*` and `a_device_that_never_heard_of_the_new_keys_comes_first` in
  `crates/pr-server/tests/restored_server.rs`, `dead_branch_*` in
  `crates/pr-server/tests/final_loss.rs`, `tools/evil-server/tests/attacks/given_up.rs`.
- Rejected for decision 1: remembering that a fork was seen, and sending otherwise. The connection may break
  between the chain and the commits; then the device has seen no fork, and one upload is enough
  to block the account.
