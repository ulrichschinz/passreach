# 7. Sync and devices

## How sync works

Each device that belongs to your account holds a copy (a "replica") of your
vaults. When you change an item, the device encrypts the item, records the
change in a signed **commit**, and sends the commit to the server. Other
devices fetch the commits they do not have yet, check every signature and
hash, decrypt the items and merge them into their copy.

The server only stores and forwards: ciphertext, signed commits, the signed
account chain and public keys. It cannot read items, and the design makes
every change it tries to make on its own (changing, swapping, dropping or
rolling back commits) detectable by your devices. The protocol is specified
in [`spec/protocol.md`](../../../spec/protocol.md); a summary for readers is
[`docs/architecture/protocol.md`](../../architecture/protocol.md).

### Sync in the alpha

- **Unlocking** opens the copy stored on the device and, when the server is
  reachable, fetches what is new.
- **The CLI sends** each change right after `add`, `edit` or `rm`, and
  `sync` fetches and sends on request.
- **The extension sends** each change right after you save it. **Sync now** or
  `> sync` sends and fetches at once. If the server cannot be reached, it
  tries again after 1 s, then waits longer each time (up to 60 s). While
  unlocked it also **follows the server live**: when another device changes
  the vault, the server sends a short hint and the extension fetches and
  checks the change within about a second; open vault views update by
  themselves.
- **`passreach sync --watch`** does the same in a terminal until you press
  Ctrl-C (see [chapter 5](05-cli.md#sync)).
- A change is stored on the device (signed and encrypted, as it will be
  sent) before it is reported as saved. What has not been sent when a
  process ends is sent at the next sync (ADR 0680).

The CLI keeps the vault data it has fetched on the device, encrypted as the
server sends it (in `client.sqlite3` in its data directory). On the next
unlock it reads that copy and fetches only what is new; if the copy is
damaged, it discards it and fetches the vault again. Unsent changes are kept
in the same file and restored on unlock; a stored change that does not open
under the vault key makes the unlock fail instead of being dropped. If the
vault changed on the server before the restart in a way the stored change
does not build on, the change is kept as a new item, never written over the
newer version. Loading and unlocking also work without the server (see
Offline below). The extension uses the same code through its browser
database.

## Adding a second device

A new device joins either by **pairing** from a device that is already
signed in, or with the **kit link** from your emergency kit and your master
password. Pairing works in the CLI (`passreach pair start` / `passreach pair
join`) and in the extension. A QR code for the pairing link is planned.

### Pairing a CLI device

On the device that is already signed in:

```sh
passreach pair start
```

It asks for the master password (unless a session runs), prints a
**pairing link** (`passreach:pair?…`) and waits. The link is a secret for
10 minutes: bring it to the new device only (for example as a file).

On the new device:

```sh
passreach --data-dir ~/passreach-test/cli-2 pair join --device-name phone
```

Paste the link at the prompt (input is hidden), or pass it with
`--link-file PATH`. Both devices now show the same **safety number** (six
English words, the same in every language). Compare them. Answer `y` on the new device, then `y` and the master
password on the existing one. Only after **both** confirmations does the
existing device hand over the account keys, sealed to the new device; a
"no" on either side cancels and nothing is handed over.

```
Device "phone" added to the account.
```
```
Paired; this device has joined the account and is unlocked.
```

The new device verifies the account chain from the genesis hash in the
link, waits until it finds itself in it, and fetches the vaults. Later it
unlocks with the master password, like any device.

### Pairing with the extension

- **Signed-in browser, new device elsewhere:** vault → **Devices** → **Add a
  device** (or `> add device` in the popup). Bring the link shown there to the
  new device, compare the safety number and confirm with your master password.
- **New browser:** on the setup page choose **Join with a pairing code**, paste
  the link from the signed-in device, click **Pair**, allow access to the
  server when the browser asks, and compare the safety number.

Automated tests cover pairing in the CLI, joining from the extension in
Chromium and Firefox and, in Chromium, adding a device from the extension. If pairing fails, use the kit link.

### A second CLI device

On the second device (or in a second data directory on the same machine):

```sh
passreach --data-dir ~/passreach-test/cli-2 login --device-name second-test
```

Paste the kit link at `Kit link:` (input is hidden), then the master
password. Or read the kit link from a file:

```sh
passreach --data-dir ~/passreach-test/cli-2 login --kit-file ~/passreach-test/kit.txt
```

```
Signed in; this device has joined the account.
Account: de2025ec…3d4669  Device: 0879ea07…416e0c
```

The new device fetches the vault: `passreach --data-dir ~/passreach-test/cli-2 ls`
shows the items of the first device.

What happens when a device logs in with the kit: it proves the master
password and the Account Secret Key to the server, downloads and checks the
signed account chain against the genesis hash in the kit link, adds itself
to the chain as a new device, and fetches the vaults.

### The browser extension as a further device

Sign in on the extension's setup page with **I already have an account**,
the server address, the kit link and the master password
([chapter 6](06-extension.md#sign-in)). The browser stays signed in across
restarts and keeps its place in the device list. If you remove the extension
and sign in again, it joins as a **new** device; revoke the old entry.

### Your device list

The extension's **Devices** page lists every device in the account's chain
with its name and platform (Chromium browser, Firefox browser, Command line);
the CLI shows the same list with `passreach devices`. Names and status come
from the signed chain; only "last seen" comes from the server (empty when
it cannot be reached).

**Renaming a device** (extension: **Rename device** on the card of this
device; CLI: `passreach devices rename <name>`) changes the name on every
device after its next sync. A device can only rename itself, so nobody can
relabel another of your devices. Update PassReach on all your devices before
you rename one: an older version does not know the new chain entry and refuses
to sync.

**Revoking a device** (extension: **Revoke device** on the device's card; CLI:
`passreach devices revoke <device>`) needs the master password, not a PIN
or passkey (ADR 0126). It signs a `device_revoke` into the account's chain;
the server then refuses that device
("This device no longer has access to your vault"). If the device was
**surely locked**, that is all: the keys stay the same, and anyone who already
has them from the device can still read what they copied. If it **may have been
unlocked**, the account keys are rotated as well (see below), so the device cannot read
anything written from now on; you then see the logins whose passwords it
could have read, to change them on their sites. A key rotation also makes an
existing recovery code useless: create a new one (see
[chapter 8](08-security-guide.md#if-a-device-is-lost)).

Before you confirm, you see every device that stays, with the date it was
added and the device that added it, and you can remove more of them. Devices
that the revoked one added, directly or through others, have no tick to begin
with, and neither has a sign-in with the emergency kit or recovery code that
came after it: the revoked device could have made it. Tick it if it was you.
Devices that you paired from the device in your hand keep their tick.
If a device joins while you are looking, nothing is changed and you see the
new list. If the connection fails on the way, open the dialog again: it shows
who is left. You can also remove a device while a key rotation is open, even
the one that began it: a new rotation takes its place.

If a device writes data that no device can read, the item is marked **Damaged**
with that device's name, and its last readable version stays. Your account's own
data, such as its settings, is repaired by itself; the security log says so and
names the device. No device can change the vault keys by what it writes. If you
do not trust it any more, revoke it. If a device leaves old keys out of a key
rotation, your other devices keep theirs and name it, but a device added
afterwards may be unable to read, change or delete some items. Rotate the keys
once more on an older device; then they open. If a sync reports
that changes are only on this device, they really are: export the vault there
before you remove anything.

### Key rotation

A key rotation replaces the account keys: after a lost or stolen device
that may have been unlocked (it starts with the revocation), or whenever
you want (extension: **Settings → Security → Key rotation → Rotate keys**;
CLI: `passreach rotate`). It shows the devices that stay, as above, needs the
master password and then:

1. writes new account keys, a new Account Secret Key and the list of
   devices that stay into the account's chain, in one step on the server;
2. re-encrypts every item under the new keys on this device;
3. shows the **new emergency kit**. Print or save it. The old kit no longer
   opens your account, but server backups made before the rotation open only
   with it: destroy it once a new backup is stored off the server
   ([chapter 12](12-live-phase.md#8-if-a-device-is-lost)). A recovery code
   stops working too.
4. After you confirm that the new kit is printed or saved (**New kit
   printed or saved**; CLI: answer the question, or later
   `passreach rotate confirm-kit`), the rotation is finished. Until then
   the extension reminds you on every vault page, and `passreach status`
   and `passreach rotate status` say that it is open. If you remove a device with
   "revoke only" in the meantime, the reminder stays and asks you to rotate the keys
   again, because the removed device has the new ones.

Your other devices that stay get the new keys at their next sync, checked
against the signed chain, and keep working without new pairing. A device
that was locked or switched off takes them over at its next unlock. If you
also **changed the master password** while a device was closed, unlock that
device once with the last password it knew; from the next sync on it wants
the new one. The revoked device is refused by the server from the rotation
on.

If the device that started the rotation is lost or stays away before it was
done, nothing waits for it: your other devices read and write, and you can add
new ones. Finish the rotation on another device by printing the new kit there and
confirming it (`passreach kit`, then `passreach rotate confirm-kit`), or remove the
lost device with new keys at once.

If a device reports `GrantRejected` ("The keys of your account were changed, and
this device did not get the new ones"), another device rotated the keys and left
this one out, by a fault or on purpose. What is on it stays readable. Export the
vault there, then sign in again with the newest emergency kit and import the file.
If nobody has such a kit, someone else controls the account: create a new
one, import the file there, and change the passwords that matter.

### A removed device

A device that you removed closes the vault as soon as it learns of it, if the other
devices have everything that is on it. If it was not in step with them, it cannot
rule out a loss and stays readable with the master password of that device. It says
**This device was removed from your account**, sends and receives nothing any more,
and can export its vault. If you need nothing from it, delete PassReach's data there.

So do not rely on a stolen device closing: change the keys and the passwords it
could have read.

### The master password was changed on another device

An unlocked device shows **on which device and when** the master password was
changed, until somebody has entered the new one here. Until then the one used so far
opens this vault too, also after a restart and without the server: to read and to
export, to set the master password again, and to remove the named device. Everything
else needs the new one, also adding a device: then PassReach asks for the newer
password. The same notice appears when another device **renewed the
keys**, because it may have set another master password with them.

- **It was you:** lock the device and unlock it with the new password. Do this on every
  device soon if you changed the password because somebody else knows the old one: a
  device takes the old one until the new one was entered there once. The files of a
  browser open with the old one even after that, see
  [below](#somebody-knows-the-old-master-password).
- **It was not you:** set the master password again here (**Settings → Security →
  Change master password** or `passreach change-password`) and enter the one you used
  so far as the current one. Then remove the named device with new keys, because it
  was unlocked. You can also remove it at once: that takes the password you used so
  far, and it is the master password again afterwards.

### Somebody knows the old master password

Changing the master password alone does not protect you from somebody who knows the
old one **and** has the files of one of your devices, or a copy of them.

- **A copy made before the change** opens with the old password for good, with
  everything that was on it.
- **A browser keeps old data in its files.** Whoever gets at the profile of the
  browser later, for example with a stolen computer or a backup of it, can still open
  the vault on it with the old password. New keys do not change that.

So do this:

1. Change the master password, and answer the question whether somebody else could
   know the old one with **yes**. The keys are then renewed at once: what you change
   from now on stays hidden from an earlier copy of this device. Store the new
   emergency kit.
2. Enter the new master password on every other device soon.
3. Encrypt the disks of your computers, and your backups of them.
4. **If somebody may have had the computer or a copy of its files:** also change the
   passwords in your vault, the important ones first. Then remove that browser from
   another device, with new keys (**Devices → Revoke device**, answer "I am not
   sure"). Set PassReach up again there in a new browser profile and delete the old
   profile. If you have no other device, sign in with the new emergency kit in the new
   browser profile first, and remove the old one from there.

If the renewal of the keys was interrupted, PassReach reminds you of it until it is
done.

## Conflicts

A conflict happens when two devices change the same item before either has
seen the other's change. PassReach merges per item and per field, by these
rules (from [`docs/08`](../../08-protokoll-praezisierung.md) §5, German):

- A field changed on one side only: the change is taken.
- Both sides changed the same value differently: the value from the server
  side wins, and **the other value is kept** in the item's conflict list.
  No value written concurrently is lost: it ends up in the item, in its
  conflict list, or (for passwords) in its password history.
- Tags and addresses are merged as sets: additions from both sides are kept.
- Deleted on one side, changed on the other: the change wins.

The same rules hold for an edit form that was open while a change from
another device or window came in: what you did not touch keeps the newer
value, and where both changed the same, your value is kept as a conflict.
If you emptied a value, the other value of the conflict is "empty". If you
removed a field or an address that was changed elsewhere, it stays, and you
are told so when you save.

How conflicts show:

- `passreach ls` marks an item with a conflict with `!`; `passreach get`
  prints `Conflicts:   N (see: passreach conflicts)`; `passreach status` (in
  the shell) prints the number of items with conflicts; `sync` reports
  `N new conflict(s)`.
- The vault view names the items with conflicts above the list. An open item
  shows each conflict with both values: **Keep current value** or **Use
  other value** resolves it.
- `passreach conflicts` lists both values, `passreach conflicts resolve`
  chooses (chapter 5).
- For an item with "ask again", showing a hidden value of a conflict and
  choosing one ask for the master password.

Conflicts arise when two devices change the same item while one of them is
offline or locked.

## Offline

You can keep working offline: read your vault, change items,
and have the changes sent when the server is reachable again ("offline —
changes will be sent later").

This works on both the CLI and the extension (ADR 0680):

- With the server unreachable, the client loads the account from the
  stored chain (verified again from the Genesis hash pinned in your kit;
  a damaged copy is refused), shows it **locked** and **offline**, and
  unlocks with the master password from the stored commit pages and
  unsent changes. Items are readable and editable; changes go into the
  stored outbox and are sent at the next sync that reaches the server.
- `status` (CLI) shows `Connection: offline`; `sync` fails with
  `Offline` and changes nothing.
- **A stopped server counts as offline too**, also if `tailscale serve` still
  answers in its place.
- **An answer that is not genuine changes nothing on the device.** It opens its
  own copy, shows what is wrong and takes nothing over.
- After a restored server backup, new changes wait on the device until all
  devices of the account have connected and you confirm that none is missing
  ([chapter 3](03-server.md#what-a-restore-means-for-clients)).

## Several servers

An account is bound to the server it was created on; its identity is pinned
in the kit. The alpha has no way to move an account to another server or to
use standby servers. Both are planned.
