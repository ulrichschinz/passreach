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

The alpha keeps the replicas **in memory only**:

- **Unlocking fetches** the vaults from the server. Without a running server
  you cannot unlock, and the CLI cannot even show `status`.
- **The CLI sends** each change right after `add`, `edit` or `rm`, and
  `sync` fetches and sends on request.
- **The extension sends** pending changes when you lock or run `> sync` in
  the popup, and fetches on unlock and on `> sync`. It does not sync in the
  background.
- What has not been sent when a process or the browser ends is lost.

The CLI keeps the vault data it has fetched on the device, encrypted as the
server sends it (in `client.sqlite3` in its data directory). On the next
unlock it reads that copy and fetches only what is new; if the copy is
damaged, it discards it and fetches the vault again. Unsent changes are not
kept yet, and unlocking still needs the server. Keeping pending changes and
opening the vault offline is planned (ADR 0680).

## Adding a second device

A new device joins either by **pairing** from a device that is already
signed in (CLI: `passreach pair start` / `passreach pair join`), or with the
**kit link** from your emergency kit and your master password. The
extension cannot pair yet; its popup command `> add device` answers "This
pre-release build cannot do that yet." A QR code for the pairing link is
planned.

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
words). Compare them. Answer `y` on the new device, then `y` and the master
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

### A second CLI device

On the second device (or in a second data directory on the same machine):

```sh
passreach --data-dir ~/passreach-test/cli-2 login --device-name second-test
```

Paste the kit link at `Emergency kit:` (input is hidden), then the master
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
([chapter 6](06-extension.md#sign-in)). Because the alpha extension forgets
the account at every browser restart, each sign-in after a restart adds the
browser as a **new** device to the account.

### Your device list

The extension's **Devices** page lists every device in the account's chain
with its name and platform (Chromium browser, Firefox browser, Command line);
the CLI shows the same list with `passreach devices`. Names and status come
from the signed chain; only "last seen" comes from the server (empty when
it cannot be reached).

**Revoking a device** (extension: **Revoke device** on the device's card; CLI:
`passreach devices revoke <device>`) needs the master password, not a PIN
or passkey (ADR 0126). It signs a `device_revoke` into the account's chain;
the server then refuses that device, and it loses access at its next sync
("This device no longer has access to your vault"). In this version only
**"it was surely locked"** works: if the device may have been unlocked,
the keys must be rotated, and the real client cannot rotate yet; it refuses
and changes nothing. If a recovery code is set up and was ever typed on the
revoked device, replace it (see [chapter 8](08-security-guide.md#if-a-device-is-lost)).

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

How conflicts show in the alpha:

- `passreach ls` marks an item with a conflict with `!`; `passreach get`
  prints `Conflicts:   N (resolve in the app)`; `passreach status` (in the
  shell) prints the number of conflicts; `sync` reports
  `N new conflict(s)`.
- The vault view shows "This item was changed on two devices. Both versions
  are kept."

Reviewing and resolving conflicts in the user interface is planned. Since
the CLI syncs after every change, conflicts arise in the alpha mainly when
the extension holds unsynced edits while a CLI device changes the same item.

## Offline

The design lets you keep working offline: read your vault, change items,
and have the changes sent when the server is reachable again ("offline —
changes will be sent later").

In the alpha this works only partly:

- **CLI**: without the server, every command, including `status`, fails with
  `error: cannot load the stored account (is the server running?): Offline`.
- **Extension**: while it stays unlocked, the extension holds its items in
  memory, and changes wait as "pending". Locking drops the decrypted items
  (it tries to send pending changes first), and unlocking again needs the
  server. Pending changes that could not be sent are lost when you lock
  without a server or when the browser closes. This offline case was not
  specifically tested in the alpha run.

## Several servers

An account is bound to the server it was created on; its identity is pinned
in the kit. The alpha has no way to move an account to another server or to
use standby servers. Both are planned.
