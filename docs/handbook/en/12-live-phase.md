# 12. Starting with real passwords

This chapter takes you from an empty server to everyday use with your own
passwords. Work through it from top to bottom; each step builds on the one
before. Plan an afternoon.

## 1. Before you start

PassReach is an alpha. Know this before you decide:

- Nobody outside the project has audited it, and most of its code has not had a
  security review.
- The tests with an attacking server and the 24-hour endurance test are still
  missing.
- Restoring a server backup is awkward today: devices that know newer changes
  refuse the restored server
  ([if the server is lost](#if-the-server-is-lost)).
- There is no app for the phone.

The other gaps are in
[chapter 1](01-introduction.md#what-the-alpha-cannot-do).

So one rule holds for this whole chapter: **your previous password manager
stays.** For at least four weeks it is the fallback, and you keep it up to date.
On the phone it stays until PassReach has an app.

You need:

- a Linux server (x86_64 or arm64) with Docker including the compose and buildx
  plugins, and about 6 GB of free disk space;
- a [Tailscale](https://tailscale.com) account, and Tailscale on every computer
  that shall use PassReach;
- encrypted disks in these computers (FileVault, LUKS, BitLocker);
- paper, a pen or a printer, and a USB stick;
- three safe places: for example your home, a relative's home, and a third place
  or a person you trust ([section 3](#3-put-the-keys-and-the-kit-in-a-safe-place)
  says what goes where).

## 2. Install the server

1. Once, in the Tailscale admin console:
   - access controls: allow the tag, with
     `"tagOwners": {"tag:passreach": ["autogroup:admin"]}`;
   - DNS: turn on MagicDNS and HTTPS certificates;
   - keys: create an auth key with the tag `tag:passreach`, not reusable and not
     ephemeral.
2. On the server:

   ```sh
   git clone https://github.com/ulrichschinz/passreach.git
   cd passreach
   sudo deploy/docker/install.sh --check   # only checks, changes nothing
   sudo deploy/docker/install.sh
   ```

The script builds the server, creates two keys, joins your Tailscale network,
sets up a nightly backup, checks the result and prints an **invitation link**.
The link creates exactly one account and is shown only once. If the script
stops, it says why; fix that and run it again.

Leave the folder `passreach` where it is, because the nightly backup uses it. Do
not also run `deploy/install.sh` on this machine. More about the installer is in
[`deploy/docker/README.md`](../../../deploy/docker/README.md).

Then, on your own computer:

1. Build the CLI and the extension ([chapter 2](02-installation.md)). For this
   server build the extension with `just ext-build-alpha`, without
   `PR_DEV_HOSTS=1`.
2. Create your account with the invitation link, in the CLI
   ([chapter 4](04-first-account.md)) or in the extension
   ([chapter 6](06-extension.md#creating-an-account-in-the-extension)).

Choose a master password of five to seven random words. **Use only plain
letters, digits and ASCII symbols, no umlauts or accents**; otherwise another
computer may refuse it.

## 3. Put the keys and the kit in a safe place

Do this before you store the first real password. You need copies of four
things:

| What | Where it is | What it is for |
|---|---|---|
| **Seed key** | server: `/etc/passreach/seed-key` | opens the server's identity; needed for every restore |
| **Backup key** | server: `/etc/passreach/backup.key` | opens the backups; needed for every restore |
| **Emergency kit** | shown when you create the account | signs in a new device, together with the master password |
| **Recovery code** | you create it yourself | sets a new master password if you forget it |

**The two server keys.** Without **both**, no backup can be restored. Show them
on the server and write them down or print them:

```sh
sudo od -An -tx1 -v /etc/passreach/seed-key | tr -d ' \n'; echo
sudo cat /etc/passreach/backup.key; echo
```

Each is a line of 64 characters. Typed into a file, such a line works as the key
file again. Keep the copies away from the server and **not next to the backup
files**. Do not keep them only in PassReach: you need them exactly when
PassReach is gone.

**The emergency kit.** Keep the whole kit link (`passreach:kit?…`), on paper, in
two places. To print it again:

```sh
passreach kit --out kit.txt    # asks for the master password
# print kit.txt, then:
rm kit.txt
```

In the extension: **Settings → Security → Show emergency kit**. Never keep the
kit together with the master password.

**The recovery code.**

```sh
passreach recovery-code create
```

It is shown once. Write it down and keep it **somewhere else than the kit**:
whoever has both can open your vault.

A simple split: at home the kit; at the second place a sealed envelope with the
recovery code and the two server keys, and a second copy of the kit at a third
place or with a person you trust. Do not write the master password on any of
these papers.

## 4. Make the first backup

The installer has set up a backup every night at about 03:30. The files are in
`/srv/passreach/backups`, encrypted, and are kept for 30 days. Add one or two
test items, then make a backup by hand:

```sh
sudo passreach-docker backup
sudo ls -l /srv/passreach/backups
```

A backup on the same disk does not help when the disk fails. Copy the files
regularly to another machine or a USB stick. They are encrypted, so an ordinary
disk is fine.

Also make a new backup **right after** you change the master password or rotate
the keys, **and copy it off the server**. An older backup opens only with the
master password and the kit that were valid when it was made. Until the new copy
is off the server, keep the old kit and remember the old password.

A backup holds at most 64 MiB, attachments included. Keep large files out of
PassReach for now.

## 5. Try a restore

Do this before you rely on PassReach. The trial uses its own directory and does
not touch the running server.

> The same steps without Docker were run successfully on 2026-12-22. The
> Docker commands below are derived from the deployment files and have not been
> run yet. If one fails, your server is not affected.

Pick the newest file in `/srv/passreach/backups`, which is the one you just made,
and restore it into a trial directory:

```sh
sudo install -d -m 0700 -o 10001 -g 10001 /srv/passreach/trial
sudo docker run --rm --network none --user 10001:10001 \
  -v /srv/passreach/backups:/backups:ro \
  -v /srv/passreach/trial:/trial \
  -v /etc/passreach/seed-key:/seed-key:ro \
  -v /etc/passreach/backup.key:/backup-key:ro \
  passreach/passreachd:local \
  restore --from /backups/<file>.prbak --key /backup-key --seed-key /seed-key --data /trial
```

It must end with `restored` and a `server_id`. This is the same `server_id` as
that of your running server. Now look whether your account is in it:

```sh
sudo docker run --rm --network none --user 10001:10001 \
  -v /srv/passreach/trial:/trial \
  -v /etc/passreach/seed-key:/seed-key:ro \
  --entrypoint /usr/local/bin/passreach-admin \
  passreach/passreachd:local --data /trial --seed-key /seed-key accounts list
```

The list must show your account ID (it is in your emergency kit, and `passreach
status` shows it). If the list is empty, you picked a backup from before you
created the account: the installer makes one right away. Delete the trial
directory and take a newer file.

**The full test** also opens your vault from the backup. Start the trial server
on the server machine:

```sh
sudo docker run --rm --network host --user 10001:10001 \
  -v /srv/passreach/trial:/trial \
  -v /etc/passreach/seed-key:/seed-key:ro \
  passreach/passreachd:local --data /trial --seed-key /seed-key --listen 127.0.0.1:8788
```

On your own computer, open a tunnel and leave it running:

```sh
ssh -N -L 8788:127.0.0.1:8788 <server>
```

In a second terminal, sign in to the trial server as a new device. Take your kit
link and replace the part between `u=` and `&f=` with
`http%3A%2F%2F127.0.0.1%3A8788`:

```sh
passreach --data-dir ~/passreach-trial login    # paste the changed kit link
passreach --data-dir ~/passreach-trial ls       # your items must be listed
```

This also proves that your kit and your master password work. Clean up
afterwards: stop the trial server and the tunnel with Ctrl-C, then

```sh
rm -r ~/passreach-trial                 # on your computer
sudo rm -r /srv/passreach/trial         # on the server; check the path twice
```

Repeat the test every few months, and once with the **paper copies** of the keys
instead of the files.

## 6. Move your passwords from Bitwarden

1. In Bitwarden, export your vault as **`.json (Encrypted)`** with **Password
   protected**. (The other encrypted variant, tied to your account, cannot be
   read by PassReach.)
2. Import the file. If you do it a second time, items that are already there
   with the same content are skipped.

   ```sh
   passreach import --bitwarden export.json
   ```

   Or in the extension: **Settings → Data → Import**.
3. Read the report. It lists what was not taken over.
4. Compare the number of items with Bitwarden, open about ten of them, and check
   some one-time codes against Bitwarden.
5. Make a backup: `sudo passreach-docker backup`.
6. Delete the export file.

**Attachments** stay in Bitwarden: its JSON export does not contain them. Store
them by hand ([chapter 5](05-cli.md)). Everything else is taken over, including
passkeys, SSH keys, the password history and collections (as tags). Try every
passkey once: a website that counts sign-ins may refuse a copied one. The report
names passkeys at risk. Then create a new one for PassReach on the website, and
keep the old one until it works.

Other password managers: CSV files and KeePass XML work too
([chapter 5](05-cli.md#import)).

## 7. Set up your computers

- Add every further computer with the kit link or by pairing
  ([chapter 7](07-sync-and-devices.md#adding-a-second-device)). Two devices are
  better than one: from the second you can lock out the first.
- **Sync every added device once, right away.** Until then it cannot unlock
  without the server (known gap). This holds for a device added with the kit
  link, by pairing or with the recovery code. CLI: run `passreach sync`.
  Extension: press **Sync now**. Then test it: disconnect Tailscale, run
  `passreach ls` (or unlock the extension), and connect Tailscale again. If the
  CLI says `no vault-keys item for the personal vault`, the sync is still
  missing.
- Let only one extension fill and offer to save logins. While you use PassReach,
  switch that off in the other password manager's extension.
- The lock time and the clipboard time return to 15 minutes and 30 seconds when
  the browser restarts. Lock by hand when you leave.
- If the server is stopped while its Tailscale node still runs (for example
  during an update), devices say "The server responds, but it is not yours."
  and do not unlock. Wait until the server is back, or disconnect Tailscale on
  your computer; then PassReach works offline.

## 8. If a device is lost

Do this at once, from another device of your account:

1. **Revoke it.** CLI: `passreach devices`, then
   `passreach devices revoke <device>`. Extension: **Devices → Revoke device**.
2. You are asked whether the device was surely locked. **If you are not
   certain, say that it may have been unlocked.** PassReach then replaces the
   account keys.
3. If the keys were replaced, **store the new emergency kit** at all places and
   create a new recovery code; the old code is invalid. **Do not destroy the old
   kit yet**, even though PassReach says so: the backups you have so far open
   only with it. Write "old, only for backups before" and today's date on it.
4. **Change the passwords** on the list that PassReach shows, on the websites
   themselves. Begin with your e-mail account and your bank.
5. In the Tailscale admin console, remove the lost computer from your network.
6. **Make a backup and copy it off the server right away**
   ([section 4](#4-make-the-first-backup)); do not wait for the weekly copy.
   Only when this copy is in its place, destroy the old kit. From then on, use
   only this backup or a newer one for a restore.

Was the lost computer switched off or locked, and its disk encrypted? Then your
passwords are well protected. If the disk was not encrypted, only your master
password protects the copy on it; then change your important passwords too, and
choose a new master password. Do that before step 6, so that the backup already
has the new one.

**The only device is lost:** sign in on a new computer with the kit link and the
master password, sync once ([section 7](#7-set-up-your-computers)), then revoke
the lost one.

**The phone is lost:** PassReach is not on it. Follow the guide of your previous
password manager, and change the passwords that it held.

### If the server is lost

As long as you have a device that has synced at least once
([section 7](#7-set-up-your-computers)), your passwords are not gone: it keeps an
encrypted copy that opens without the server. Do not delete anything on any
device.

**First save what is newer than the backup.** Take the device that you used
last.

1. Disconnect Tailscale on it, so that it does not reach the server. Now it
   unlocks offline. If it says `no vault-keys item for the personal vault`, it
   was never synced after it was added and cannot open before the server is back:
   use another device, and delete nothing on this one.
2. Look which items are new or changed since the backup, and write them down or
   keep the device open next to you.
3. Make a safety copy of everything: `passreach export --out rescue.prx`. In the
   extension: **Settings → Data → Export encrypted**.

**Then restore the server.** If you have no copy of a backup, or one of the two
server keys is missing, go to
[without a usable backup](#without-a-usable-backup). Otherwise prepare the new
machine:

1. Install Docker with the compose and buildx plugins, and get PassReach with
   `git clone` as in [section 2](#2-install-the-server). Do not start the
   installer yet.
2. In the Tailscale admin console, remove the old node `passreach`, so that the
   new one gets the same name. Create a **new** auth key with the tag
   `tag:passreach`; the first one is used up.
3. Put your copies of both keys in place, **before** the installer runs. The
   directory does not exist yet:

   ```sh
   sudo install -d -m 0700 /etc/passreach
   sudo install -m 0600 <your-seed-key-copy> /etc/passreach/seed-key
   sudo install -m 0600 <your-backup-key-copy> /etc/passreach/backup.key
   ```

   If you have the keys on paper, type each one into a file of its own first,
   and delete these files afterwards.
4. In the folder `passreach`, run `sudo deploy/docker/install.sh --no-invite` and
   paste the new auth key when it asks. The installer keeps keys that are already
   there.

Leave Tailscale disconnected on your devices until the restore is done.

**Do not restore the newest file in `/srv/passreach/backups` on the new
machine.** The installer has just made a backup there of the new, **empty**
server, and that file is newer than yours. Take the newest file that you copied
**from the old server** and put it into a directory of its own:

```sh
sudo install -d -m 0700 -o 10001 -g 10001 /srv/passreach/old-backup
sudo install -m 0400 -o 10001 -g 10001 <your-copy>.prbak /srv/passreach/old-backup/restore.prbak
```

> The same steps without Docker were run successfully on 2026-12-22. The Docker
> commands in this section are derived from the deployment files and have not
> been run yet. They only move the current data directory aside and delete
> nothing. If one fails, stop there and keep all files.

Restore it:

```sh
sudo passreach-docker down
sudo mv /srv/passreach/data /srv/passreach/data.old
sudo install -d -m 0700 -o 10001 -g 10001 /srv/passreach/data
sudo docker run --rm --network none --user 10001:10001 \
  -v /srv/passreach/old-backup:/old-backup:ro \
  -v /srv/passreach/data:/data \
  -v /etc/passreach/seed-key:/seed-key:ro \
  -v /etc/passreach/backup.key:/backup-key:ro \
  passreach/passreachd:local \
  restore --from /old-backup/restore.prbak --key /backup-key --seed-key /seed-key --data /data
```

**Check that your account is there before you start the server:**

```sh
sudo docker run --rm --network none --user 10001:10001 \
  -v /srv/passreach/data:/data \
  -v /etc/passreach/seed-key:/seed-key:ro \
  --entrypoint /usr/local/bin/passreach-admin \
  passreach/passreachd:local --data /data --seed-key /seed-key accounts list
```

The list must show the account ID from your emergency kit. If it is empty, you
restored the wrong file: do not start the server. Remove the wrong data with
`sudo rm -r /srv/passreach/data` (check the path twice; `data.old` stays), put the
right file into `old-backup` and repeat from `sudo install -d … /srv/passreach/data`.

If your account is there, start the server and make a new backup, so that the
newest file is a good one again:

```sh
sudo passreach-docker up
sudo passreach-docker backup
```

Keep `/srv/passreach/data.old` and `/srv/passreach/old-backup` until everything
works again.

**Which kit and which password?** The restored server knows only what was true
when the backup was made. If you changed the master password or replaced the
keys after that, you need the **old** password or the **old** kit to sign in. The
sign of this is that `login` refuses a password that you know is right:
"That does not match. `[WrongPassword]`". Then try the kit and the password from
the time of the backup. If you no longer have them, go to
[without a usable backup](#without-a-usable-backup).

**A device that you revoked after the backup has access again.** The restored
server does not know that you revoked it. Once you are signed in, look at
`passreach devices`, revoke the device again and answer the question as before.
If the keys are replaced again, the kit you get now is the only valid one:
continue with step 3 [above](#8-if-a-device-is-lost).

**Then bring the devices back.** Connect Tailscale again. A device that has seen
nothing newer than the backup simply works. A device that refuses the server
must sign in again. This is how you recognise it:

- Extension: the status says "Server not trusted".
- CLI: `passreach sync` ends with the code `[ServerUntrusted]`. The text before it
  is "A response from the server does not carry a genuine signature. …" or
  "cannot load the stored account: The server shows a state of your vault that
  does not fit …". Do not rely on `passreach status`: it can still say
  `Server trust: ok`.

To sign in again:

- CLI: use a **new** data directory and leave the old one alone, for example
  `passreach --data-dir ~/.passreach-2 login` with the kit link, then
  `passreach --data-dir ~/.passreach-2 sync`. Set `PASSREACH_DIR` to the new
  directory.
- Extension: remove it, load it again, sign in with the kit link and press **Sync
  now**. Removing it deletes the copy in the browser, so do it only after the
  steps above. (This way was tested with the CLI, not yet with the extension.)

Then bring back what is missing: import the safety copy with
`passreach import --passreach rescue.prx`, or in the extension under **Settings →
Data → Import**. Items that are there with the same content are skipped. An item
that you changed after the backup is added beside the old version; the report
names both, so that you can delete the old one. Items that you deleted for good
after the backup come from the backup itself and must be deleted again. Add
attachments by hand. At the end, revoke the old
device entries, make a backup and copy it off the server, and delete the safety
copy once everything is there.

### Without a usable backup

No copy of a backup, a server key lost, or the matching kit gone: then your way
back is the safety copy `rescue.prx` from a device that still opens. You start
with a new account.

1. If the server is not running yet, install it as in
   [section 2](#2-install-the-server), with a new auth key. Delete no old data.
   If you have no invitation link, `sudo passreach-docker invite` prints one.
2. Create a new account with the link, in the CLI in a **new** data directory,
   and import the safety copy. PassReach asks for its export password:

   ```sh
   passreach --data-dir ~/.passreach-new init '<invitation link>'
   passreach --data-dir ~/.passreach-new import --passreach rescue.prx
   passreach --data-dir ~/.passreach-new sync
   ```

   Set `PASSREACH_DIR` to the new directory. The extension can import this file
   too, under **Settings → Data → Import**.
3. Compare the number of items with the old device.
4. Store the new kit, create a new recovery code, copy both server keys, make a
   backup and copy it off the server (sections 3 and 4). All old kits and codes
   belong to the old account.
5. Add your other devices again with the new kit link: in the CLI with a new data
   directory, in the extension by removing it and loading it again. Clear the
   last old device only when everything is there.

The safety copy does **not** bring back the content of attachments; the export
names them. As long as an old device still opens, save attachments from it by
hand. A safety copy made with an older version also lacks
**passkeys** and the trash: make a new one while an old device still opens.
Without a device that opens, your previous password manager is the only way
back.

> The account, the import and the sync were run on 2026-12-22 with the CLI and a
> server without Docker.

## 9. The first four weeks

- Enter every new or changed password in **both** password managers.
- On the phone, keep using the previous one. If you use Bitwarden there, you can
  also bring changes over with `passreach export --format bitwarden --out
  <file>` and import that file in Bitwarden. Importing adds items; it does not
  replace the old ones.
- Once a week: check that there is a new backup and copy it away from the server
  (`sudo passreach-docker admin doctor` shows how old the newest one is).
- Write down everything that goes wrong: what you did, what happened, on which
  site. Never write down passwords or kit links.

After four weeks, PassReach can become your main password manager if **all** of
this is true:

- no item was lost or wrong;
- you have restored a backup successfully, with your own copies of the keys;
- you have signed in once with the kit from the paper;
- at least two devices work.

Even then, do not delete the previous password manager. Keep a last export of it
in a safe place, and keep it running for the phone and for what PassReach did not
take over. If one of the points is not true, go on with both, or go back: your
previous password manager is up to date.
