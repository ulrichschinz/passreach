# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Status thread and diagnosis (docs/09 §6.6, docs/07 §4.5).

## Status thread: dot and word at the bottom left.

status-connected = connected
# $count (number) – changes the server does not have yet.
status-pending = { $count } pending
status-sync = Sync now
status-offline = offline — changes will be sent later
# $count (number) – changes waiting while offline.
status-offline-pending = offline — { $count ->
    [one] 1 change waits
   *[other] { $count } changes wait
} for the server
# The server is there but asked this device for a pause (429, docs/adr/0823).
status-busy = server asks for a pause — changes will be sent later
# $count (number) – changes that wait until then.
status-busy-pending = server asks for a pause — { $count ->
    [one] 1 change waits
   *[other] { $count } changes wait
}
# $count (number) – items changed on two devices at once.
status-conflicts = { $count ->
    [one] 1 conflict to check
   *[other] { $count } conflicts to check
}
# After a restore from a backup (docs/adr/0775): changes wait until a person has confirmed that no device is missing.
status-restoring = Server restored, waiting for your confirmation
# $count (number) – changes on this device that wait with it.
status-restoring-pending = Server restored, waiting for your confirmation — { $count ->
    [one] 1 change waits
   *[other] { $count } changes wait
} here
status-behind = Sending the restored server what it is missing
status-untrusted = Server responses are being rejected
status-untrusted-short = Server not trusted
status-untrusted-action = What can I do?
# A device that was removed and stays readable (docs/adr/0807).
status-removed = removed from the account
# The keys of the account were changed, and this device does not have the new ones.
status-grant-rejected = new keys are missing
status-grant-rejected-title = This device does not have the new keys of your account
status-locked = locked
status-no-account = no account on this device yet
status-open-diagnosis = Check connection

## Diagnosis: the steps a browser can observe.

diag-title = Check connection
diag-step-reachable = Server reachable
diag-step-secure = Secure connection
diag-step-identity = Server identity
diag-step-login = Sign-in
diag-step-vault = State of the vault
# Button beside signin-permission: the browser then asks for access to the server.
diag-allow = Allow access
diag-ok = OK.
diag-skipped = Not checked, because an earlier step did not work.
diag-vault-current = Your vault is up to date.
diag-vault-behind = The server is missing changes that this device already has, for example after a backup was restored. This device sends them again. Nothing is lost, and there is nothing for you to do.
diag-vault-restoring = Your server was restored from a backup and waits for your devices. Unlock each of them once, then confirm on one of them that none is missing. What you change until then is kept on this device and sent later.
diag-login-expired = Your sign-in has expired. Unlock your vault, and this device signs in again.
diag-login-revoked = This device no longer has access to your vault. To keep using it, add it again from another device.
diag-grant-rejected = The keys of your account were changed, and this device did not get the new ones. What is on it stays readable, but it no longer syncs. Export your vault here first, because changes that were not sent are only on this device. Then sign in again with the newest emergency kit and import the file. If nobody has such a kit, create a new account and import the file there.
account-format-old = This account was made by an old test version and cannot be used any more. Nothing was changed. Export the vault with that version. Then remove the { -brand-name } data from this device, create a new account and import the file.
diag-more = For a detailed diagnosis, run “passreach doctor” in a terminal.
diag-vault-pending = { $count } changes are waiting for the server.

## After the server was restored from a backup: who is missing, and a person confirms.

restored-title = Your server was restored from a backup
restored-intro = New changes wait on every device until you confirm that no device is missing. Your items stay readable, and what you change is kept on this device until then.
# $date (text) – date and time, already formatted.
restored-backup-at = The backup was made on { $date }.
restored-backup-unknown = The backup does not say when it was made.
restored-devices = Devices the server knows
restored-connected = connected
restored-missing = not complete yet: unlock it once while it is online, and see what it says there
restored-this-device = this device
# $name (text) – name of the device.
restored-lost = Go on without “{ $name }”: I no longer have it, or it cannot become complete.
restored-ask = Did you add another device after the backup was made?
restored-ask-body = The server does not know such a device, so it is not in the list. Unlock it first and wait until it shows up here. A device you forget now stays readable, but it no longer syncs until you bring its changes over there.
restored-ask-check = No device was added later, or it is in the list now
restored-finish = Confirm that no device is missing
restored-refresh = Check again
restored-done = Confirmed. Your devices sync again.
# Not a success: this device knows of newer keys that only a lost device had.
restored-keys-gone = The server no longer waits for other devices, but this device cannot go on. It knows that the keys of the account were changed, and only a missing device could bring the new ones back. Everything on this device stays readable. Export your items here. Then sign in as a new device, with the emergency kit and the master password that were valid when the backup was made, and import the file there. If you no longer have that kit, import the file into a new account. Should the missing device turn up, unlock it before you change anything on another device.
# The connection broke, or the list has changed, after this device had sent something.
restored-maybe-sent = The server has not confirmed it, so it still waits. Changes of this device may already be on the server, though. A device you have just gone on without may not be able to join any more. Check the connection, look at the list again and confirm once more.
restored-remove-next = Is one of these devices gone for good? Then remove it from the device list. If you still have it, or it could turn up, leave it in the list and unlock it: it can bring its changes over only as long as it was not removed. After that you can only export them there.
# On a device that keeps something to itself while the server waits (docs/adr/0838).
restored-keeps = This device sends nothing for now, because other devices may have gone on without it. It may be holding back something the server lacks. Unlock the device you used last first. If you no longer have it, go on without it, here or on another device. Other devices then call this one “not complete yet”: there you can go on without it as well. It keeps everything it has. After you confirm, it syncs again or says what to do.
restored-link = Your server was restored from a backup. Check whether a device is missing.

## A device the others went on without.

late-title = This device has fallen behind
late-body = The other devices went on without this one after the server was restored from a backup. Your items here are complete and stay readable, but nothing is sent or received any more. If nobody restored the server, do not go on here: ask the person who runs it.
late-help = Bring your changes over: this device joins the others again and takes along everything that only it has. If an item was changed on both sides, you see both values and choose.
late-password = Enter the master password your other devices use. It may be an older one than here; afterwards it is the password on this device too.
late-confirm = Bring changes over
# $count (number) – items whose changes were taken along.
late-done = { $count ->
    [0] This device syncs again. It had nothing the others lacked.
    [one] This device syncs again. The changes to 1 item were brought over.
   *[other] This device syncs again. The changes to { $count } items were brought over.
}
late-block-keys = This is not possible here, because the keys of the account differ. Everything on this device stays readable. Export your items here, sign in again with the emergency kit that another device shows now, and import the file there. Did you renew the keys before the server was restored, and no kit works any more? If you renewed them on this device, the backup that had been restored last before you renewed them has to be restored once more, and this device has to be the first one you unlock. If the device with the newest keys is gone, sign in with the emergency kit and the master password from the time of the backup, or create a new account, and import the file there. The handbook explains it in the chapter about the server.
# $names (text) – names of the devices, separated by commas.
late-block-devices = This device knows that these devices were removed, but the server lets them in again: { $names }. Remove them on another device first, then try again here.
# $names (text) – names of the devices, separated by commas.
late-block-written = This device knows that these devices were removed, but they have changed your account on the server since: { $names }. This device does not take that over, and removing them again does not undo it. On another device, check the items, remove those devices and change the keys of the account. Then export your items on this device, sign in again with the new emergency kit and import the file there.
# $names (text) – names of the devices, separated by commas.
late-block-let-in = They also let these devices in: { $names }. Remove every one you do not know.

## A device added after the backup, which the restored server does not know.

late-alone-title = The restored server does not know this device
late-alone-body = It was added after the backup was made. Do you have another device that was in use before the backup? Unlock that one first and wait a moment. If there is none, this device can bring everything back itself.
late-alone-password = Enter the master password that was valid when the backup was made, even if you have changed it since. Afterwards the present password stays valid.
late-alone-keys = It was added after the backup was made, and the keys of the account were changed since then, so it cannot bring anything back. Everything on it stays readable. Export your items on this device, and ask the person who runs the server to end the waiting for other devices. Then sign in as a new device, with the emergency kit and the master password that were valid when the backup was made, and import the file there. If you no longer have that kit, import the file into a new account.
late-alone-confirm = Bring everything back from this device
late-alone-done = The server has everything from this device again.

## A device that was removed and may have something the others lack.

removed-title = This device was removed from your account
removed-body = What it has can still be read here, but it no longer sends or receives anything. If it may have something your other devices lack: export your items on this device, add it again as a new device and import the file there.
