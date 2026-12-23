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
# $count (number) – items changed on two devices at once.
status-conflicts = { $count ->
    [one] 1 conflict to check
   *[other] { $count } conflicts to check
}
# After a restore from a backup (docs/adr/0765): changes wait until all devices have connected.
status-restoring = Server restored, waiting for your other devices
# $count (number) – changes on this device that wait with it.
status-restoring-pending = Server restored, waiting for your other devices — { $count ->
    [one] 1 change waits
   *[other] { $count } changes wait
} here
status-behind = Sending the restored server what it is missing
status-untrusted = Server responses are being rejected
status-untrusted-short = Server not trusted
status-untrusted-action = What can I do?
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
diag-ok = OK.
diag-skipped = Not checked, because an earlier step did not work.
diag-vault-current = Your vault is up to date.
diag-vault-behind = The server is missing changes that this device already has, for example after a backup was restored. This device sends them again. Nothing is lost, and there is nothing for you to do.
diag-vault-restoring = Your server was restored from a backup and waits until all your devices have connected. Unlock each of them once. What you change until then is kept on this device and sent later. If you no longer have one of the devices, tell the person who runs the server.
diag-login-expired = Your sign-in has expired. Unlock your vault, and this device signs in again.
diag-login-revoked = This device no longer has access to your vault. To keep using it, add it again from another device.
diag-more = For a detailed diagnosis, run “passreach doctor” in a terminal.
diag-vault-pending = { $count } changes are waiting for the server.
