# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Status thread and diagnosis (docs/09 §6.6, docs/07 §4.5).

## Status thread: dot and word at the bottom left.

status-connected = connected
# $count (number) – changes the server does not have yet.
status-pending = { $count } pending
status-offline = offline — changes will be sent later
status-untrusted = Server responses are being rejected
status-untrusted-action = What now?
status-locked = locked
status-open-diagnosis = Check connection

## Diagnosis: the steps a browser can observe.

diag-title = Check connection
diag-step-reachable = Server reachable
diag-step-secure = Secure connection
diag-step-identity = Server identity
diag-step-login = Sign-in
diag-step-vault = State of the vault
diag-ok = OK.
diag-skipped = Not checked, because an earlier step failed.
diag-vault-current = Your vault is up to date.
diag-vault-behind = The server has an older state than this device. Nothing on this device is lost, and it sends the missing changes again.
diag-login-expired = Your sign-in has expired. Unlock your vault, and this device signs in again.
diag-login-revoked = This device has been revoked. Add it again from another device if you want to keep using it.
diag-more = For a detailed diagnosis, run passreach doctor in a terminal.
