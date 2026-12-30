# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Setup (docs/09 §6.5, docs/07 §4.1). Five steps, one main action each.

## Frame

setup-title = Setup
# $step, $total (numbers)
setup-progress = Step { $step } of { $total }
setup-next = Continue
setup-back = Back
setup-step-server = Connect server
setup-step-password = Master password
setup-step-kit = Emergency kit
setup-step-home-seal = Home seal
setup-step-quick = Quick unlock and import

## Step 1: connect server

setup-server-intro = Paste the invitation link you received.
setup-server-link-label = Invitation link
setup-server-link-empty = Paste the invitation link first.
setup-server-connect = Connect
setup-server-link-unusable = { -brand-name } cannot use this link. Copy it again in full.
setup-server-link-used = This invitation was already used to create an account. If the account is yours, go back and choose “I already have an account”. For another account you need a new invitation.
setup-server-link-expired = This invitation has expired. Invitations are valid for seven days. Ask the person who runs the server for a new one.
setup-server-fingerprint-intro = This is your server’s fingerprint. Compare the four groups in order with the fingerprint the person who runs the server gave you. It may be written there without gaps.
setup-server-fingerprint-match = They match
setup-server-fingerprint-mismatch = They do not match
setup-server-mismatch-help = Then do not connect. Check the link and tell the person who runs the server.

## Step 2: master password

setup-password-intro = You unlock your vault with your master password. Nobody can reset it, not even the server.
setup-password-label = Master password
setup-password-repeat = Repeat master password
setup-password-different = The passwords do not match.
# $min (number) – minimum length.
setup-password-too-short = Your master password needs at least { $min } characters.

## Step 3: emergency kit

setup-kit-intro = The emergency kit is your way back if all your devices are gone. Keep it on paper or as a file in a safe place.
setup-kit-print = Print emergency kit
setup-kit-save = Save emergency kit as a file
setup-kit-confirm = I have stored the emergency kit safely.
setup-kit-confirm-first = First confirm that you have stored the emergency kit.

## Step 4: home seal

setup-home-seal-intro = This is your home seal. It appears every time you unlock on this device.
setup-home-seal-note = It makes unlocking familiar, but it does not protect you. Enter your master password only in { -brand-name }, never on a web page.

## Step 5: quick unlock and import

setup-mode-intro = How should { -brand-name } offer to save new logins? You can change this in the settings at any time.
setup-quick-intro = From now on you can unlock your vault faster on this device, with a PIN or a passkey. This is optional.
setup-quick-pin = Set up PIN
setup-quick-passkey = Set up passkey
setup-later = Later
setup-import-offer = Do you have passwords in another program? You can bring them over now.
setup-import = Import
setup-done = Done. Your vault is ready.
setup-done-action = Open vault

## Add another device (docs/07 §4.1, item 3)

pair-title = Add device
pair-safety-number-intro = Compare the safety number on both devices. The words must be exactly the same, in the same order.
pair-mismatch-help = Then stop here. Someone may be trying to pose as your device.
# Existing device: the new device said no after this one approved (ADR 0124).
pair-rejected = The safety number was not confirmed on the other device, so nothing was handed over. If the numbers matched, start again.
# New device: another hello or a different decision was stored first (AlreadySet, ADR 0124).
pair-taken = Someone else used this link. Cancel adding the device on your other device, then start again.

## Revoke a device

setup-pair-join = Join with a pairing code
setup-pair-title = Sign in with a pairing link
setup-pair-intro = Start on a device that is already signed in: vault, devices, “Add a device”. Paste the link it shows here.
setup-pair-link = Pairing link
setup-pair-link-empty = Paste the pairing link first.
setup-pair-start = Pair
setup-pair-compare = Does your other device show this safety number?
device-pair-title = Add a device
device-pair-body = On the new device, choose "Join with a pairing code" and enter this code. It works once, for 10 minutes.
device-pair-waiting = Waiting for the new device…
device-pair-compare = Does "{ $name }" show the same safety number?
device-pair-match = They match, add it
device-pair-mismatch = They differ
# The password typed is the one this device still opens with (docs/adr/0808).
device-pair-newer-password = The master password was changed on another device. To add a device, enter the newer one.
device-rename-title = Rename device
device-rename-body = All devices of your account show the new name. First update { -brand-name } on all of them: an older version cannot sync after a rename.
device-rename-invalid = Enter a name of 1 to 64 characters, without control characters. Umlauts and emoji count more than once.
device-renamed = This device is now called { $name }.
device-revoke-title = Revoke device
device-revoke-body = The server refuses the device from now on. Type its name to confirm.
# $name – name of the device as shown in the device list.
device-revoke-name = Device name: { $name }
device-revoke-confirm = Revoke

## Security log (docs/07 §1.3)

# One entry per showing, printing or export (SecurityEventKind::EmergencyKitShown, ADR 0126).
log-kit-shown = The emergency kit was shown, printed or saved.

## Extension shell (E-00)

device-revoke-question = Was the device unlocked when you lost it?
    .missing = Choose an answer.
device-revoke-was-no = No, it was surely locked
device-revoke-was-yes = Yes
device-revoke-was-unsure = I am not sure
device-revoke-name-label = Name of the device
device-revoked = { $name } is revoked. The server refuses it from now on.
    .keys-kept = The keys of your vault are still the same. If somebody could open the device, rotate the keys now under Settings, Security.
    .change = Change these passwords next
    .recovery-title = Recovery code
    .recovery-body = The device may have known your recovery code. Create a new one or remove it.
    .recovery-new = Create a new recovery code
    .recovery-remove = Remove the recovery code
    .recovery-removed = Recovery code removed.
    .recovery-code = New recovery code
    .recovery-write = Write this code down and keep it safe. It is shown only now.
    .rotation-start = Preparing new keys…
    .rotation = New keys: { $done } of { $total } items
    .rotation-done = All items have new keys.
setup-demo-note = Demo: this pre-release build has a built-in sample server.
setup-demo-use = Use the sample invitation
setup-kit-account = Account
setup-kit-secret = Account secret key
setup-have-account = I already have an account
signin-title = Sign in to your account
signin-intro = You find the Account Secret Key in your emergency kit. You can also paste the kit link.
signin-server = Server address
signin-server-invalid = Enter a server address starting with https://.
signin-secret = Account Secret Key or kit link
signin-secret-note = From your emergency kit
signin-submit = Sign in
signin-done = Signed in. Your vault is unlocked.
signin-permission = { -brand-name } needs your permission to reach this server.
settings-server-save = Save
settings-server-saved = Server address saved.
signin-need-kit = This server needs the full kit link from your emergency kit (it starts with passreach:kit?).

# R-01 recovery code (settings, lock screen, sign-in)
recovery-title = Recovery code
recovery-intro = With a recovery code and your emergency kit you can set a new master password if you forget it. Anyone who has both can open your vault.
recovery-on = A recovery code is set up.
recovery-off = No recovery code is set up. If you forget the master password, only another device of this account can help.
recovery-lost = Your recovery code no longer works, because the server was restored from a backup. Create a new one.
recovery-create = Create a recovery code
recovery-replace = Replace the recovery code
recovery-replace-note = The old code stops working.
recovery-forgot = Forgot the master password?
recovery-login-title = Set a new master password
recovery-login-intro = Enter your recovery code and choose a new master password.
recovery-code-label = Recovery code
recovery-kit-label = Kit link from your emergency kit
recovery-new-password = New master password
recovery-new-password-again = New master password again
recovery-mismatch = The two passwords differ.
recovery-bad-code = This recovery code does not open the account.
recovery-submit = Set new password
recovery-back = Back
recovery-done = The new master password is set. Your recovery code still works.

# Account: change master password, emergency kit again (settings)
passwd-title = Master password
passwd-intro = Change the master password. Your other devices unlock with the new one after their next sync, and each also with the old one until the new one was entered there once; the emergency kit and the recovery code stay valid. A new password does not protect you from somebody who knows the old one and has the files of this browser’s profile or a copy of them, not even with new keys. Encrypt the disk; chapter 7 of the handbook says what else helps.
passwd-change = Change master password
passwd-current = Current master password
passwd-new = New master password
passwd-new-again = New master password again
passwd-too-short = The new master password needs at least 8 characters.
# Asked with a password change; the default is "No" (docs/adr/0830).
passwd-known-question = Could somebody else know the old master password?
    .no = No
    .yes = Yes, or I am not sure
    .note = Your keys are renewed right after the change, and you get a new emergency kit. This does not help if somebody can get at the files of this browser's profile: the browser keeps old data in them, and the old master password still opens it. Encrypt the disk. Chapter 7 of the handbook says what to do if the computer or a copy of it is in other hands.
    .next = The master password is changed. Now renew the keys: check the list and enter the new master password.
passwd-known-note = The keys are renewed next, and you get a new emergency kit.
passwd-done = Master password changed.
passwd-unknown = No answer came to the password change, so it may have taken effect. Try the new master password first, then the old one.
# Another device changed the password, and nobody has entered the new one here yet (docs/adr/0805).
# $date (text) – date, already formatted. $name (text) – name of the device.
passwd-changed-by = The master password was changed on { $date } on the device “{ $name }”.
# $name (text) – name of the device.
passwd-changed-help = If that was you, lock this device and unlock it with the new master password; then this notice goes away. If not, set it again under Settings, Security, and enter the one you used until now as the current master password. Then revoke “{ $name }”.
# $name (text) – name of the device.
passwd-changed-help-cli = If that was you, enter the new master password at the next unlock; then this notice goes away. If not, set it again with “passreach change-password”, and enter the one you used until now as the current master password. Then revoke “{ $name }”.
# Another device renewed the keys, and nobody has unlocked here since (docs/adr/0808).
# $date (text) – date, already formatted. $name (text) – name of the device.
passwd-renewed-by = The keys of your account were renewed on { $date } on the device “{ $name }”. It may have set another master password with them.
# $name (text) – name of the device.
passwd-renewed-help = If that was you, lock this device and unlock it with your current master password; then this notice goes away. If not, revoke “{ $name }”, enter the master password you used until now, and let the keys be renewed again. Then save the new emergency kit.
# $name (text) – name of the device.
passwd-renewed-help-cli = If that was you, enter your current master password at the next unlock; then this notice goes away. If not, revoke the device “{ $name }”, enter the master password you used until now, and let the keys be renewed again. Then save the new emergency kit.
passwd-changed-action = Check the master password
kit-title = Emergency kit
kit-intro = Show your emergency kit again to print it or save it. It holds your Account Secret Key: keep it away from this computer.
kit-show = Show emergency kit
kit-hide = Hide
# After a restore of the server, before it takes the present master password with the kit (docs/adr/0818).
kit-not-yet = The server has not confirmed that this emergency kit opens your account with your present master password. Check the connection, let your devices sync, and if the server was restored, finish that first. Then show the kit again.
# Next to a kit that is shown although the server could not be asked, or this device does not fit it (docs/adr/0836).
kit-unchecked = The server has not confirmed that this emergency kit opens your account now. Keep it, and keep an older one too. Show the kit again once this device is connected and reports no problem.
# $date (text) – when the master password this kit needs was set.
kit-older-password = This emergency kit does not work with the password you have just typed. The server has another master password for your account, the one that was set on { $date }: only with that one does this kit open it, and the server has not confirmed that either. Write down which password belongs to this kit, and keep an older kit too. Show the kit again once this device reports no problem.
kit-page-title = { -brand-name } emergency kit
kit-page-warning = Keep this sheet somewhere safe. With your master password it signs you in on a new device. Anyone holding this sheet and your master password can open your vault.
kit-page-link = Kit link
kit-page-fingerprint = Server fingerprint
kit-page-password = Master password (optional, by hand)
kit-saved = Emergency kit saved. Print it, then delete the file.
## E-02: strength meter and emergency kit sheet

# $strength (text) – the estimate in words: weak, fair, strong, very strong.
setup-password-suggest = Suggest a passphrase
setup-password-suggested = Suggested master password
setup-password-suggest-note = Learn it by heart before you go on. Do not keep it together with your emergency kit.
setup-password-strength = Estimated strength: { $strength }
setup-kit-sheet-title = { -brand-name } emergency kit
setup-kit-sheet-intro = Keep this sheet in a safe place. With it and your master password you can reach your vault from a new device.
setup-kit-genesis = Account chain start
setup-kit-link = Kit link (for signing in on a new device)
setup-kit-created = Created
setup-kit-saved = The emergency kit was handed to your downloads. Move the file to a safe place.
setup-kit-keep-first = Print the emergency kit or save it as a file before you go on.


## R-02: key rotation
rotate-title = Key rotation
rotate-intro = Replace your account keys, for example after you lost a device. Every item is re-encrypted, your other devices get the new keys at their next sync, and you need a new emergency kit.
rotate-start = Rotate keys
rotate-running = Re-encrypted { $done } of { $total } items.
rotate-kit-new = Your keys have changed, so you need a new emergency kit. Print or save it now. The old kit no longer opens your account, but server backups made before this open only with it. Mark it as old and keep it until a new backup is stored away from the server; then destroy it.
rotate-kit-confirm = New kit printed or saved
rotate-kit-reminder = The key change is not finished: confirm that you printed or saved the new emergency kit.
# A device was removed with "revoke only" after the open rotation began (docs/adr/0817).
rotate-kit-outdated = The key change is not finished: a device was removed after it began. Rotate the keys again, then print or save the new emergency kit. An older kit no longer opens your account.
# New keys were wanted with a password change and are not there yet (docs/adr/0830).
rotate-due = Your keys are not renewed yet. You said that somebody else may know your old master password: renew the keys under Settings, Security, and save the new emergency kit.
rotate-due-cli = Your keys are not renewed yet. You said that somebody else may know your old master password: run “passreach rotate” and save the new emergency kit.
rotate-done = Key rotation finished.
# Why a key rotation, or a sync after one, does not go on (docs/adr/0807).
rotate-other-window = Another window or program on this device changed the keys of your account. Lock the vault here and unlock it again. Your changes are saved.
rotate-still-below = Some items are still encrypted with the old keys. Unlock your other devices, let them sync, then confirm the new emergency kit again.
rotate-left-behind = Some changes are only on this device. They cannot be sent, because a key for them is missing in the account. Unlock your other devices and let them sync. If that does not help, export your vault here.

## Devices that stay after a revocation or key rotation (SCR-15)

# Below "No, it was surely locked": what a revocation without new keys does not do.
device-revoke-only = Your keys stay the same. This does not stop anyone who already took the keys from the device: they can still read what they copied. If you are not sure, choose "I am not sure".
device-revoke-rotates = Your keys are replaced too, and you get a new emergency kit.
stay-title = These devices stay
stay-body = Remove the tick from every device you do not know. A device without a tick is revoked too.
# $date – day the device was added. $name – device that added it.
stay-by-first = First device, since { $date }.
stay-by-device = Added on { $date } by { $name }.
stay-by-kit = Signed in on { $date } with the emergency kit or the recovery code.
stay-doubt-added = No tick, because it was added through a revoked device.
stay-doubt-kit = No tick, because a revoked device could have done this. Tick it if it was you.
# ClientError::DevicesChanged
stay-changed = Your devices have changed in the meantime. Check the list again, then confirm.
# A rotation of another device is open and keeps a device the user removed.
