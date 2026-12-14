# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Lock screen (docs/09 §6.1).

## Greeting by time of day, set in Fraunces above the home seal.

lock-greeting-morning = Good morning.
lock-greeting-day = Good afternoon.
lock-greeting-evening = Good evening.
lock-greeting-night = Hello.

## Unlocking

lock-title = Your vault is locked.
lock-by-idle = Locked after a while without activity. Your vault stays encrypted.
lock-by-restart = Locked after the browser or { -brand-name } restarted.
lock-by-system = Locked together with your screen. Your vault stays encrypted.
lock-password-label = Master password
lock-password-placeholder = Enter your master password
lock-unlock = Unlock
lock-unlocking = Unlocking…
lock-empty = Enter your master password first.
lock-alt-pin = PIN
lock-alt-passkey = Passkey
lock-use-password = Unlock with master password
lock-wrong = That does not match.
# $count (number) – attempts since the last unlock.
lock-attempts =
    { $count ->
        [one] One attempt so far.
       *[other] { $count } attempts so far.
    }
# $seconds (number) – waiting time after several attempts.
lock-wait =
    Try again in { $seconds ->
        [one] one second
       *[other] { $seconds } seconds
    }.
lock-caps-lock = Caps Lock is on.
lock-pin-off = PIN unlock is off for now. Unlock with your master password.
lock-passkey-waiting = Confirm with your passkey now.
lock-passkey-cancelled = The passkey was not confirmed. You can try again.

## Home seal

lock-home-seal-label = Your home seal
lock-home-seal-hint = Your home seal exists only on this device. It helps you recognize this screen, but it does not protect you.

## Extension shell (E-00)

lock-pin-wrong =
    { $remaining ->
        [one] That does not match. One more attempt, then only your master password works.
       *[other] That does not match. { $remaining } attempts left.
    }
