# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Shared terms. The product name is never translated.

-brand-name = PassReach

## Shared building blocks

common-cancel = Cancel
dialog-close = Close

## Fields: username, password, large type

field-username = Username
field-password = Password
field-show = Show
field-hide = Hide
field-copy = Copy
field-copied = Copied
field-large = Large type
field-hidden = hidden
field-char-space = space
# $length (number) – number of characters.
field-large-label = Large type: { $length } characters in groups of four
# $position (number) – position of the character, from 1.
field-large-position = Character { $position }:

## Key names in the key hints

key-enter = Enter
key-shift = Shift
key-alt = Alt
key-esc = Esc
key-ctrl = Ctrl
key-cmd = Command

## Code (TOTP) with its Docht

totp-label = Code
totp-copy = Copy code
# $seconds (number) – time left for the code.
totp-remaining = { $seconds } s left

## Extension shell (E-00)

common-error = That did not work. Try again.
common-not-yet = This pre-release build cannot do that yet.
common-loading = Loading…

## CLI: passreach type (types into the window that has the focus)

cli-type-usage = usage: passreach type <item> [--field LABEL] [--enter] [--no-tab] [--delay SECONDS] [--yes] [--dry-run]
# $label (text) – the field asked for with --field.
cli-type-no-field = The item has no field “{ $label }” with a value.
cli-type-nothing = The item has neither a user name nor a password; choose a field with --field.
# $label (text) – the field label.
cli-type-control = “{ $label }” contains a line break or tab and cannot be typed safely. Use passreach copy instead.
# $count (number) – number of characters, never the value itself.
cli-type-chars =
    { $count ->
        [one] 1 character
       *[other] { $count } characters
    }
cli-type-no-tool = No typing tool found. On macOS osascript is built in; on Linux install xdotool (X11) or wtype (Wayland).
# $tool (text) – osascript, xdotool or wtype.
cli-type-failed = Typing with { $tool } did not work. Nothing more was typed.
cli-type-macos-permission = macOS did not allow the keystrokes. Allow your terminal app under System Settings › Privacy & Security › Accessibility, then try again.
# $max (number) – largest delay in seconds.
cli-type-bad-delay = --delay takes whole seconds from 0 to { $max }.
# $name (text) – item name; $steps (text) – what will be typed, without values; $seconds (number) – countdown.
cli-type-confirm = Type { $steps } of “{ $name }” into the window that has the focus { $seconds } seconds from now? Switch to that window after confirming.
# $name (text) – item name; $steps (text) – what would be typed, without values.
cli-type-dry-run = Would type { $steps } of “{ $name }”.
cli-type-cancelled = Cancelled. Nothing was typed.
# $seconds (number) – seconds until typing starts.
cli-type-countdown = Typing in { $seconds } s, switch to the target window now
cli-type-done = Typed.
# $prompt (text) – what was asked for, e.g. "Master password".
cli-no-secret-input = No input for “{ $prompt }”: standard input ended or is not a terminal. For the master password, start a session with `passreach unlock` in a terminal first.
cli-rate-limited = The server is limiting requests from this address for a moment. Wait a minute and try again; `passreach unlock` avoids signing in for every command.
# $feature (text) – internal name of the missing function.
cli-unsupported = This function is not available in this build yet ({ $feature }).
# $item (text) – what the user typed to name the item; $option (text) – the edit option that adds a code.
cli-totp-none = “{ $item }” has no one-time code. Add one with: passreach edit "{ $item }" { $option }
cli-none = (none)
