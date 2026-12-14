# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Texts of the extension shell (work package E-00): popup, lock screen,
# vault, health, devices, settings and setup additions.

## Common

common-back = Back
common-error = That did not work. Try again.
common-not-yet = This pre-release build cannot do that yet.
common-loading = Loading…

## Popup

popup-no-page = This tab is not a website.
popup-fill-not-yet = This pre-release build cannot fill yet. You can copy instead.
popup-copied-uncleared = Copied. This pre-release build does not clear the clipboard yet.
popup-setup-needed = This device is not set up yet.
popup-setup-action = Set up
popup-menu-open-panel = Open in side panel

## Lock screen

lock-pin-unlock = Unlock with PIN
lock-pin-wrong =
    { $remaining ->
        [one] That does not match. One more attempt, then only your master password works.
       *[other] That does not match. { $remaining } attempts left.
    }

## Vault

vault-title = Vault
vault-view-all = All
vault-view-favorites = Favorites
vault-view-codes = Codes
vault-view-cards = Cards
vault-view-notes = Notes
vault-view-trash = Trash
vault-views = Views
vault-sort = Sort by
vault-sort-name = Name
vault-sort-last-used = Last used
vault-sort-modified = Last modified
vault-list-label =
    { $count ->
        [one] One item
       *[other] { $count } items
    }
vault-empty = Nothing here yet.
vault-select = Select an item to see it here.
vault-section-addresses = Addresses
vault-section-access = Sign-in
vault-section-code = Code
vault-section-passkeys = Passkeys
vault-section-fields = More fields
vault-section-notes = Notes
vault-section-attachments = Attachments
vault-section-history = History
vault-history-entry = Version { $revision }, { $date }
vault-conflict = This item was changed on two devices. Both versions are kept.
vault-favorite-add = Add to favorites
vault-favorite-remove = Remove from favorites
vault-trashed = In the trash since { $date }.
vault-menu-items = Items
vault-menu-health = Health
vault-menu-devices = Devices
vault-menu-settings = Settings
vault-menu-open-tab = Open in a tab

## Health

health-title = Health
health-score = Score { $score } out of 100
health-checked =
    { $count ->
        [one] One item checked.
       *[other] { $count } items checked.
    }
health-weak = Weak
health-reused = Reused
health-old = Old
health-no-second-factor = Without a second factor
health-weak-action = Change these passwords first. Use the generator for new ones.
health-reused-action = Give each item its own password, starting with the most important.
health-old-action = These passwords have not been changed for a long time.
health-no-second-factor-action = Turn on a code or a passkey wherever the site offers one.
health-none = Nothing found.
health-more =
    { $count ->
        [one] and one more
       *[other] and { $count } more
    }

## Devices

devices-title = Devices
devices-this = This device
devices-last-seen = Last seen { $date }
devices-not-seen = Not seen yet
devices-revoked = Revoked
devices-platform-chromium = Chromium browser
devices-platform-firefox = Firefox browser
devices-platform-cli = Command line
devices-platform-android = Android
device-revoke-question = Was the device unlocked when you lost it?
device-revoke-was-no = No, it was locked
device-revoke-was-yes = Yes
device-revoke-was-unsure = I am not sure
device-revoke-password = Your master password
device-revoke-name-label = Name of the device
device-revoked = { $name } no longer has access to your vault.
device-revoked-rotate = { $name } no longer has access. Change the passwords of your most important items next.

## Settings

settings-title = Settings
settings-search = Search settings
settings-no-match = No setting matches “{ $query }”.
settings-security = Security
settings-filling = Filling
settings-appearance = Appearance
settings-server = Server
settings-data = Data
settings-lock-after = Lock after inactivity
settings-minutes =
    { $count ->
        [one] one minute
       *[other] { $count } minutes
    }
settings-then = When the time is up
settings-then-lock = Lock, quick unlock stays possible
settings-then-password = Lock, then only the master password unlocks
settings-clipboard = Clear the clipboard after
settings-seconds =
    { $count ->
        [one] one second
       *[other] { $count } seconds
    }
settings-never-save = Never ask to save on
settings-never-save-none = No sites so far.
settings-equivalent = Equivalent domains
settings-equivalent-none = No groups so far.
settings-theme = Theme
settings-theme-system = Like the system
settings-theme-nacht = Night
settings-theme-papier = Paper
settings-server-addresses = Server addresses
settings-server-fingerprint = Server fingerprint
settings-data-later = Import and export come in a later version.
settings-saved = Saved.

## Setup

setup-demo-note = Demo: this pre-release build has a built-in sample server.
setup-demo-use = Use the sample invitation
setup-kit-account = Account
setup-kit-secret = Account secret key
setup-kit-servers = Server
setup-checking = Checking…
