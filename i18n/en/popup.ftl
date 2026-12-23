# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Popup (docs/09 §6.2 and §6.4, docs/07 §4.2 and §4.3).

## Header and menu

popup-menu = Menu
popup-menu-lock = Lock
popup-menu-settings = Settings
popup-menu-open-vault = Open vault
# $host – host name of the current page, written out.
popup-seal-label = Seal for { $host }

## Reach line

popup-search-placeholder = Search or > command
popup-search-label = Search, filter or enter a command
popup-chip-new = New
popup-chip-generator = Generator
popup-chip-codes = Codes
popup-mode-tag = Tag
popup-mode-command = Command
popup-keys = Keyboard shortcuts

## List sections

popup-section-here = Here
popup-section-related = Related sites
popup-section-recent = Recently used
popup-related-note = Different address from this page
popup-host-page = This page
popup-host-saved = Saved for
# $count (number) – search results.
popup-result-count =
    { $count ->
        [one] One result
       *[other] { $count } results
    }
# $query – what you typed.
popup-no-results = No results for “{ $query }”.

## Key hints at the bottom right

popup-hint-fill = Fill
popup-hint-quick-view = Quick view
popup-hint-password = Password
popup-hint-username = Username
popup-hint-code = Code
popup-hint-large = Large type
popup-hint-back = Back
popup-hint-check = Review
popup-hint-run = Run

## Empty page and filling

popup-empty = Nothing is saved for this site.
popup-empty-action = Create login
popup-copied = Copied. Cleared from the clipboard in 30 seconds.
popup-wrong-site = This site is not the one the item was saved for.
# $saved – host name from the item; $current – host name of the open page.
popup-wrong-site-detail = Saved for { $saved }, but this page is { $current }.
popup-fill-anyway = Fill anyway
# $frameHost – host of the embedded form; $pageHost – host of the page.
popup-frame-confirm = The form belongs to { $frameHost }, not to { $pageHost }. Do you want to fill it anyway?
popup-select-first = Select an item first.
popup-no-code = This item has no code.
popup-fill = Fill
popup-fill-remember = Fill and remember for this site
# $name – name of the item.
popup-filled = Filling { $name }.
# $name – name of the item; $host – host name of the open page.
popup-filled-remembered = Filling { $name }. { $host } is now part of the item.
popup-confirm-related-title = Fill on a related site?
popup-confirm-related-body = The item belongs to another address on the same domain. Check the marked part.
popup-confirm-unrelated-body = Fill only if you are sure both addresses belong to the same service. Otherwise your password goes to someone else's site.
# $saved – host name the item is saved for; for IDN hosts the readable form with the A-label in parentheses.
popup-copied-other-site = Copied. Cleared from the clipboard in 30 seconds. The item belongs to { $saved }, not to this page.

## Saving and updating

popup-save-question = Save?
# The site a login was submitted on; its save is for this site only.
popup-save-site = Entered on
# Above it when the open page belongs to another site.
popup-save-elsewhere = You entered this login on a different site from the one open now. It is saved only for the site where you entered it.
# $count (number) – more logins that wait for an answer.
popup-save-more = { $count ->
    [one] One more login is waiting for your answer.
   *[other] { $count } more logins are waiting for your answer.
}
# $name – name of the item.
popup-update-question = Update password for { $name }?
popup-save = Save
popup-update = Update
popup-not-now = Not now
popup-never-for-site = Never for this site
popup-save-manual = Save this login
popup-page-save-hint = Save in { -brand-name }?
popup-saved = Item saved.
popup-updated = Password updated.
# $host – host name of the open page.
popup-never-confirmed = You will not be asked to save for { $host } again until the browser restarts.

## Placeholder of the pre-release build, until E-00 brings the real popup.

popup-skeleton-note = This is a pre-release build. Nothing is stored or protected yet.

## Extension shell (E-00)

popup-no-page = This tab is not a website.
popup-fill-not-yet = This pre-release build cannot fill yet. You can copy instead.
popup-fill-action = Fill in
popup-fill-no-form = No login field found on this page. Nothing was filled.
popup-fill-refused = Not filled: this page does not safely match the item, or it is not encrypted (http).
# The form submits to another site, or the document has no origin of its own (sandbox).
popup-fill-blocked = Not filled: this form does not safely send your data to the site you opened.
# The form deletes or closes something (delete account); it is filled only from one of its own fields.
popup-fill-destructive = Not filled: this form deletes or ends something. Click its password field first if you want to fill it.
# The tab now shows another page than the one the question was about.
popup-page-changed = The tab now shows a different page. Nothing was done. Check the list and choose again.
# Before filling on a page without encryption (http).
popup-insecure-title = This page is not encrypted.
popup-insecure-body = Anyone on the same network can read what you enter here. Fill your password only if you accept that.
# A form with a field for a new password that may also be a login.
popup-newform-title = Is this a login?
popup-newform-body = This form may be asking for a new password, for example for a new account. Fill your saved password only if you want to log in here.
popup-newform-fill = Fill as login
# The password about to be saved already belongs to another site.
popup-reuse-title = This password belongs to another site.
popup-reuse-body = You entered it on a page that does not belong to these items. The page may be a copy. Save only if you trust it.
popup-reuse-item = Saved in { $name } for
popup-no-address = This login has no saved address, so { -brand-name } cannot fill it on any page.
popup-copied-uncleared = Copied. Clearing the clipboard is turned off in the settings.
# $seconds – seconds until the clipboard is cleared.
popup-copied-clears = Copied. Cleared from the clipboard in { $seconds } seconds.
popup-totp-scan = Set up code from this page
popup-totp-scan-none = No QR code for a one-time code was found on the visible part of the page.
popup-totp-scan-unsupported = This browser cannot read QR codes. Paste the setup key into the item in the vault instead.
popup-totp-added = One-time code saved. Enter the current code on the page to finish the setup.
popup-open-item = Open in vault
popup-edit-item = Edit
popup-hint-open = Open
popup-hint-edit = Edit
# $pulled – records received; $pushed – changes sent.
popup-synced = Synced: { $pulled } received, { $pushed } sent.
# $count – new conflicts after the sync.
popup-synced-conflicts = { $count ->
    [one] Synced. One item has a conflict; open the vault to resolve it.
   *[other] Synced. { $count } items have a conflict; open the vault to resolve them.
}
popup-setup-needed = This device is not set up yet.
popup-setup-action = Set up
popup-menu-open-panel = Open in side panel
vault-title = Vault
vault-view-all = All
vault-view-favorites = Favorites
vault-view-cards = Cards
vault-view-notes = Notes
vault-view-trash = Trash
vault-sort = Sort by
vault-sort-name = Name
vault-sort-last-used = Last used
vault-sort-modified = Last modified
vault-select = Select an item to see it here.
vault-section-addresses = Addresses
vault-section-access = Sign-in
vault-section-passkeys = Passkeys
vault-section-fields = More fields
vault-section-notes = Notes
vault-section-attachments = Attachments
vault-attachment = { $name } ({ $size })
    .add = Attach file
    .added = “{ $name }” attached, encrypted.
    .busy = Encrypting and uploading…
    .download = Download
    .remove = Remove
    .removed = “{ $name }” removed.
    .too-large = The file is larger than { $limit } MiB. Attach it with the CLI (passreach attach add), which takes up to 100 MiB.
vault-section-history = History
vault-history-entry = Version { $revision }, { $date }
    .current = Current
    .restore = Restore
    .restored = Version { $revision } restored.
    .by = by { $device }
    .unknown-device = unknown device
vault-history-change = Changed
    .created = created
    .name = name
    .notes = notes
    .uris = addresses
    .tags = tags
    .favorite = favourite
    .reprompt = ask again
    .archived = archive
    .trashed = trash
    .attachments = attachments
    .passkeys = passkeys
vault-conflict = This item was changed in two places. Choose which value stays.
vault-conflict-title = Conflicts
# An item whose newest version cannot be read (list row).
item-damaged = Damaged
# $device – the device that wrote the unreadable version.
item-damaged-by = Damaged (by { $device }). The last readable version is shown.
# No version of the item can be read. $device – the device that wrote it.
item-unreadable = Damaged (by { $device }). This device cannot read any version of this item.
# $count (number) – items with open conflicts.
vault-conflict-items = { $count ->
    [one] Changed in two places, please check:
   *[other] { $count } items changed in two places, please check:
}
vault-conflict-saved = Saved. Another change arrived meanwhile and stays; your differing values are kept as conflicts in the item.
# Follows "Saved." or vault-conflict-saved.
vault-conflict-kept = Something you removed was changed elsewhere meanwhile and is still in the item. Please check it.
vault-conflict-resolved = Conflict resolved.
vault-conflict-changed = Nothing was changed: the item has a newer value by now. Please choose again.
# $what – the value's name, such as "Password".
vault-conflict-keep = Keep current value
    .label = { $what }: keep current value
vault-conflict-use = Use other value
    .label = { $what }: use other value
# $device – the device that wrote the other value; $date – when.
vault-conflict-value = Value
    .now = In the item now
    .other = Other value, { $device }, { $date }
    .deleted = deleted
    .empty = empty
    .unknown = This version cannot show the value.
    .yes = yes
    .no = no
vault-conflict-part = Part
    .label = Label
    .kind = Field type
    .sensitive = hidden
    .section = Section
    .unknown = Unknown data
    .deleted-field = Deleted field
vault-favorite-add = Add to favorites
vault-favorite-remove = Remove from favorites
vault-trashed = In the trash since { $date }.
vault-menu-open-tab = Open in a tab
health-title = Health
health-score = Score { $score } out of 100
health-checked =
    { $count ->
        [one] One item checked.
       *[other] { $count } items checked.
    }
health-weak = Weak
    .advice = Weak passwords are easy to guess.
    .next = Change next
health-reused = Reused
    .advice = A reused password opens several accounts.
    .next = Change next
health-old = Old
    .advice = Old passwords were exposed to leaks for longer.
    .next = Change next
health-no-second-factor = Without a second factor
    .advice = A second factor protects you even if the password is known.
    .next = Look at next
health-totp-offered = Codes available
    .advice = These sites offer one-time codes, but no code is stored here.
    .next = Set up a code
health-no-url = Without address
    .advice = Without an address, autofill cannot offer these logins.
    .next = Add an address
health-offline = Checked on this device. Nothing was sent.
health-refresh = Check again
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
devices-title = Devices
devices-this = This device
devices-last-seen = Last seen { $date }
devices-revoked = Revoked
devices-platform-chromium = Chromium browser
devices-platform-firefox = Firefox browser
devices-platform-cli = Command line
devices-platform-android = Android
settings-title = Settings
settings-search = Search settings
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
settings-save-offer = Offer to save new logins
settings-save-offer-comfort = Yes: notice logins on all sites (needs access to all sites)
settings-save-offer-strict = Only after a fill by { -brand-name }
settings-save-offer-denied = Without access to all sites { -brand-name } cannot notice new logins.
settings-none = None so far.
settings-until-restart = { -brand-name } keeps this list only until the browser restarts.
settings-equivalent = Equivalent domains
settings-theme = Theme
settings-theme-system = Like the system
settings-theme-nacht = Night
settings-theme-papier = Paper
settings-account = Account
settings-account-id = Account ID
settings-device-id = This device's ID
settings-language = Language
settings-language-system = Like the browser
settings-server-addresses = Server addresses
settings-server-fingerprint = Server fingerprint
settings-data-later = Import and export come in a later version.
settings-saved = Saved.
demo-title = Demo data
demo-note = This pre-release build runs on built-in sample data. Nothing you enter is kept.
demo-scenario-locked = the sample vault, locked
demo-scenario-unlocked = the sample vault, unlocked
demo-scenario-no-account = no account
demo-server = The sample server
demo-server-ok = answers as expected
demo-server-untrusted = sends a changed history
demo-server-other = has another fingerprint
demo-connection = Connection
popup-save-unlock = Unlock to save the login.
popup-already-saved = This login is already saved.
popup-no-field = No field
    .username = This item has no username.
    .password = This item has no password.
vault-edit = Edit
    .new-login = New login
    .new-item = New item
    .type = Type
    .name = Name
    .name-missing = Give the item a name.
    .no-address = Without an address, { -brand-name } cannot offer or fill this login on any page.
    .address = Address
    .add-address = Add address
    .remove = Remove
    .add-field = Add field
    .keep = Unchanged if left empty
    .kind-text = Text
    .kind-secret = Secret
    .kind-url = Address
    .kind-email = Email
    .kind-totp = One-time code
    .discard-title = Discard changes?
    .discard-body = Your changes to this item will be lost.
    .discard = Discard
    .continue = Keep editing
    .match = Match
    .match-host = Same host
    .match-domain = Same domain
    .match-exact = Exact address
    .match-prefix = Starts with
    .match-regex = Pattern
    .match-never = Never fill
    .generate = Generate
    .trash = Move to trash
    .trash-title = Move this item to the trash?
    .trash-body = It stays in the trash until you delete it for good or restore it.
    .trashed = Moved to the trash.
    .restore = Restore
    .restored = Restored from the trash.
    .delete-forever = Delete for good
    .delete-title = Delete this item for good?
    .delete-body = This cannot be undone, on any of your devices.
    .deleted = Deleted for good.

transfer-title = Import and export
transfer-import = Import
transfer-kind = Format
transfer-kind-bitwarden = Bitwarden (JSON)
transfer-kind-csv = CSV
transfer-kind-passreach = { -brand-name } (encrypted, .prx)
transfer-file = File
transfer-file-password = Export password of the file, if it has one
transfer-file-password-passreach = Export password of the file
transfer-needs-password = This file is encrypted. Enter its export password.
transfer-wrong-password = The export password is wrong, or the file is damaged. Nothing was imported.
transfer-unreadable = This file does not match the chosen format. Nothing was imported.
transfer-account-key = Only your Bitwarden account can open this Bitwarden export. Export again in Bitwarden with a password of its own for the file.
transfer-too-large = The file is larger than 32 MB. Import it with the command-line program.
transfer-importing = Importing
transfer-imported = Imported
transfer-duplicates = Already in the vault, not imported again
transfer-skipped = Not imported or changed
transfer-export = Export encrypted
transfer-export-note = The file holds every item with password history, passkeys and trash. Attached files are not included.
transfer-export-master = Your master password
transfer-export-password = Export password, at least 8 characters
transfer-export-again = Export password again
transfer-export-mismatch = The two passwords differ.
transfer-exported = Export file saved.
transfer-export-items = Items in the file
transfer-left-out = Not in the file

# Generator (07 §4.4)
generator = Generator
    .password = Password
    .passphrase = Passphrase
    .length = Length
    .words = Words
    .separator = Separator
    .upper = A–Z
    .lower = a–z
    .digits = 0–9
    .symbols = Symbols
    .easy = Easy to type (no 0 O 1 l I)
    .capitalize = Capitalise words
    .number = Add a number
    .again = New value
    .use = Use
    .copy = Copy
    .bits = About { $bits } bits of entropy: { $strength }
    .weak = weak
    .fair = fair
    .strong = strong
    .very-strong = very strong
    .open = Generate
    .copied = Copied. Nothing was saved; paste it where you need it.
    .username = User name
    .username-kind = Kind
    .username-word = Random word
    .username-plus = Plus address
    .username-catchall = Catch-all domain
    .email = Your e-mail address
    .domain = Your catch-all domain
    .history = Generated this session
    .history-empty = Nothing generated yet in this session. The list is kept only until the vault locks.
    .history-locked = Unlock the vault to see what was generated in this session.
    .history-copy = Copy
    .history-use = Use
    .fill-save = Fill and save
    .saved = Filled in and saved as a new login for { $host }. If the sign-up fails, edit or delete it in the vault.
    .not-saved = Filled in, but saving failed. The password is in this session's generator history.
    .blocked = Not filled: this form would send the password to another site than { $host }.
    .no-page = Generate and save works on https pages with an unlocked vault.
    .no-form = No field for a new password found on this page.
    .save-page = Save for this site and fill

## E-05: login form in a frame of another site
popup-frame-title = Login form from another site
popup-frame-body = The login form on this page comes from { $host }. Only fill it if you expect this site to handle your login.
popup-frame-host = Form from
popup-frame-fill = Fill into { $host }
## Vault view complete (p-vault-w1): archive, bulk actions, empty states.
vault-view-archive = Archive
vault-view-passkeys = Passkeys
vault-empty-all = Your vault is empty. Create your first item with New.
vault-empty-favorites = No favorites yet. Open an item and add it to your favorites.
vault-empty-codes = No item has a code yet. Add a code field to an item to see it here.
vault-empty-passkeys = No item has a passkey yet.
vault-empty-cards = No cards yet.
vault-empty-notes = No notes yet.
vault-empty-archive = The archive is empty. Archived items stay searchable but are never offered for filling.
vault-empty-trash = The trash is empty. Items you delete stay here for 30 days.
vault-empty-tag = No item has this tag.
vault-archive-add = Archive
vault-archive-remove = Take out of the archive
vault-archived = This item is in the archive. It is not offered for filling.
vault-duplicate = Duplicate
vault-duplicated = Copy created.
vault-section-tags = Tags
vault-section-password-history = Previous passwords
vault-password-replaced = Replaced { $date }
vault-edit-tags = Tags
    .note = Separate tags with commas. Use a slash for folders, for example work/clients.
vault-trash-empty = Empty trash
    .title = Empty the trash?
    .body = { $count ->
        [one] The item in the trash is deleted for good on all your devices. This cannot be undone.
       *[other] All { $count } items in the trash are deleted for good on all your devices. This cannot be undone.
    }
    .done = { $count ->
        [one] One item deleted.
       *[other] { $count } items deleted.
    }
vault-bulk = Select
    .done = Done
    .count = { $count } selected
    .all = Select all
    .none = Select none
    .tag = Add tag
    .untag = Remove tag
    .tag-label = Tag or folder
    .apply = Apply
    .trash = Move to trash
    .trash-title = { $count ->
        [one] Move one item to the trash?
       *[other] Move { $count } items to the trash?
    }
    .trash-body = You can restore them from the trash for 30 days.
    .changed = { $count ->
        [one] One item changed.
       *[other] { $count } items changed.
    }
    .select-item = Select { $name }
vault-edit-type = Type
vault-new = New
vault-open-address = Open
    .label = Open { $address } in a new tab
vault-tags-more = All tags ({ $count })
vault-tags-less = Fewer tags
vault-edit-new = New item
vault-edit-reprompt = Before showing or filling, ask me to confirm it is me
vault-template = Item type
    .api-access = API access
    .bank-account = Bank account
    .card = Card
    .custom = Custom
    .id-document = ID document
    .identity = Identity
    .login = Login
    .note = Note
    .software-license = Software license
    .ssh-key = SSH key
    .wifi = Wi-Fi


# E-04 security log (settings)
seclog-title = Security log
seclog-empty = No events yet.
seclog-more =
    { $count ->
        [one] Show one more event
       *[other] Show { $count } more events
    }
seclog-DeviceAdded = Device added
seclog-DeviceRevoked = Device revoked
seclog-KeysRotated = Keys rotated
seclog-PasswordChanged = Master password changed
seclog-RecoveryCodeCreated = Recovery code created
seclog-EmergencyKitUsed = Signed in with the emergency kit
seclog-Exported = Vault exported
seclog-Reanchored = Server state taken over
seclog-RecoveryCodeRemoved = Recovery code removed
seclog-RecoveryCodeUsed = Signed in with the recovery code
seclog-SecretRevealed = Secret revealed
seclog-AttachmentOpened = Attachment opened
seclog-EmergencyKitShown = Emergency kit shown
# The entry's device wrote the unreadable data; this device repaired it.
seclog-AccountDataRepaired = Repaired unreadable account data from

confirm-access = Your master password, please
    .action = Confirm
    .note = This item asks again before it shows or fills anything. Your answer holds for five minutes.
    .show-code = Show code
