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

## List sections

popup-section-here = Here
popup-section-related = Related sites
popup-section-recent = Recently used
popup-related-note = Different address from this page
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

## Saving and updating

popup-save-question = Save?
# $name – name of the item.
popup-update-question = Update password for { $name }?
popup-save = Save
popup-update = Update
popup-not-now = Not now
popup-never-for-site = Never for this site
popup-save-manual = Save this login
popup-page-save-hint = Save in { -brand-name }?

## Placeholder of the pre-release build, until E-00 brings the real popup.

popup-skeleton-note = This is a pre-release build. Nothing is stored or protected yet.
