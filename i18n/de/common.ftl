# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Shared terms. The product name is never translated.

-brand-name = PassReach

## Gemeinsame Bausteine

common-cancel = Abbrechen
dialog-close = Schließen

## Felder: Benutzername, Passwort, Großanzeige

field-username = Benutzername
field-password = Passwort
field-show = Zeigen
field-hide = Verdecken
field-copy = Kopieren
field-copied = Kopiert
field-large = Großanzeige
field-hidden = verdeckt
field-char-space = Leerzeichen
# $length (Zahl) – Anzahl der Zeichen.
field-large-label = Großanzeige: { $length } Zeichen in Vierergruppen
# $position (Zahl) – Stelle des Zeichens, ab 1.
field-large-position = Zeichen { $position }:

## Tastennamen in den Tastenhinweisen

key-enter = Eingabe
key-shift = Umschalt
key-alt = Alt
key-esc = Esc
key-ctrl = Strg
key-cmd = Befehlstaste

## Code (TOTP) mit Docht

totp-label = Code
totp-copy = Code kopieren
# $seconds (Zahl) – Restzeit des Codes.
totp-remaining = noch { $seconds } s

## Extension-Schale (E-00)

common-error = Das hat nicht geklappt. Versuche es noch einmal.
common-not-yet = Das kann diese Vorabversion noch nicht.
common-loading = Wird geladen …

## CLI: passreach type (tippt in das Fenster mit dem Fokus)

cli-type-usage = Aufruf: passreach type <Eintrag> [--field FELD] [--enter] [--no-tab] [--delay SEKUNDEN] [--yes] [--dry-run]
# $label (Text) – das mit --field verlangte Feld.
cli-type-no-field = Der Eintrag hat kein Feld „{ $label }“ mit einem Wert.
cli-type-nothing = Der Eintrag hat weder Benutzernamen noch Passwort; wähle ein Feld mit --field.
# $label (Text) – Feldname.
cli-type-control = „{ $label }“ enthält einen Zeilenumbruch oder Tab und kann nicht sicher getippt werden. Nimm stattdessen passreach copy.
# $count (Zahl) – Anzahl der Zeichen, nie der Wert selbst.
cli-type-chars =
    { $count ->
        [one] 1 Zeichen
       *[other] { $count } Zeichen
    }
cli-type-no-tool = Kein Tipp-Werkzeug gefunden. Unter macOS ist osascript eingebaut; unter Linux installiere xdotool (X11) oder wtype (Wayland).
# $tool (Text) – osascript, xdotool oder wtype.
cli-type-failed = Das Tippen mit { $tool } hat nicht geklappt. Danach wurde nichts mehr getippt.
cli-type-macos-permission = macOS hat die Tastenanschläge nicht erlaubt. Erlaube deine Terminal-App unter Systemeinstellungen › Datenschutz & Sicherheit › Bedienungshilfen und versuche es noch einmal.
# $max (Zahl) – größte Wartezeit in Sekunden.
cli-type-bad-delay = --delay nimmt ganze Sekunden von 0 bis { $max }.
# $name (Text) – Name des Eintrags; $steps (Text) – was getippt wird, ohne Werte; $seconds (Zahl) – Countdown.
cli-type-confirm = { $steps } von „{ $name }“ in { $seconds } Sekunden in das Fenster mit dem Fokus tippen? Wechsle nach dem Bestätigen in dieses Fenster.
# $name (Text) – Name des Eintrags; $steps (Text) – was getippt würde, ohne Werte.
cli-type-dry-run = Würde { $steps } von „{ $name }“ tippen.
cli-type-cancelled = Abgebrochen. Es wurde nichts getippt.
# $seconds (Zahl) – Sekunden bis zum Tippen.
cli-type-countdown = Tippe in { $seconds } s, wechsle jetzt in das Zielfenster
cli-type-done = Getippt.
