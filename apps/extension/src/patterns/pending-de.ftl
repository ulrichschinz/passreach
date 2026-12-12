# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
#
# PATTERN BOOK ONLY. Messages the D-01 components need that i18n/ does not
# have yet, proposed to I-01 for i18n/de/*.ftl. The pattern book loads this
# file after the real sources; once I-01 has added an ID, the duplicate is
# reported as a load error by tests/patterns.spec.ts and the entry here must
# be deleted (ADR 0446). The product UI never loads this file.

common-cancel = Abbrechen
dialog-close = Schließen

device-revoke-title = Gerät widerrufen
device-revoke-body = Das Gerät verliert sofort den Zugang zu deinem Tresor. Tipp seinen Namen ein, um zu bestätigen.
# $name – Name des Geräts, wie er in der Geräteliste steht.
device-revoke-name = Name des Geräts: { $name }
device-revoke-confirm = Widerrufen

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

key-enter = Eingabe
key-shift = Umschalt
key-alt = Alt
key-esc = Esc
key-ctrl = Strg
key-cmd = Befehlstaste

lock-empty = Gib zuerst dein Master-Passwort ein.

popup-mode-tag = Tag
popup-mode-command = Befehl
popup-host-page = Diese Seite
popup-host-saved = Gespeichert für
popup-keys = Tastenkürzel
# $name – Name des Eintrags.
popup-filled = { $name } wird gefüllt.
popup-select-first = Wähle zuerst einen Eintrag aus.
popup-no-code = Für diesen Eintrag gibt es keinen Code.
popup-hint-check = Prüfen
popup-hint-run = Ausführen
popup-fill = Füllen
popup-fill-remember = Füllen und für diese Seite merken
popup-confirm-related-title = Auf einer verwandten Seite füllen?
popup-confirm-related-body = Der Eintrag gehört zu einer anderen Adresse derselben Domain. Prüf den markierten Teil.
popup-confirm-unrelated-body = Füll nur, wenn du sicher bist, dass beide Adressen zum selben Dienst gehören. Sonst landet dein Passwort bei einer fremden Seite.
# $name – Name des Eintrags; $host – Hostname der offenen Seite.
popup-filled-remembered = { $name } wird gefüllt. { $host } gehört jetzt zum Eintrag.
# $saved – Hostname, für den der Eintrag gespeichert ist; bei IDN lesbare Form und A-Label in Klammern.
popup-copied-other-site = Kopiert. In 30 Sekunden wieder weg. Der Eintrag gehört zu { $saved }, nicht zu dieser Seite.
# $host – Hostname der offenen Seite.
popup-never-confirmed = Für { $host } wird nicht mehr nach dem Speichern gefragt.
popup-saved = Eintrag gespeichert.
popup-updated = Passwort aktualisiert.

status-untrusted-short = Server nicht vertrauenswürdig

totp-label = Code
totp-copy = Code kopieren
# $seconds (Zahl) – Restzeit des Codes.
totp-remaining = noch { $seconds } s
