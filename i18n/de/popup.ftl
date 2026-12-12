# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Popup (docs/09 §6.2 und §6.4, docs/07 §4.2 und §4.3).

## Kopf und Menü

popup-menu = Menü
popup-menu-lock = Sperren
popup-menu-settings = Einstellungen
popup-menu-open-vault = Tresor öffnen
# $host – Hostname der aktuellen Seite, ausgeschrieben.
popup-seal-label = Siegel von { $host }

## Reichweite-Zeile

popup-search-placeholder = Suchen oder > Befehl
popup-search-label = Suchen, filtern oder einen Befehl eingeben
popup-chip-new = Neu
popup-chip-generator = Generator
popup-chip-codes = Codes

## Abschnitte der Liste

popup-section-here = Hier
popup-section-related = Verwandte Seiten
popup-section-recent = Zuletzt benutzt
popup-related-note = Andere Adresse als diese Seite
# $count (Zahl) – Treffer der Suche.
popup-result-count =
    { $count ->
        [one] Ein Treffer
       *[other] { $count } Treffer
    }
# $query – was du eingegeben hast.
popup-no-results = Keine Treffer für „{ $query }“.

## Tastenhinweise rechts unten

popup-hint-fill = Füllen
popup-hint-quick-view = Schnellansicht
popup-hint-password = Passwort
popup-hint-username = Benutzername
popup-hint-code = Code
popup-hint-large = Großanzeige
popup-hint-back = Zurück

## Leere Seite und Füllen

popup-empty = Für diese Seite ist nichts gespeichert.
popup-empty-action = Login anlegen
popup-copied = Kopiert. In 30 Sekunden wieder weg.
popup-wrong-site = Diese Seite ist nicht die, für die der Eintrag gespeichert wurde.
# $saved – Hostname aus dem Eintrag; $current – Hostname der offenen Seite.
popup-wrong-site-detail = Gespeichert für { $saved }, geöffnet ist { $current }.
popup-fill-anyway = Trotzdem füllen
# $frameHost – Host des eingebetteten Formulars; $pageHost – Host der Seite.
popup-frame-confirm = Das Formular gehört zu { $frameHost }, nicht zu { $pageHost }. Willst du trotzdem füllen?

## Speichern und Aktualisieren

popup-save-question = Speichern?
# $name – Name des Eintrags.
popup-update-question = Passwort für { $name } aktualisieren?
popup-save = Speichern
popup-update = Aktualisieren
popup-not-now = Nicht jetzt
popup-never-for-site = Nie für diese Seite
popup-save-manual = Aktuelle Anmeldung speichern
popup-page-save-hint = In { -brand-name } speichern?

## Platzhalter der Vorabversion, bis E-00 das echte Popup bringt.

popup-skeleton-note = Vorabversion ohne Funktion. Noch wird nichts gespeichert oder geschützt.
