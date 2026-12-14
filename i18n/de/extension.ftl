# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# Texte der Extension-Schale (Arbeitspaket E-00): Popup, Sperrbildschirm,
# Tresor, Zustand, Geräte, Einstellungen und Ergänzungen der Einrichtung.

## Allgemein

common-back = Zurück
common-error = Das hat nicht geklappt. Versuche es noch einmal.
common-not-yet = Das kann diese Vorabversion noch nicht.
common-loading = Wird geladen …

## Popup

popup-no-page = Dieser Tab ist keine Website.
popup-fill-not-yet = Ausfüllen kann diese Vorabversion noch nicht. Du kannst stattdessen kopieren.
popup-copied-uncleared = Kopiert. Diese Vorabversion leert die Zwischenablage noch nicht.
popup-setup-needed = Dieses Gerät ist noch nicht eingerichtet.
popup-setup-action = Einrichten
popup-menu-open-panel = In der Seitenleiste öffnen

## Sperrbildschirm

lock-pin-unlock = Mit PIN entsperren
lock-pin-wrong =
    { $remaining ->
        [one] Das passt nicht. Noch ein Versuch, danach geht nur noch dein Master-Passwort.
       *[other] Das passt nicht. Noch { $remaining } Versuche.
    }

## Tresor

vault-title = Tresor
vault-view-all = Alle
vault-view-favorites = Favoriten
vault-view-codes = Codes
vault-view-cards = Karten
vault-view-notes = Notizen
vault-view-trash = Papierkorb
vault-views = Ansichten
vault-sort = Sortieren nach
vault-sort-name = Name
vault-sort-last-used = Zuletzt benutzt
vault-sort-modified = Zuletzt geändert
vault-list-label =
    { $count ->
        [one] Ein Eintrag
       *[other] { $count } Einträge
    }
vault-empty = Hier ist noch nichts.
vault-select = Wähle einen Eintrag aus, um ihn hier zu sehen.
vault-section-addresses = Adressen
vault-section-access = Zugang
vault-section-code = Code
vault-section-passkeys = Passkeys
vault-section-fields = Weitere Felder
vault-section-notes = Notizen
vault-section-attachments = Anhänge
vault-section-history = Verlauf
vault-history-entry = Fassung { $revision }, { $date }
vault-conflict = Dieser Eintrag wurde auf zwei Geräten geändert. Beide Fassungen bleiben erhalten.
vault-favorite-add = Zu den Favoriten
vault-favorite-remove = Aus den Favoriten nehmen
vault-trashed = Im Papierkorb seit { $date }.
vault-menu-items = Einträge
vault-menu-health = Zustand
vault-menu-devices = Geräte
vault-menu-settings = Einstellungen
vault-menu-open-tab = Im Tab öffnen

## Zustand

health-title = Zustand
health-score = { $score } von 100 Punkten
health-checked =
    { $count ->
        [one] Ein Eintrag geprüft.
       *[other] { $count } Einträge geprüft.
    }
health-weak = Schwach
health-reused = Wiederverwendet
health-old = Alt
health-no-second-factor = Ohne zweiten Faktor
health-weak-action = Ändere diese Passwörter zuerst. Neue erzeugt der Generator.
health-reused-action = Gib jedem Eintrag ein eigenes Passwort, die wichtigsten zuerst.
health-old-action = Diese Passwörter wurden lange nicht geändert.
health-no-second-factor-action = Schalte einen Code oder einen Passkey ein, wo die Seite es anbietet.
health-none = Nichts gefunden.
health-more =
    { $count ->
        [one] und ein weiterer
       *[other] und { $count } weitere
    }

## Geräte

devices-title = Geräte
devices-this = Dieses Gerät
devices-last-seen = Zuletzt gesehen am { $date }
devices-not-seen = Noch nicht gesehen
devices-revoked = Widerrufen
devices-platform-chromium = Chromium-Browser
devices-platform-firefox = Firefox-Browser
devices-platform-cli = Kommandozeile
devices-platform-android = Android
device-revoke-question = War das Gerät entsperrt, als du es verloren hast?
device-revoke-was-no = Nein, es war gesperrt
device-revoke-was-yes = Ja
device-revoke-was-unsure = Ich weiß es nicht
device-revoke-password = Dein Master-Passwort
device-revoke-name-label = Name des Geräts
device-revoked = { $name } hat keinen Zugriff mehr auf deinen Tresor.
device-revoked-rotate = { $name } hat keinen Zugriff mehr. Ändere als Nächstes die Passwörter deiner wichtigsten Einträge.

## Einstellungen

settings-title = Einstellungen
settings-search = Einstellungen durchsuchen
settings-no-match = Keine Einstellung passt zu „{ $query }“.
settings-security = Sicherheit
settings-filling = Ausfüllen
settings-appearance = Darstellung
settings-server = Server
settings-data = Daten
settings-lock-after = Sperren nach Inaktivität
settings-minutes =
    { $count ->
        [one] einer Minute
       *[other] { $count } Minuten
    }
settings-then = Wenn die Zeit um ist
settings-then-lock = Sperren, schnelles Entsperren bleibt möglich
settings-then-password = Sperren, danach entsperrt nur das Master-Passwort
settings-clipboard = Zwischenablage leeren nach
settings-seconds =
    { $count ->
        [one] einer Sekunde
       *[other] { $count } Sekunden
    }
settings-never-save = Nie zum Speichern fragen auf
settings-never-save-none = Bisher keine Seiten.
settings-equivalent = Gleichwertige Domains
settings-equivalent-none = Bisher keine Gruppen.
settings-theme = Thema
settings-theme-system = Wie das System
settings-theme-nacht = Nacht
settings-theme-papier = Papier
settings-server-addresses = Server-Adressen
settings-server-fingerprint = Fingerabdruck des Servers
settings-data-later = Import und Export kommen in einer späteren Version.
settings-saved = Gespeichert.

## Einrichtung

setup-demo-note = Demo: Diese Vorabversion hat einen eingebauten Beispiel-Server.
setup-demo-use = Beispiel-Einladung einsetzen
setup-kit-account = Konto
setup-kit-secret = Geheimer Schlüssel des Kontos
setup-kit-servers = Server
setup-checking = Wird geprüft …
