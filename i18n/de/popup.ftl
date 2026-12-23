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
popup-mode-tag = Tag
popup-mode-command = Befehl
popup-keys = Tastenkürzel

## Abschnitte der Liste

popup-section-here = Hier
popup-section-related = Verwandte Seiten
popup-section-recent = Zuletzt benutzt
popup-related-note = Andere Adresse als diese Seite
popup-host-page = Diese Seite
popup-host-saved = Gespeichert für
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
popup-hint-check = Prüfen
popup-hint-run = Ausführen

## Leere Seite und Füllen

popup-empty = Für diese Seite ist nichts gespeichert.
popup-empty-action = Login anlegen
popup-copied = Kopiert. In 30 Sekunden wieder weg.
popup-wrong-site = Diese Seite ist nicht die, für die der Eintrag gespeichert wurde.
# $saved – Hostname aus dem Eintrag; $current – Hostname der offenen Seite.
popup-wrong-site-detail = Gespeichert für { $saved }, geöffnet ist { $current }.
popup-fill-anyway = Trotzdem füllen
# $frameHost – Host des eingebetteten Formulars; $pageHost – Host der Seite.
popup-frame-confirm = Das Formular gehört zu { $frameHost }, nicht zu { $pageHost }. Willst du es trotzdem füllen?
popup-select-first = Wähle zuerst einen Eintrag aus.
popup-no-code = Für diesen Eintrag gibt es keinen Code.
popup-fill = Füllen
popup-fill-remember = Füllen und für diese Seite merken
# $name – Name des Eintrags.
popup-filled = { $name } wird gefüllt.
# $name – Name des Eintrags; $host – Hostname der offenen Seite.
popup-filled-remembered = { $name } wird gefüllt. { $host } gehört jetzt zum Eintrag.
popup-confirm-related-title = Auf einer verwandten Seite füllen?
popup-confirm-related-body = Der Eintrag gehört zu einer anderen Adresse derselben Domain. Prüf den markierten Teil.
popup-confirm-unrelated-body = Füll nur, wenn du sicher bist, dass beide Adressen zum selben Dienst gehören. Sonst landet dein Passwort bei einer fremden Seite.
# $saved – Hostname, für den der Eintrag gespeichert ist; bei IDN lesbare Form und A-Label in Klammern.
popup-copied-other-site = Kopiert. In 30 Sekunden wieder weg. Der Eintrag gehört zu { $saved }, nicht zu dieser Seite.

## Speichern und Aktualisieren

popup-save-question = Speichern?
# Die Seite, auf der ein Login abgeschickt wurde; gespeichert wird nur für sie.
popup-save-site = Eingegeben auf
# Darüber, wenn die offene Seite zu einer anderen Website gehört.
popup-save-elsewhere = Du hast dieses Login auf einer anderen Website eingegeben als der, die jetzt offen ist. Es wird nur für die Website gespeichert, auf der du es eingegeben hast.
# $count (number) – weitere Logins, die auf eine Antwort warten.
popup-save-more = { $count ->
    [one] Ein weiteres Login wartet auf deine Antwort.
   *[other] { $count } weitere Logins warten auf deine Antwort.
}
# $name – Name des Eintrags.
popup-update-question = Passwort für { $name } aktualisieren?
popup-save = Speichern
popup-update = Aktualisieren
popup-not-now = Nicht jetzt
popup-never-for-site = Nie für diese Seite
popup-save-manual = Dieses Login speichern
popup-page-save-hint = In { -brand-name } speichern?
popup-saved = Eintrag gespeichert.
popup-updated = Passwort aktualisiert.
# $host – Hostname der offenen Seite.
popup-never-confirmed = Für { $host } wird bis zum Neustart des Browsers nicht mehr nach dem Speichern gefragt.

## Platzhalter der Vorabversion, bis E-00 das echte Popup bringt.

popup-skeleton-note = Das ist eine Vorabversion. Noch wird nichts gespeichert oder geschützt.

## Extension-Schale (E-00)

popup-no-page = Dieser Tab ist keine Website.
popup-fill-not-yet = Ausfüllen kann diese Vorabversion noch nicht. Du kannst stattdessen kopieren.
popup-fill-action = Ausfüllen
popup-fill-no-form = Auf dieser Seite wurde kein Anmeldefeld gefunden. Nichts wurde ausgefüllt.
popup-fill-refused = Nicht ausgefüllt: Diese Seite passt nicht sicher zum Eintrag oder ist unverschlüsselt (http).
# Das Formular sendet an eine andere Website, oder das Dokument hat keine eigene Herkunft (Sandbox).
popup-fill-blocked = Nicht ausgefüllt: Dieses Formular gibt deine Daten nicht sicher an die Website weiter, die du geöffnet hast.
# Das Formular löscht oder schließt etwas (Konto löschen); es wird nur aus einem seiner Felder heraus gefüllt.
popup-fill-destructive = Nicht ausgefüllt: Dieses Formular löscht oder beendet etwas. Klick zuerst in sein Passwortfeld, wenn du es füllen willst.
# Der Tab zeigt inzwischen eine andere Seite als die, zu der gefragt wurde.
popup-page-changed = Der Tab zeigt inzwischen eine andere Seite. Es wurde nichts getan. Prüf die Liste und wähl neu.
# Vor dem Füllen auf einer Seite ohne Verschlüsselung (http).
popup-insecure-title = Diese Seite ist unverschlüsselt.
popup-insecure-body = Wer im selben Netz ist, kann mitlesen, was du hier eingibst. Füll dein Passwort nur, wenn du das in Kauf nimmst.
# Ein Formular mit einem Feld für ein neues Passwort, das auch eine Anmeldung sein kann.
popup-newform-title = Ist das eine Anmeldung?
popup-newform-body = Dieses Formular fragt vielleicht nach einem neuen Passwort, etwa für ein neues Konto. Füll dein gespeichertes Passwort nur, wenn du dich hier anmelden willst.
popup-newform-fill = Als Anmeldung füllen
# Das Passwort, das gerade gespeichert werden soll, gehört schon zu einer anderen Seite.
popup-reuse-title = Dieses Passwort gehört zu einer anderen Seite.
popup-reuse-body = Du hast es auf einer Seite eingegeben, die nicht zu diesen Einträgen gehört. Die Seite kann eine Nachahmung sein. Speichere nur, wenn du der Seite vertraust.
popup-reuse-item = Gespeichert in { $name } für
popup-no-address = Bei diesem Login ist keine Adresse gespeichert. Deshalb kann { -brand-name } es auf keiner Seite ausfüllen.
# $seconds – seconds until the clipboard is cleared.
popup-copied-clears = Kopiert. Wird in { $seconds } Sekunden aus der Zwischenablage gelöscht.
popup-totp-scan = Code von dieser Seite einrichten
popup-totp-scan-none = Auf dem sichtbaren Teil der Seite wurde kein QR-Code für einen Einmalcode gefunden.
popup-totp-scan-unsupported = Dieser Browser kann keine QR-Codes lesen. Füge den Einrichtungsschlüssel stattdessen im Tresor beim Eintrag ein.
popup-totp-added = Einmalcode gespeichert. Gib den aktuellen Code auf der Seite ein, um die Einrichtung abzuschließen.
popup-open-item = Im Tresor öffnen
popup-edit-item = Bearbeiten
popup-hint-open = Öffnen
popup-hint-edit = Bearbeiten
# $pulled – records received; $pushed – changes sent.
popup-synced = Abgeglichen: { $pulled } empfangen, { $pushed } gesendet.
# $count – new conflicts after the sync.
popup-synced-conflicts = { $count ->
    [one] Abgeglichen. Ein Eintrag hat einen Konflikt; öffne den Tresor, um ihn zu lösen.
   *[other] Abgeglichen. { $count } Einträge haben einen Konflikt; öffne den Tresor, um sie zu lösen.
}
popup-copied-uncleared = Kopiert. Das Leeren der Zwischenablage ist in den Einstellungen ausgeschaltet.
popup-setup-needed = Dieses Gerät ist noch nicht eingerichtet.
popup-setup-action = Einrichten
popup-menu-open-panel = In der Seitenleiste öffnen
vault-title = Tresor
vault-view-all = Alle
vault-view-favorites = Favoriten
vault-view-cards = Karten
vault-view-notes = Notizen
vault-view-trash = Papierkorb
vault-sort = Sortieren nach
vault-sort-name = Name
vault-sort-last-used = Zuletzt benutzt
vault-sort-modified = Zuletzt geändert
vault-select = Wähle einen Eintrag aus, um ihn hier zu sehen.
vault-section-addresses = Adressen
vault-section-access = Zugang
vault-section-passkeys = Passkeys
vault-section-fields = Weitere Felder
vault-section-notes = Notizen
vault-section-attachments = Anhänge
vault-attachment = { $name } ({ $size })
    .add = Datei anhängen
    .added = „{ $name }“ verschlüsselt angehängt.
    .busy = Wird verschlüsselt und hochgeladen …
    .download = Herunterladen
    .remove = Entfernen
    .removed = „{ $name }“ entfernt.
    .too-large = Die Datei ist größer als { $limit } MiB. Hänge sie mit der CLI an (passreach attach add), die bis 100 MiB annimmt.
vault-section-history = Verlauf
vault-history-entry = Fassung { $revision }, { $date }
    .current = Aktuell
    .restore = Wiederherstellen
    .restored = Fassung { $revision } wiederhergestellt.
    .by = von { $device }
    .unknown-device = unbekanntes Gerät
vault-history-change = Geändert
    .created = angelegt
    .name = Name
    .notes = Notizen
    .uris = Adressen
    .tags = Tags
    .favorite = Favorit
    .reprompt = erneut fragen
    .archived = Archiv
    .trashed = Papierkorb
    .attachments = Anhänge
    .passkeys = Passkeys
vault-conflict = Dieser Eintrag wurde an zwei Stellen geändert. Wähle, welcher Wert bleibt.
vault-conflict-title = Konflikte
# An item whose newest version cannot be read (list row).
item-damaged = Beschädigt
# $device – the device that wrote the unreadable version.
item-damaged-by = Beschädigt (von { $device }). Gezeigt wird die letzte lesbare Fassung.
# No version of the item can be read. $device – the device that wrote it.
item-unreadable = Beschädigt (von { $device }). Dieses Gerät kann keine Fassung dieses Eintrags lesen.
# $count (number) – items with open conflicts.
vault-conflict-items = { $count ->
    [one] An zwei Stellen geändert, bitte prüfen:
   *[other] { $count } Einträge an zwei Stellen geändert, bitte prüfen:
}
vault-conflict-saved = Gespeichert. Inzwischen kam eine andere Änderung an und bleibt; deine abweichenden Werte stehen als Konflikt im Eintrag.
# Follows "Saved." or vault-conflict-saved.
vault-conflict-kept = Etwas, das du entfernt hast, wurde inzwischen anderswo geändert und steht noch im Eintrag. Bitte prüfen.
vault-conflict-resolved = Konflikt gelöst.
vault-conflict-changed = Nichts geändert: Der Eintrag hat inzwischen einen neueren Wert. Bitte wähle noch einmal.
# $what – the value's name, such as "Password".
vault-conflict-keep = Jetzigen Wert behalten
    .label = { $what }: jetzigen Wert behalten
vault-conflict-use = Anderen Wert nehmen
    .label = { $what }: anderen Wert nehmen
# $device – the device that wrote the other value; $date – when.
vault-conflict-value = Wert
    .now = Jetzt im Eintrag
    .other = Anderer Wert, { $device }, { $date }
    .deleted = gelöscht
    .empty = leer
    .unknown = Diese Version kann den Wert nicht anzeigen.
    .yes = ja
    .no = nein
vault-conflict-part = Teil
    .label = Bezeichnung
    .kind = Feldart
    .sensitive = verborgen
    .section = Abschnitt
    .unknown = Unbekannte Angabe
    .deleted-field = Gelöschtes Feld
vault-favorite-add = Zu den Favoriten
vault-favorite-remove = Aus den Favoriten nehmen
vault-trashed = Im Papierkorb seit { $date }.
vault-menu-open-tab = Im Tab öffnen
health-title = Zustand
health-score = { $score } von 100 Punkten
health-checked =
    { $count ->
        [one] Ein Eintrag geprüft.
       *[other] { $count } Einträge geprüft.
    }
health-weak = Schwach
    .advice = Schwache Passwörter lassen sich leicht erraten.
    .next = Nächsten ändern
health-reused = Wiederverwendet
    .advice = Ein wiederverwendetes Passwort öffnet mehrere Konten.
    .next = Nächsten ändern
health-old = Alt
    .advice = Alte Passwörter waren länger Lecks ausgesetzt.
    .next = Nächsten ändern
health-no-second-factor = Ohne zweiten Faktor
    .advice = Ein zweiter Faktor schützt auch bei bekanntem Passwort.
    .next = Nächsten ansehen
health-totp-offered = Codes möglich
    .advice = Diese Seiten bieten Einmalcodes an, hier ist aber kein Code gespeichert.
    .next = Code einrichten
health-no-url = Ohne Adresse
    .advice = Ohne Adresse kann das Ausfüllen diese Logins nicht anbieten.
    .next = Adresse ergänzen
health-offline = Auf diesem Gerät geprüft. Nichts wurde gesendet.
health-refresh = Erneut prüfen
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
devices-title = Geräte
devices-this = Dieses Gerät
devices-last-seen = Zuletzt gesehen am { $date }
devices-revoked = Widerrufen
devices-platform-chromium = Chromium-Browser
devices-platform-firefox = Firefox-Browser
devices-platform-cli = Kommandozeile
devices-platform-android = Android
settings-title = Einstellungen
settings-search = Einstellungen durchsuchen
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
settings-save-offer = Neue Logins zum Speichern anbieten
settings-save-offer-comfort = Ja: Anmeldungen auf allen Websites bemerken (braucht Zugriff auf alle Websites)
settings-save-offer-strict = Nur nach einem Ausfüllen durch { -brand-name }
settings-save-offer-denied = Ohne Zugriff auf alle Websites kann { -brand-name } neue Logins nicht bemerken.
settings-none = Bisher keine.
settings-until-restart = { -brand-name } behält diese Liste nur bis zum Neustart des Browsers.
settings-equivalent = Gleichwertige Domains
settings-theme = Thema
settings-theme-system = Wie das System
settings-theme-nacht = Nacht
settings-theme-papier = Papier
settings-account = Konto
settings-account-id = Konto-ID
settings-device-id = ID dieses Geräts
settings-language = Sprache
settings-language-system = Wie im Browser
settings-server-addresses = Server-Adressen
settings-server-fingerprint = Fingerabdruck des Servers
settings-data-later = Import und Export kommen in einer späteren Version.
settings-saved = Gespeichert.
demo-title = Demodaten
demo-note = Diese Vorabversion läuft auf eingebauten Beispieldaten. Nichts, was du eingibst, bleibt erhalten.
demo-scenario-locked = dem Tresor mit Beispieldaten, gesperrt
demo-scenario-unlocked = dem Tresor mit Beispieldaten, entsperrt
demo-scenario-no-account = keinem Konto
demo-server = Der Beispiel-Server
demo-server-ok = antwortet wie erwartet
demo-server-untrusted = schickt einen veränderten Verlauf
demo-server-other = hat einen anderen Fingerabdruck
demo-connection = Verbindung
popup-save-unlock = Entsperre, um das Login zu speichern.
popup-already-saved = Dieses Login ist schon gespeichert.
popup-no-field = Kein Feld
    .username = Dieser Eintrag hat keinen Benutzernamen.
    .password = Dieser Eintrag hat kein Passwort.
vault-edit = Bearbeiten
    .new-login = Neues Login
    .new-item = Neuer Eintrag
    .type = Typ
    .name = Name
    .name-missing = Gib dem Eintrag einen Namen.
    .no-address = Ohne Adresse kann { -brand-name } dieses Login auf keiner Seite anbieten oder ausfüllen.
    .address = Adresse
    .add-address = Adresse hinzufügen
    .remove = Entfernen
    .add-field = Feld hinzufügen
    .keep = Bleibt unverändert, wenn leer
    .kind-text = Text
    .kind-secret = Geheim
    .kind-url = Adresse
    .kind-email = E-Mail
    .kind-totp = Einmal-Code
    .discard-title = Änderungen verwerfen?
    .discard-body = Deine Änderungen an diesem Eintrag gehen verloren.
    .discard = Verwerfen
    .continue = Weiter bearbeiten
    .match = Abgleich
    .match-host = Gleicher Host
    .match-domain = Gleiche Domain
    .match-exact = Genaue Adresse
    .match-prefix = Beginnt mit
    .match-regex = Muster
    .match-never = Nie ausfüllen
    .generate = Erzeugen
    .trash = In den Papierkorb
    .trash-title = Diesen Eintrag in den Papierkorb legen?
    .trash-body = Er bleibt im Papierkorb, bis du ihn endgültig löschst oder wiederherstellst.
    .trashed = In den Papierkorb gelegt.
    .restore = Wiederherstellen
    .restored = Aus dem Papierkorb wiederhergestellt.
    .delete-forever = Endgültig löschen
    .delete-title = Diesen Eintrag endgültig löschen?
    .delete-body = Das lässt sich nicht rückgängig machen, auf keinem deiner Geräte.
    .deleted = Endgültig gelöscht.

transfer-title = Import und Export
transfer-import = Importieren
transfer-kind = Format
transfer-kind-bitwarden = Bitwarden (JSON)
transfer-kind-csv = CSV
transfer-kind-passreach = { -brand-name } (verschlüsselt, .prx)
transfer-file = Datei
transfer-file-password = Exportpasswort der Datei, falls sie eins hat
transfer-file-password-passreach = Exportpasswort der Datei
transfer-needs-password = Diese Datei ist verschlüsselt. Gib ihr Exportpasswort ein.
transfer-wrong-password = Das Exportpasswort ist falsch, oder die Datei ist beschädigt. Es wurde nichts importiert.
transfer-unreadable = Diese Datei passt nicht zum gewählten Format. Es wurde nichts importiert.
transfer-account-key = Diesen Bitwarden-Export kann nur dein Bitwarden-Konto öffnen. Exportiere in Bitwarden noch einmal mit einem eigenen Passwort für die Datei.
transfer-too-large = Die Datei ist größer als 32 MB. Importiere sie mit dem Kommandozeilenprogramm.
transfer-importing = Wird importiert
transfer-imported = Importiert
transfer-duplicates = Schon im Tresor, nicht noch einmal importiert
transfer-skipped = Nicht übernommen oder geändert
transfer-export = Verschlüsselt exportieren
transfer-export-note = Die Datei enthält alle Einträge mit Passwortverlauf, Passkeys und Papierkorb. Dateianhänge sind nicht dabei.
transfer-export-master = Dein Master-Passwort
transfer-export-password = Exportpasswort, mindestens 8 Zeichen
transfer-export-again = Exportpasswort wiederholen
transfer-export-mismatch = Die beiden Passwörter unterscheiden sich.
transfer-exported = Exportdatei gespeichert.
transfer-export-items = Einträge in der Datei
transfer-left-out = Nicht in der Datei

# Generator (07 §4.4)
generator = Generator
    .password = Passwort
    .passphrase = Passphrase
    .length = Länge
    .words = Wörter
    .separator = Trenner
    .upper = A–Z
    .lower = a–z
    .digits = 0–9
    .symbols = Sonderzeichen
    .easy = Leicht tippbar (ohne 0 O 1 l I)
    .capitalize = Wörter großschreiben
    .number = Zahl anhängen
    .again = Neuer Wert
    .use = Übernehmen
    .copy = Kopieren
    .bits = Etwa { $bits } Bit Entropie: { $strength }
    .weak = schwach
    .fair = mittel
    .strong = stark
    .very-strong = sehr stark
    .open = Generieren
    .copied = Kopiert. Nichts wurde gespeichert; füge es dort ein, wo du es brauchst.
    .username = Benutzername
    .username-kind = Art
    .username-word = Zufallswort
    .username-plus = Plus-Adresse
    .username-catchall = Catch-all-Domain
    .email = Deine E-Mail-Adresse
    .domain = Deine Catch-all-Domain
    .history = In dieser Sitzung erzeugt
    .history-empty = In dieser Sitzung wurde noch nichts erzeugt. Die Liste bleibt nur bis zum Sperren des Tresors erhalten.
    .history-locked = Entsperre den Tresor, um zu sehen, was in dieser Sitzung erzeugt wurde.
    .history-copy = Kopieren
    .history-use = Übernehmen
    .fill-save = Ausfüllen und speichern
    .saved = Ausgefüllt und als neuer Login für { $host } gespeichert. Scheitert die Registrierung, bearbeite oder lösche ihn im Tresor.
    .not-saved = Ausgefüllt, aber das Speichern ist fehlgeschlagen. Das Passwort steht im Generator-Verlauf dieser Sitzung.
    .blocked = Nicht ausgefüllt: Dieses Formular würde das Passwort an eine andere Seite als { $host } senden.
    .no-page = Generieren und speichern geht auf https-Seiten bei entsperrtem Tresor.
    .no-form = Auf dieser Seite gibt es kein Feld für ein neues Passwort.
    .save-page = Für diese Seite speichern und ausfüllen

## E-05: Anmeldeformular in einem Rahmen einer anderen Seite
popup-frame-title = Anmeldeformular einer anderen Seite
popup-frame-body = Das Anmeldeformular auf dieser Seite stammt von { $host }. Fülle es nur aus, wenn du erwartest, dass diese Seite deine Anmeldung übernimmt.
popup-frame-host = Formular von
popup-frame-fill = In { $host } ausfüllen
## Tresor vollständig (p-vault-w1): Archiv, Sammelaktionen, leere Zustände.
vault-view-archive = Archiv
vault-view-passkeys = Passkeys
vault-empty-all = Dein Tresor ist leer. Lege mit Neu den ersten Eintrag an.
vault-empty-favorites = Noch keine Favoriten. Öffne einen Eintrag und nimm ihn in die Favoriten auf.
vault-empty-codes = Noch kein Eintrag hat einen Code. Füge einem Eintrag ein Code-Feld hinzu, dann erscheint er hier.
vault-empty-passkeys = Noch kein Eintrag hat einen Passkey.
vault-empty-cards = Noch keine Karten.
vault-empty-notes = Noch keine Notizen.
vault-empty-archive = Das Archiv ist leer. Archivierte Einträge bleiben auffindbar, werden aber nie zum Ausfüllen angeboten.
vault-empty-trash = Der Papierkorb ist leer. Gelöschte Einträge bleiben hier 30 Tage.
vault-empty-tag = Kein Eintrag hat diesen Tag.
vault-archive-add = Archivieren
vault-archive-remove = Aus dem Archiv holen
vault-archived = Dieser Eintrag liegt im Archiv. Er wird nicht zum Ausfüllen angeboten.
vault-duplicate = Duplizieren
vault-duplicated = Kopie angelegt.
vault-section-tags = Tags
vault-section-password-history = Frühere Passwörter
vault-password-replaced = Ersetzt { $date }
vault-edit-tags = Tags
    .note = Tags mit Kommas trennen. Ein Schrägstrich bildet Ordner, zum Beispiel arbeit/kunden.
vault-trash-empty = Papierkorb leeren
    .title = Papierkorb leeren?
    .body = { $count ->
        [one] Der Eintrag im Papierkorb wird auf allen deinen Geräten endgültig gelöscht. Das lässt sich nicht rückgängig machen.
       *[other] Alle { $count } Einträge im Papierkorb werden auf allen deinen Geräten endgültig gelöscht. Das lässt sich nicht rückgängig machen.
    }
    .done = { $count ->
        [one] Ein Eintrag gelöscht.
       *[other] { $count } Einträge gelöscht.
    }
vault-bulk = Auswählen
    .done = Fertig
    .count = { $count } ausgewählt
    .all = Alle auswählen
    .none = Auswahl aufheben
    .tag = Tag hinzufügen
    .untag = Tag entfernen
    .tag-label = Tag oder Ordner
    .apply = Anwenden
    .trash = In den Papierkorb
    .trash-title = { $count ->
        [one] Einen Eintrag in den Papierkorb legen?
       *[other] { $count } Einträge in den Papierkorb legen?
    }
    .trash-body = Du kannst sie 30 Tage lang aus dem Papierkorb zurückholen.
    .changed = { $count ->
        [one] Ein Eintrag geändert.
       *[other] { $count } Einträge geändert.
    }
    .select-item = { $name } auswählen
vault-edit-type = Art
vault-new = Neu
vault-open-address = Öffnen
    .label = { $address } in einem neuen Tab öffnen
vault-tags-more = Alle Tags ({ $count })
vault-tags-less = Weniger Tags
vault-edit-new = Neuer Eintrag
vault-edit-reprompt = Vor dem Zeigen oder Ausfüllen nachfragen, ob ich es bin
vault-template = Art des Eintrags
    .api-access = API-Zugang
    .bank-account = Bankkonto
    .card = Karte
    .custom = Eigene Vorlage
    .id-document = Ausweis
    .identity = Identität
    .login = Login
    .note = Notiz
    .software-license = Softwarelizenz
    .ssh-key = SSH-Schlüssel
    .wifi = WLAN


# E-04 security log (settings)
seclog-title = Sicherheitsprotokoll
seclog-empty = Noch keine Ereignisse.
seclog-more =
    { $count ->
        [one] Ein weiteres Ereignis zeigen
       *[other] { $count } weitere Ereignisse zeigen
    }
seclog-DeviceAdded = Gerät hinzugefügt
seclog-DeviceRevoked = Gerät widerrufen
seclog-KeysRotated = Schlüssel erneuert
seclog-PasswordChanged = Master-Passwort geändert
seclog-RecoveryCodeCreated = Wiederherstellungs-Code erstellt
seclog-EmergencyKitUsed = Mit dem Notfallkit angemeldet
seclog-Exported = Tresor exportiert
seclog-Reanchored = Serverstand übernommen
seclog-RecoveryCodeRemoved = Wiederherstellungs-Code entfernt
seclog-RecoveryCodeUsed = Mit dem Wiederherstellungs-Code angemeldet
seclog-SecretRevealed = Geheimen Wert angezeigt
seclog-AttachmentOpened = Anhang geöffnet
seclog-EmergencyKitShown = Notfallkit angezeigt
# The entry's device wrote the unreadable data; this device repaired it.
seclog-AccountDataRepaired = Unlesbare Kontodaten repariert, geschrieben von

confirm-access = Bitte dein Master-Passwort
    .action = Bestätigen
    .note = Dieser Eintrag fragt nach, bevor er etwas zeigt oder ausfüllt. Deine Bestätigung gilt fünf Minuten.
    .show-code = Code zeigen
