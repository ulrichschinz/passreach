# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Einrichtung (docs/09 §6.5, docs/07 §4.1). Fünf Schritte, je eine Hauptaktion.

## Rahmen

setup-title = Einrichtung
# $step, $total (Zahlen)
setup-progress = Schritt { $step } von { $total }
setup-next = Weiter
setup-back = Zurück
setup-step-server = Server verbinden
setup-step-password = Master-Passwort
setup-step-kit = Notfallkit
setup-step-home-seal = Heimsiegel
setup-step-quick = Schnell entsperren und Import

## Schritt 1: Server verbinden

setup-server-intro = Füge den Einladungslink ein, den du bekommen hast.
setup-server-link-label = Einladungslink
setup-server-link-empty = Füge zuerst den Einladungslink ein.
setup-server-connect = Verbinden
setup-server-link-unusable = Mit diesem Link kann { -brand-name } nichts anfangen. Kopiere ihn noch einmal vollständig.
setup-server-link-used = Mit dieser Einladung wurde schon ein Konto angelegt. Ist es deins, geh zurück und wähle „Ich habe schon ein Konto“. Für ein weiteres Konto brauchst du eine neue Einladung.
setup-server-link-expired = Diese Einladung gilt nicht mehr. Eine Einladung gilt sieben Tage. Lass dir von der Person, die den Server betreibt, eine neue geben.
setup-server-fingerprint-intro = Das ist der Fingerabdruck deines Servers. Vergleiche die vier Gruppen der Reihe nach mit dem Fingerabdruck, den dir die Person gegeben hat, die den Server betreibt. Dort kann er ohne Lücken stehen.
setup-server-fingerprint-match = Stimmt überein
setup-server-fingerprint-mismatch = Stimmt nicht überein
setup-server-mismatch-help = Dann verbinde dich nicht. Prüfe den Link und sag der Person Bescheid, die den Server betreibt.

## Schritt 2: Master-Passwort

setup-password-intro = Mit dem Master-Passwort entsperrst du deinen Tresor. Niemand kann es zurücksetzen, auch der Server nicht.
setup-password-label = Master-Passwort
setup-password-repeat = Master-Passwort wiederholen
setup-password-different = Die beiden Eingaben sind nicht gleich.
# $min (Zahl) – Mindestlänge.
setup-password-too-short = Das Master-Passwort braucht mindestens { $min } Zeichen.

## Schritt 3: Notfallkit

setup-kit-intro = Das Notfallkit ist dein Weg zurück, wenn alle Geräte weg sind. Bewahre es auf Papier oder als Datei an einem sicheren Ort auf.
setup-kit-print = Notfallkit drucken
setup-kit-save = Notfallkit als Datei speichern
setup-kit-confirm = Ich habe das Notfallkit sicher aufbewahrt.
setup-kit-confirm-first = Bestätige zuerst, dass du das Notfallkit aufbewahrt hast.

## Schritt 4: Heimsiegel

setup-home-seal-intro = Das ist dein Heimsiegel. Es erscheint bei jedem Entsperren auf diesem Gerät.
setup-home-seal-note = Es macht das Entsperren vertraut, schützt aber nicht. Gib dein Master-Passwort nur in { -brand-name } ein, nie auf einer Webseite.

## Schritt 5: Schnell entsperren und Import

setup-mode-intro = Wie soll { -brand-name } anbieten, neue Anmeldungen zu speichern? Du kannst das jederzeit in den Einstellungen ändern.
setup-quick-intro = Du kannst deinen Tresor auf diesem Gerät künftig schneller entsperren, mit einer PIN oder einem Passkey. Das ist freiwillig.
setup-quick-pin = PIN einrichten
setup-quick-passkey = Passkey einrichten
setup-later = Später
setup-import-offer = Hast du Passwörter in einem anderen Programm? Du kannst sie jetzt übernehmen.
setup-import = Importieren
setup-done = Fertig. Dein Tresor ist bereit.
setup-done-action = Tresor öffnen

## Weiteres Gerät hinzufügen (docs/07 §4.1, Punkt 3)

pair-title = Gerät hinzufügen
pair-safety-number-intro = Vergleiche die Sicherheitsnummer auf beiden Geräten. Die Wörter müssen genau gleich sein, in derselben Reihenfolge.
pair-mismatch-help = Dann brich hier ab. Jemand könnte versuchen, sich als dein Gerät auszugeben.
# Vorhandenes Gerät: Das neue Gerät hat nach der Freigabe Nein gesagt (ADR 0124).
pair-rejected = Die Sicherheitsnummer wurde auf dem anderen Gerät nicht bestätigt, deshalb wurde nichts übergeben. Wenn die Nummern gleich waren, beginne neu.
# Neues Gerät: Eine andere Antwort oder Entscheidung lag schon im Postfach (AlreadySet, ADR 0124).
pair-taken = Jemand anderes hat diesen Link benutzt. Brich das Hinzufügen auf deinem anderen Gerät ab und beginne dann neu.

## Gerät widerrufen

setup-pair-join = Mit Code koppeln
setup-pair-title = Mit einem Kopplungslink anmelden
setup-pair-intro = Beginne auf einem Gerät, das schon angemeldet ist: Tresor, Geräte, „Gerät hinzufügen“. Füge den Link hier ein, den es zeigt.
setup-pair-link = Kopplungslink
setup-pair-link-empty = Füge zuerst den Kopplungslink ein.
setup-pair-start = Koppeln
setup-pair-compare = Zeigt dein anderes Gerät diese Sicherheitsnummer?
device-pair-title = Gerät hinzufügen
device-pair-body = Wähle auf dem neuen Gerät „Mit Code koppeln“ und gib diesen Code ein. Er gilt einmal, 10 Minuten lang.
device-pair-waiting = Warte auf das neue Gerät …
device-pair-compare = Zeigt „{ $name }“ dieselbe Sicherheitsnummer?
device-pair-match = Stimmt überein, hinzufügen
device-pair-mismatch = Stimmt nicht überein
# Eingegeben wurde das Passwort, mit dem sich dieses Gerät noch öffnet (docs/adr/0808).
device-pair-newer-password = Das Master-Passwort wurde auf einem anderen Gerät geändert. Gib das neuere ein, um ein Gerät hinzuzufügen.
device-rename-title = Gerät umbenennen
device-rename-body = Alle Geräte deines Kontos zeigen den neuen Namen. Aktualisiere { -brand-name } vorher auf allen: Eine ältere Version kann nach dem Umbenennen nicht mehr synchronisieren.
device-rename-invalid = Gib einen Namen mit 1 bis 64 Zeichen und ohne Steuerzeichen ein. Umlaute und Emojis zählen mehrfach.
device-renamed = Dieses Gerät heißt jetzt { $name }.
device-revoke-title = Gerät widerrufen
device-revoke-body = Der Server weist das Gerät ab sofort ab. Tipp seinen Namen ein, um zu bestätigen.
# $name – Name des Geräts, wie er in der Geräteliste steht.
device-revoke-name = Name des Geräts: { $name }
device-revoke-confirm = Widerrufen

## Sicherheitsprotokoll (docs/07 §1.3)

# Ein Eintrag je Anzeigen, Drucken oder Exportieren (SecurityEventKind::EmergencyKitShown, ADR 0126).
log-kit-shown = Das Notfallkit wurde angezeigt, gedruckt oder gespeichert.

## Extension-Schale (E-00)

device-revoke-question = War das Gerät entsperrt, als du es verloren hast?
    .missing = Wähle eine Antwort.
device-revoke-was-no = Nein, es war sicher gesperrt
device-revoke-was-yes = Ja
device-revoke-was-unsure = Ich weiß es nicht
device-revoke-name-label = Name des Geräts
device-revoked = { $name } ist widerrufen. Der Server weist es ab jetzt ab.
    .keys-kept = Die Schlüssel deines Tresors sind noch dieselben. Falls jemand das Gerät öffnen konnte, rotiere sie jetzt unter Einstellungen, Sicherheit.
    .change = Diese Passwörter als Nächstes ändern
    .recovery-title = Wiederherstellungs-Code
    .recovery-body = Das Gerät konnte deinen Wiederherstellungs-Code kennen. Erstelle einen neuen oder entferne ihn.
    .recovery-new = Neuen Wiederherstellungs-Code erstellen
    .recovery-remove = Wiederherstellungs-Code entfernen
    .recovery-removed = Wiederherstellungs-Code entfernt.
    .recovery-code = Neuer Wiederherstellungs-Code
    .recovery-write = Schreib diesen Code auf und bewahre ihn sicher auf. Er wird nur jetzt angezeigt.
    .rotation-start = Neue Schlüssel werden vorbereitet …
    .rotation = Neue Schlüssel: { $done } von { $total } Einträgen
    .rotation-done = Alle Einträge haben neue Schlüssel.
setup-demo-note = Demo: Diese Vorabversion hat einen eingebauten Beispiel-Server.
setup-demo-use = Beispiel-Einladung einsetzen
setup-kit-account = Konto
setup-kit-secret = Geheimer Schlüssel des Kontos
setup-have-account = Ich habe schon ein Konto
signin-title = Bei deinem Konto anmelden
signin-intro = Du findest den Account Secret Key in deinem Notfallkit. Du kannst auch den Kit-Link einfügen.
signin-server = Server-Adresse
signin-server-invalid = Gib eine Server-Adresse mit https:// ein.
signin-secret = Account Secret Key oder Kit-Link
signin-secret-note = Aus deinem Notfallkit
signin-submit = Anmelden
signin-done = Angemeldet. Dein Tresor ist entsperrt.
signin-permission = { -brand-name } braucht deine Erlaubnis, diesen Server zu erreichen.
settings-server-save = Speichern
settings-server-saved = Server-Adresse gespeichert.
signin-need-kit = Dieser Server braucht den ganzen Kit-Link aus deinem Notfallkit (beginnt mit passreach:kit?).

# R-01 Wiederherstellungs-Code (Einstellungen, Sperrbildschirm, Anmeldung)
recovery-title = Wiederherstellungs-Code
recovery-intro = Mit einem Wiederherstellungs-Code und deinem Notfallkit kannst du ein neues Master-Passwort setzen, falls du es vergisst. Wer beides hat, kann deinen Tresor öffnen.
recovery-on = Ein Wiederherstellungs-Code ist eingerichtet.
recovery-off = Es ist kein Wiederherstellungs-Code eingerichtet. Vergisst du das Master-Passwort, hilft nur ein anderes Gerät dieses Kontos.
recovery-lost = Dein Wiederherstellungs-Code gilt nicht mehr, weil der Server aus einer Sicherung wiederhergestellt wurde. Erstelle einen neuen.
recovery-create = Wiederherstellungs-Code erstellen
recovery-replace = Wiederherstellungs-Code ersetzen
recovery-replace-note = Der alte Code funktioniert dann nicht mehr.
recovery-forgot = Master-Passwort vergessen?
recovery-login-title = Neues Master-Passwort setzen
recovery-login-intro = Gib deinen Wiederherstellungs-Code ein und wähle ein neues Master-Passwort.
recovery-code-label = Wiederherstellungs-Code
recovery-kit-label = Kit-Link aus deinem Notfallkit
recovery-new-password = Neues Master-Passwort
recovery-new-password-again = Neues Master-Passwort wiederholen
recovery-mismatch = Die beiden Passwörter sind verschieden.
recovery-bad-code = Dieser Wiederherstellungs-Code öffnet das Konto nicht.
recovery-submit = Neues Passwort setzen
recovery-back = Zurück
recovery-done = Das neue Master-Passwort ist gesetzt. Dein Wiederherstellungs-Code gilt weiter.

# Konto: Master-Passwort ändern, Notfallkit erneut (Einstellungen)
passwd-title = Master-Passwort
passwd-intro = Ändere das Master-Passwort. Deine anderen Geräte entsperren nach ihrer nächsten Synchronisierung mit dem neuen, und jedes auch mit dem alten, bis dort einmal das neue eingegeben wurde; Notfallkit und Wiederherstellungs-Code bleiben gültig. Ein neues Passwort schützt nicht vor jemandem, der das alte kennt und die Dateien dieses Browserprofils oder eine Kopie davon hat, auch nicht mit neuen Schlüsseln. Verschlüssele die Festplatte; Kapitel 7 des Handbuchs sagt, was sonst hilft.
passwd-change = Master-Passwort ändern
passwd-current = Aktuelles Master-Passwort
passwd-new = Neues Master-Passwort
passwd-new-again = Neues Master-Passwort wiederholen
passwd-too-short = Das neue Master-Passwort braucht mindestens 8 Zeichen.
# Frage bei der Änderung des Passworts; voreingestellt ist „Nein“ (docs/adr/0830).
passwd-known-question = Könnte jemand anders das alte Master-Passwort kennen?
    .no = Nein
    .yes = Ja, oder ich weiß es nicht
    .note = Direkt nach der Änderung werden deine Schlüssel erneuert, und du bekommst ein neues Notfallkit. Das hilft nicht, wenn jemand an die Dateien dieses Browserprofils kommt: Der Browser behält darin alte Daten, und das alte Master-Passwort öffnet sie weiterhin. Verschlüssele die Festplatte. Kapitel 7 des Handbuchs sagt, was zu tun ist, wenn der Rechner oder eine Kopie davon in fremden Händen ist.
    .next = Das Master-Passwort ist geändert. Erneuere jetzt die Schlüssel: Prüfe die Liste und gib das neue Master-Passwort ein.
passwd-known-note = Als Nächstes werden die Schlüssel erneuert, und du bekommst ein neues Notfallkit.
passwd-done = Master-Passwort geändert.
passwd-unknown = Auf die Änderung des Passworts kam keine Antwort; sie kann trotzdem gelten. Versuche zuerst das neue Master-Passwort, dann das alte.
# Ein anderes Gerät hat das Passwort geändert, und hier hat noch niemand das neue eingegeben (docs/adr/0805).
# $date (text) – Datum, schon formatiert. $name (text) – Name des Geräts.
passwd-changed-by = Das Master-Passwort wurde am { $date } auf dem Gerät „{ $name }“ geändert.
# $name (text) – Name des Geräts.
passwd-changed-help = Wenn du das warst, sperre dieses Gerät und entsperre es mit dem neuen Master-Passwort, dann verschwindet dieser Hinweis. Wenn nicht, setze es unter Einstellungen, Sicherheit neu und gib dabei dein bisheriges als aktuelles Master-Passwort ein. Widerrufe dann „{ $name }“.
# $name (text) – Name des Geräts.
passwd-changed-help-cli = Wenn du das warst, gib beim nächsten Entsperren das neue Master-Passwort ein, dann verschwindet dieser Hinweis. Wenn nicht, setze es mit „passreach change-password“ neu und gib dabei dein bisheriges als aktuelles Master-Passwort ein. Widerrufe dann „{ $name }“.
# Ein anderes Gerät hat die Schlüssel erneuert, und seither hat hier niemand entsperrt (docs/adr/0808).
# $date (text) – Datum, fertig formatiert. $name (text) – Name des Geräts.
passwd-renewed-by = Die Schlüssel deines Kontos wurden am { $date } auf dem Gerät „{ $name }“ erneuert. Es kann damit auch ein anderes Master-Passwort gesetzt haben.
# $name (text) – Name des Geräts.
passwd-renewed-help = Wenn du das warst, sperre dieses Gerät und entsperre es mit deinem aktuellen Master-Passwort, dann verschwindet dieser Hinweis. Wenn nicht, widerrufe „{ $name }“, gib dabei dein bisheriges Master-Passwort ein und lass die Schlüssel noch einmal erneuern. Speichere danach das neue Notfallkit.
# $name (text) – Name des Geräts.
passwd-renewed-help-cli = Wenn du das warst, gib beim nächsten Entsperren dein aktuelles Master-Passwort ein, dann verschwindet dieser Hinweis. Wenn nicht, widerrufe das Gerät „{ $name }“, gib dabei dein bisheriges Master-Passwort ein und lass die Schlüssel noch einmal erneuern. Speichere danach das neue Notfallkit.
passwd-changed-action = Master-Passwort prüfen
kit-title = Notfallkit
kit-intro = Zeige dein Notfallkit erneut, um es zu drucken oder zu speichern. Es enthält deinen Account Secret Key: bewahre es nicht auf diesem Computer auf.
kit-show = Notfallkit anzeigen
kit-hide = Ausblenden
# Nach einer Wiederherstellung des Servers, bevor er das aktuelle Master-Passwort mit dem Kit annimmt (docs/adr/0818).
kit-not-yet = Der Server hat nicht bestätigt, dass dieses Notfallkit dein Konto mit deinem aktuellen Master-Passwort öffnet. Prüfe die Verbindung und lass deine Geräte sich abgleichen. Wurde der Server aus einer Sicherung wiederhergestellt, schließe das zuerst ab. Zeige das Kit dann noch einmal an.
# Neben einem Kit, das angezeigt wird, obwohl der Server nicht gefragt werden konnte oder dieses Gerät nicht zu ihm passt (docs/adr/0836).
kit-unchecked = Der Server hat nicht bestätigt, dass dieses Notfallkit dein Konto jetzt öffnet. Bewahre es auf, und ein älteres auch. Zeige das Kit noch einmal an, sobald dieses Gerät verbunden ist und kein Problem meldet.
# $date (Text) – wann das Master-Passwort gesetzt wurde, das dieses Kit braucht.
kit-older-password = Dieses Notfallkit funktioniert nicht mit dem Passwort, das du gerade eingegeben hast. Der Server hat ein anderes Master-Passwort für dein Konto, das vom { $date }: Nur damit öffnet dieses Kit es, und auch das hat der Server nicht bestätigt. Schreib dazu, welches Passwort zu diesem Kit gehört, und bewahre ein älteres Kit auch auf. Zeige das Kit noch einmal an, sobald dieses Gerät kein Problem meldet.
kit-page-title = { -brand-name } Notfallkit
kit-page-warning = Bewahre dieses Blatt sicher auf. Mit deinem Master-Passwort meldet es dich auf einem neuen Gerät an. Wer dieses Blatt und dein Master-Passwort hat, kann deinen Tresor öffnen.
kit-page-link = Kit-Link
kit-page-fingerprint = Server-Fingerabdruck
kit-page-password = Master-Passwort (optional, von Hand)
kit-saved = Notfallkit gespeichert. Drucke es aus und lösche dann die Datei.
## E-02: Stärkeanzeige und Notfallkit-Blatt

# $strength (Text) – die Schätzung in Worten: schwach, mittel, stark, sehr stark.
setup-password-suggest = Passphrase vorschlagen
setup-password-suggested = Vorgeschlagenes Master-Passwort
setup-password-suggest-note = Lerne es auswendig, bevor du weitermachst. Bewahre es nicht zusammen mit dem Notfallkit auf.
setup-password-strength = Geschätzte Stärke: { $strength }
setup-kit-sheet-title = { -brand-name } Notfallkit
setup-kit-sheet-intro = Bewahre dieses Blatt an einem sicheren Ort auf. Damit und mit deinem Master-Passwort erreichst du deinen Tresor von einem neuen Gerät aus.
setup-kit-genesis = Beginn der Kontokette
setup-kit-link = Kit-Link (zum Anmelden auf einem neuen Gerät)
setup-kit-created = Erstellt
setup-kit-saved = Das Notfallkit liegt jetzt in deinen Downloads. Lege die Datei an einen sicheren Ort.
setup-kit-keep-first = Drucke das Notfallkit oder speichere es als Datei, bevor du weitermachst.


## R-02: Schlüsselrotation
rotate-title = Schlüsselrotation
rotate-intro = Ersetze die Schlüssel deines Kontos, etwa nachdem du ein Gerät verloren hast. Alle Einträge werden neu verschlüsselt, deine anderen Geräte erhalten die neuen Schlüssel bei ihrer nächsten Synchronisierung, und du brauchst ein neues Notfallkit.
rotate-start = Schlüssel rotieren
rotate-running = { $done } von { $total } Einträgen neu verschlüsselt.
rotate-kit-new = Deine Schlüssel haben sich geändert, darum brauchst du ein neues Notfallkit. Drucke oder speichere es jetzt. Das alte Kit öffnet dein Konto nicht mehr, aber frühere Sicherungen des Servers öffnen sich nur damit. Markiere es als alt und behalte es, bis eine neue Sicherung außerhalb des Servers liegt; vernichte es erst dann.
rotate-kit-confirm = Neues Kit gedruckt oder gespeichert
rotate-kit-reminder = Der Schlüsselwechsel ist nicht abgeschlossen: Bestätige, dass du das neue Notfallkit gedruckt oder gespeichert hast.
# Nach Beginn der offenen Rotation wurde ein Gerät ohne neue Schlüssel entfernt (docs/adr/0817).
rotate-kit-outdated = Der Schlüsselwechsel ist nicht abgeschlossen: Nach seinem Beginn wurde ein Gerät entfernt. Rotiere die Schlüssel noch einmal und drucke oder speichere dann das neue Notfallkit. Ein älteres Kit öffnet dein Konto nicht mehr.
# Neue Schlüssel waren bei einer Passwortänderung gewünscht und fehlen noch (docs/adr/0830).
rotate-due = Deine Schlüssel sind noch nicht erneuert. Du hast angegeben, dass jemand anders dein altes Master-Passwort kennen könnte: Erneuere die Schlüssel unter Einstellungen, Sicherheit und speichere das neue Notfallkit.
rotate-due-cli = Deine Schlüssel sind noch nicht erneuert. Du hast angegeben, dass jemand anders dein altes Master-Passwort kennen könnte: Führe „passreach rotate“ aus und speichere das neue Notfallkit.
rotate-done = Schlüsselrotation abgeschlossen.
# Warum eine Schlüsselrotation oder ein Abgleich danach nicht weitergeht (docs/adr/0807).
rotate-other-window = Ein anderes Fenster oder Programm auf diesem Gerät hat die Schlüssel deines Kontos gewechselt. Sperre den Tresor hier und entsperre ihn wieder. Deine Änderungen sind gespeichert.
rotate-still-below = Einige Einträge sind noch mit den alten Schlüsseln verschlüsselt. Entsperre deine anderen Geräte, lass sie sich abgleichen und bestätige das neue Notfallkit dann noch einmal.
rotate-left-behind = Einige Änderungen gibt es nur auf diesem Gerät. Senden lassen sich diese nicht, weil ein Schlüssel dafür im Konto fehlt. Entsperre deine anderen Geräte und lass sie sich abgleichen. Hilft das nicht, exportiere hier deinen Tresor.

## Geräte, die nach Widerruf oder Schlüsselrotation bleiben (SCR-15)

# Unter „Nein, es war sicher gesperrt“: was ein Widerruf ohne neue Schlüssel nicht leistet.
device-revoke-only = Deine Schlüssel bleiben dieselben. Wer die Schlüssel schon von dem Gerät hat, wird dadurch nicht aufgehalten und kann weiter lesen, was er kopiert hat. Wenn du nicht sicher bist, wähle „Ich weiß es nicht“.
device-revoke-rotates = Auch deine Schlüssel werden ersetzt, und du bekommst ein neues Notfallkit.
stay-title = Diese Geräte bleiben
stay-body = Nimm den Haken bei jedem Gerät weg, das du nicht kennst. Ein Gerät ohne Haken wird auch widerrufen.
# $date – Tag, an dem das Gerät hinzukam. $name – Gerät, das es hinzugefügt hat.
stay-by-first = Erstes Gerät, seit { $date }.
stay-by-device = Hinzugefügt am { $date } von { $name }.
stay-by-kit = Angemeldet am { $date } mit dem Notfallkit oder dem Wiederherstellungs-Code.
stay-doubt-added = Ohne Haken, weil es über ein widerrufenes Gerät hinzukam.
stay-doubt-kit = Ohne Haken, weil das auch ein widerrufenes Gerät gewesen sein kann. Setz den Haken, wenn du es warst.
# ClientError::DevicesChanged
stay-changed = Deine Geräte haben sich inzwischen geändert. Prüfe die Liste noch einmal und bestätige dann.
# Eine Rotation eines anderen Geräts ist offen und behält ein Gerät, das der Nutzer entfernt hat.
