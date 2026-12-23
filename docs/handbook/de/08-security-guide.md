# 8. Sicherheitsleitfaden

> **Die Alpha ist für echte Daten nicht sicher genug.** Sie hatte kein
> externes Audit und keine Sicherheitsprüfung des Codes aus dem Alpha-Sprint,
> und sie weicht auf die [unten](#abweichungen-der-alpha) aufgeführten Weisen
> vom Entwurf ab. Alles in diesem Kapitel über den Entwurf beschreibt das Ziel;
> was heute gilt, sagen die Abweichungen der Alpha. **Benutze nur Testdaten.**

## Ein gutes Master-Passwort

Dein Master-Passwort und dein Account Secret Key öffnen zusammen deinen
Tresor. Der Account Secret Key schützt dich, solange ein Angreifer ihn nicht
hat; hat er ihn doch (etwa jemand, der die Datenbank deines Servers und die
Dateien deines Geräts hat), schützt dich nur noch das Master-Passwort.

- **Lang schlägt kompliziert.** Nimm eine Passphrase aus fünf bis sieben
  zufälligen Wörtern, etwa mit Würfeln aus einer Wortliste gewählt, statt
  eines kurzen Passworts mit Sonderzeichen.
- **Einmalig.** Verwende dein Master-Passwort nirgends sonst.
- **Merkbar.** Niemand kann es zurücksetzen, auch nicht die Person, die den
  Server betreibt. Vergisst du es, lässt sich der Tresor nicht mehr öffnen.
- **Nur in PassReach eintippen.** Nie in eine Webseite, auch nicht in eine,
  die wie PassReach aussieht. Die eigenen Seiten der Erweiterung zeigen dein
  Heimsiegel; Webseiten können das nicht.
- Mindestlänge in der Alpha: 8 Zeichen. Das ist eine technische Untergrenze,
  keine Empfehlung.
- Umlaute und Akzente funktionieren auf jedem System: PassReach bringt das
  Passwort zuerst in eine einheitliche Form (NFKC). Leerzeichen am Anfang oder
  Ende zählen mit.

Die Schlüsselableitung ist Argon2id mit 256 MiB Speicher für jeden
Rateversuch. Das macht Raten langsam, aber keine Schlüsselableitung rettet ein
Passwort, das leicht zu erraten ist.

## Das Notfallkit aufbewahren

Siehe [Kapitel 4](04-first-account.md#das-notfallkit-aufbewahren). Kurz:

- Bewahre den **ganzen Kit-Link** auf, auf Papier oder offline.
- Bewahre ihn **getrennt von deinem Master-Passwort** auf.
- Speichere ihn nicht in PassReach selbst.
- Wer den Kit-Link und dein Master-Passwort hat, kann deinem Konto ein Gerät
  hinzufügen. Wer nur den Kit-Link hat, hat deinen Account Secret Key und ist
  ein erratenes Passwort vom Ziel entfernt.

## Der Wiederherstellungs-Code

Ein Wiederherstellungs-Code (Einstellungen > Sicherheit in der Erweiterung,
`passreach recovery-code create` in der CLI) ist dein Weg zurück, wenn du
das Master-Passwort vergisst: mit dem Code setzt du ein neues, auf einem
gesperrten Gerät direkt („Master-Passwort vergessen?“ auf dem
Sperrbildschirm, `passreach recover`), auf einem neuen Gerät zusammen mit dem
Kit-Link aus dem Notfallkit. Erstellen, Ersetzen und Entfernen verlangen das
Master-Passwort. Behandle den Code wie das Notfallkit: auf Papier, an einem
sicheren Ort, nie im Tresor selbst. Code und Kit zusammen öffnen deinen
Tresor. Ersetze den Code, falls jemand ihn gesehen haben könnte oder ein
Gerät verloren ging, das ihn kannte; eine Schlüsselrotation macht ihn
ungültig. Ohne Wiederherstellungs-Code hilft bei vergessenem Master-Passwort
nur ein anderes, noch entsperrtes Gerät des Kontos.

## Sperrzeiten

- **Erweiterung:** sperrt nach einer Zeit ohne Aktivität, Standard 15
  Minuten (Einstellungen → **Sperren nach Inaktivität**: 1, 5, 15, 30 oder 60
  Minuten). Sie sperrt auch, und vergisst in der Alpha das Konto, wenn der
  Browser schließt oder die Erweiterung neu geladen wird. Wähle auf geteilten
  oder mobilen Rechnern eine kurze Zeit.
- **CLI:** Jeder einzelne Befehl sperrt, wenn er endet. `passreach shell`
  bleibt entsperrt bis `lock`, `quit` oder Strg-D; lass eine entsperrte Shell
  nicht unbeaufsichtigt.
- Sperre von Hand, wenn du weggehst: Popup-Menü → **Sperren**, `> sperren`
  oder `lock` in der Shell.

## Zwischenablage

- `passreach copy` leert die Zwischenablage nach 30 Sekunden, wenn sie dann
  noch den kopierten Wert enthält.
- **Alpha:** Die Erweiterung leert die Zwischenablage **nicht** („Kopiert.
  Diese Vorabversion leert die Zwischenablage noch nicht.“). Kopiere nach dem
  Kopieren aus dem Popup etwas Harmloses hinterher. Programme, die den Verlauf
  der Zwischenablage speichern oder sie zwischen Geräten abgleichen, können
  Kopien behalten; füllen ist besser als kopieren.
- `passreach get --show` schreibt Geheimnisse in dein Terminal und seinen
  Verlauf.

## Sicher füllen

- Fülle mit der Eingabetaste nur, wenn der Eintrag unter **Hier** steht.
- Fragt das Popup „Auf einer verwandten Seite füllen?“ oder warnt es, dass die
  Seite nicht die ist, für die der Eintrag gespeichert wurde, dann lies die
  Adressen. Eine Domain, die nur ähnlich aussieht, ist der klassische
  Phishing-Trick.
- Die Alpha fragt immer, bevor sie in eine einfache `http://`-Seite füllt.

## Wenn ein Gerät verloren geht

Widerrufe es von einem anderen Gerät (Erweiterung: **Geräte → Gerät
widerrufen**; CLI: `passreach devices revoke <gerät>`). Bist du nicht
sicher, dass es gesperrt war, gib das an: Die Schlüssel werden rotiert, damit das
Gerät ab dann geschriebene Daten nicht lesen kann, und du erhältst ein neues
Notfallkit (siehe [Schlüsselrotation](07-sync-and-devices.md#schlüsselrotation)).
Ändere danach die aufgelisteten Passwörter: Das Gerät konnte sie lesen.

Sieh dir vor dem Bestätigen die Liste der Geräte an, die bleiben: jedes mit
dem Tag, an dem es hinzukam, und dem Gerät, das es hinzugefügt hat. Entferne
jedes, das du nicht kennst. Ein Dieb könnte mit deinem Gerät ein eigenes
hinzugefügt haben; solche Geräte haben von Anfang an keinen Haken. Ein Widerruf
**ohne** neue Schlüssel sorgt nur dafür, dass dein Server das Gerät abweist. Wer
die Schlüssel schon von dem Gerät hat, wird dadurch nicht aufgehalten.

Was ein verlorenes Alpha-Gerät preisgibt:

| Verloren | Was offenliegt |
|---|---|
| ein Rechner mit einem CLI-Datenverzeichnis | der Account Secret Key: auf macOS im Anmelde-Schlüsselbund (Dienst `passreach-cli`), auf Linux in `<data-dir>/slots/` (eine einfache Datei). Zusammen mit deinem Master-Passwort kann ein Finder das Konto öffnen. |
| ein Rechner mit der Erweiterung | solange der Browser läuft und der Tresor entsperrt ist: alles. Nachdem der Browser geschlossen wurde: nichts mehr vom Konto. |
| der Server, seine Festplatte oder eine Sicherung | Chiffrat, Metadaten (siehe unten) und der **Signaturschlüssel** des Servers, mit dem sich der Finder als dein Server ausgeben kann |

Was du in der Alpha tun kannst: Da sie nur Testdaten enthält, lösche die
Daten des Kontos auf dem Server (Server beenden, sein Datenverzeichnis
löschen) und fang mit einem neuen Konto von vorn an. Mit echten Daten würde
das nicht reichen; auch deshalb darf die Alpha keine echten Daten enthalten.

## Was der Server sieht und was nicht

Das Entwurfsziel (`spec/threat-model.md`, Ziel Z1): Der Server erfährt keine
Inhalte von Einträgen und so wenig Metadaten wie möglich.

**Der Server sieht nicht:**

- dein Master-Passwort und deinen Account Secret Key;
- die Inhalte deiner Einträge: Namen, Benutzernamen, Passwörter, Adressen,
  Notizen, Tags, also auch nicht, auf welchen Websites du Konten hast;
- deine Tresorschlüssel.

**Der Server sieht:**

- deine Account ID, die IDs deiner Geräte, Tresore und Datensätze;
- wie viele Datensätze du hast, ihre aufgefüllten Größen und wann sie
  hochgeladen oder geholt wurden;
- wann und von welcher Adresse sich deine Geräte verbinden;
- die Kontokette: die öffentlichen Schlüssel deiner Geräte und die **Namen
  und Plattformen deiner Geräte** (zum Beispiel „PassReach CLI on <host
  name>“), die signiert, aber nicht verschlüsselt sind. Mit `--device-name`
  wählst du einen neutralen Namen;
- die Einladung, mit der das Konto angelegt wurde.

**Der Server kann es versuchen, und der Entwurf soll ihn dabei ertappen:**
Daten ändern, umordnen, zurückhalten oder alte Daten erneut ausspielen, oder
eigene Schlüssel oder Geräte einschmuggeln. Deine Geräte prüfen die signierte
Kontokette und die signierten Commits und lehnen alles ab, was die Prüfung
nicht besteht („Server nicht vertrauenswürdig“).

**Der Server kann immer:** den Dienst verweigern. Ein Server, der ausgefallen
oder bösartig ist, kann dich am Synchronisieren hindern; die geplante lokale
Replik hält deinen Tresor in diesem Fall lesbar.

## Abweichungen der Alpha

Diese Abweichungen vom Entwurf schwächen die Schutzmechanismen oben. Ihretwegen
ist die Alpha nur für Testdaten gedacht ([`docs/STATUS.md`](../../STATUS.md),
Abschnitt „Alpha sprint“).

| Abweichung | Folge |
|---|---|
| Der **Mock-Server** (`pr-mock-server`) signiert mit einem Schein-Signierer; seit H-4 lehnen die Clients ihn ab (sie prüfen jede Antwortsignatur, ADR 0691). Nutze `passreachd`. | Keine für `passreachd`. |
| Kein TLS; HTTP nur auf Loopback. | Betreibe den Server nur auf demselben Rechner wie deine Clients. |
| Auf **Linux** ist der **Account Secret Key** eine einfache Datei (Rechte 0600) in `<data-dir>/slots/`, nicht im Secret Service. Auf macOS liegt er im Anmelde-Schlüsselbund (ADR 0695); eine alte Datei wird beim ersten Gebrauch dorthin verschoben. `PASSREACH_FILE_SLOTS=1` behält auch auf macOS die Datei. | Wer deine Dateien lesen kann, bekommt den ASK (Linux oder mit `PASSREACH_FILE_SLOTS`). Auf macOS können Programme, die unter deinem Konto laufen, ihn weiter über `/usr/bin/security` lesen. |
| Der **Signaturschlüssel** des Servers liegt unverschlüsselt in `passreachd.sqlite3` (Rechte 0600), außer `passreachd` läuft mit Seed-Schlüssel ([Kapitel 3](03-server.md#der-seed-schlüssel), ADR 0694). | Wer das Datenverzeichnis des Servers oder eine Sicherung kopiert, kann sich als der Server ausgeben. |
| Repliken der Tresore werden **nicht gespeichert**; die Erweiterung hält das Konto nur im Arbeitsspeicher. | Kein Offline-Betrieb; nicht synchronisierte Änderungen gehen verloren; jeder Neustart des Browsers bedeutet eine neue Anmeldung und einen neuen Geräteeintrag. |
| Der Agent der CLI-Sitzung hält die entsperrten Schlüssel bis 15 min nach dem letzten Befehl im Speicher. | Schadsoftware unter deinem Benutzer kann den Agenten fragen, solange er läuft; beende ihn mit `passreach lock`. |
| In der Erweiterung läuft Argon2id in einer eigenen WebAssembly-Instanz, die nach jeder Ableitung gelöscht und verworfen wird (ADR 0544, 0696). Das Passwort selbst läuft durch JavaScript-Zeichenketten, die sich nicht löschen lassen. | Kopien des Master-Passworts können bis zur Speicherbereinigung im Browser-Speicher bleiben. |
| Die Erweiterung leert die Zwischenablage nicht. | Kopierte Geheimnisse bleiben in der Zwischenablage. |
| Keine Sicherheitsprüfung, keine Kritikrunden, kein Fuzzing- oder Coverage-Lauf für den Sprint-Code; kein externes Audit. | Unbekannte Fehler sind wahrscheinlich. |

## Ein Sicherheitsproblem melden

Bitte melde eine Schwachstelle nicht in einem öffentlichen Issue. Wie du sie
meldest, steht in [`SECURITY.md`](../../../SECURITY.md) (Englisch).
