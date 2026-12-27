# 8. Sicherheitsleitfaden

> **PassReach ist eine Alpha.** Agenten des Projekts haben den Code bis zum
> 26.12.2026 mehrmals unabhängig von seinen Autoren geprüft; ein externes Audit
> gab es nicht. PassReach weicht auf die [unten](#abweichungen-der-alpha) aufgeführten Weisen
> vom Entwurf ab. Wo dieses Kapitel den Entwurf beschreibt, sagt dir diese
> Tabelle, was heute gilt. Willst du trotzdem echte Passwörter speichern, geh
> nach [Kapitel 12](12-live-phase.md) vor.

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
  Server betreibt. Vergisst du es, hilft nur ein
  [Wiederherstellungs-Code](#der-wiederherstellungs-code), den du vorher
  angelegt hast.
- **Nur in PassReach eintippen.** Nie in eine Webseite, auch nicht in eine,
  die wie PassReach aussieht. Die eigenen Seiten der Erweiterung zeigen dein
  Heimsiegel; Webseiten können das nicht.
- Mindestlänge: 8 Zeichen. Das ist eine technische Untergrenze,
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
Tresor; bewahre sie deshalb an **verschiedenen** Orten auf. Ersetze den Code, falls jemand ihn gesehen haben könnte oder ein
Gerät verloren ging, das ihn kannte; eine Schlüsselrotation macht ihn
ungültig, leg danach also einen neuen an. Ohne Wiederherstellungs-Code hilft bei vergessenem Master-Passwort
nur ein anderes, noch entsperrtes Gerät des Kontos.

## Sperrzeiten

- **Erweiterung:** sperrt nach einer Zeit ohne Aktivität, Standard 15
  Minuten (Einstellungen → **Sperren nach Inaktivität**: 1, 5, 15, 30 oder 60
  Minuten). Sie sperrt auch, wenn der Browser schließt, die Erweiterung neu
  geladen wird oder das Betriebssystem den Bildschirm sperrt. Eine geänderte
  Sperrzeit bleibt nach einem Neustart des Browsers erhalten. Wähle auf geteilten
  oder mobilen Rechnern eine kurze Zeit.
- **CLI:** Jeder einzelne Befehl sperrt, wenn er endet. Eine Sitzung mit
  `passreach unlock` sperrt nach 15 Minuten ohne Befehl
  (`passreach config set lock-minutes`). `passreach shell`
  bleibt entsperrt bis `lock`, `quit` oder Strg-D; lass eine entsperrte Shell
  nicht unbeaufsichtigt.
- Sperre von Hand, wenn du weggehst: Popup-Menü → **Sperren**, `> sperren`
  oder `lock` in der Shell.

## Zwischenablage

- `passreach copy` leert die Zwischenablage nach 30 Sekunden, wenn sie dann
  noch den kopierten Wert enthält.
- Die Erweiterung leert die Zwischenablage nach 30 Sekunden (Einstellungen →
  **Zwischenablage leeren nach**) und sofort beim Sperren, auch wenn du inzwischen etwas anderes
  kopiert hast.
- Programme, die den Verlauf der Zwischenablage speichern oder sie zwischen
  Geräten abgleichen, können Kopien behalten; füllen ist besser als kopieren.
- `passreach get --show` schreibt Geheimnisse in dein Terminal und seinen
  Verlauf.

## Sicher füllen

- Fülle mit der Eingabetaste nur, wenn der Eintrag unter **Hier** steht.
- Fragt das Popup „Auf einer verwandten Seite füllen?“ oder warnt es, dass die
  Seite nicht die ist, für die der Eintrag gespeichert wurde, dann lies die
  Adressen. Eine Domain, die nur ähnlich aussieht, ist der klassische
  Phishing-Trick.
- PassReach fragt immer, bevor es in eine einfache `http://`-Seite füllt.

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

Leg nach einer Schlüsselrotation einen neuen Wiederherstellungs-Code an; der
alte gilt nicht mehr. Schritt für Schritt steht das in
[Kapitel 12](12-live-phase.md#8-wenn-ein-gerät-verloren-geht).

Was ein verlorenes Gerät preisgibt:

| Verloren | Was offenliegt |
|---|---|
| ein Rechner mit einem CLI-Datenverzeichnis | der Account Secret Key (Linux: eine einfache Datei in `<data-dir>/slots/`; macOS: der Anmelde-Schlüsselbund, Dienst `passreach-cli`) und der verschlüsselte Tresor. Den Tresor schützt dann nur noch dein **Master-Passwort**; ein Finder kann es ohne deinen Server zu erraten versuchen. |
| ein Rechner mit der Erweiterung | bei entsperrtem Tresor: alles. Gesperrt oder mit geschlossenem Browser: dasselbe wie oben, denn Account Secret Key und verschlüsselter Tresor liegen im Browserprofil. |
| der Server, seine Festplatte oder eine Sicherung | Chiffrat und Metadaten (siehe unten). Mit einem anderswo aufbewahrten [Seed-Schlüssel](03-server.md#der-seed-schlüssel) bleibt der Signaturschlüssel des Servers verschlüsselt; liegt der Seed-Schlüssel auf derselben Platte oder gibt es keinen, kann sich der Finder als dein Server ausgeben. |

Darum sollten die Festplatten deiner Rechner verschlüsselt sein (FileVault,
LUKS, BitLocker), und darum zählt ein starkes Master-Passwort. Ein neues
Master-Passwort hilft danach nicht mehr: Die verlorenen Dateien öffnen sich weiter mit
dem alten ([Kapitel 7](07-sync-and-devices.md#jemand-kennt-das-alte-master-passwort)).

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
oder bösartig ist, kann dich am Synchronisieren hindern; deine Geräte behalten
eine verschlüsselte Kopie und bleiben [offline](07-sync-and-devices.md#offline)
benutzbar.

## Abweichungen der Alpha

Diese Abweichungen vom Entwurf schwächen die Schutzmechanismen oben. Am
24.12.2026 am Code geprüft (Arbeitsprotokoll: [`docs/STATUS.md`](../../STATUS.md),
Englisch).

| Abweichung | Folge |
|---|---|
| `passreachd` hat kein eigenes TLS und lauscht nur auf Loopback. HTTPS kommt von `tailscale serve` oder einem anderen vorgeschalteten Dienst. | Ohne einen solchen Dienst betreibst du den Server nur auf demselben Rechner wie deine Clients. |
| Auf **Linux** ist der **Account Secret Key** eine einfache Datei (Rechte 0600) in `<data-dir>/slots/`, nicht im Secret Service. Auf macOS liegt er im Anmelde-Schlüsselbund (ADR 0695); eine alte Datei wird beim ersten Gebrauch dorthin verschoben. `PASSREACH_FILE_SLOTS=1` behält auch auf macOS die Datei. | Wer deine Dateien lesen kann, bekommt den ASK (Linux oder mit `PASSREACH_FILE_SLOTS`). Auf macOS können Programme, die unter deinem Konto laufen, ihn weiter über `/usr/bin/security` lesen. |
| Die **Erweiterung** hält den Account Secret Key auf jedem System im Klartext im Browserprofil (`storage.local`). | Wer das Browserprofil lesen kann, bekommt den ASK; dann schützt nur noch das Master-Passwort. |
| Der **Signaturschlüssel** des Servers liegt unverschlüsselt in `passreachd.sqlite3` (Rechte 0600), außer `passreachd` läuft mit Seed-Schlüssel ([Kapitel 3](03-server.md#der-seed-schlüssel), ADR 0694). Beide Installationsskripte legen einen an. | Ohne Seed-Schlüssel kann sich als der Server ausgeben, wer dessen Datenverzeichnis kopiert. |
| Nach dem **Zurückspielen** einer Sicherung wartet ein Konto, bis sich jedes Gerät verbunden hat und ein Mensch bestätigt, dass keines fehlt (SCR-18, SCR-20). | Neue Änderungen bleiben bis dahin auf den Geräten ([Kapitel 3](03-server.md#was-ein-zurückspielen-für-die-clients-bedeutet)). |
| Die Listen **Nie zum Speichern fragen auf** und **Gleichwertige Domains** liegen nur im Arbeitsspeicher. | Nach dem nächsten Neustart des Browsers sind sie weg. |
| Der Agent der CLI-Sitzung hält die entsperrten Schlüssel bis 15 min nach dem letzten Befehl im Speicher. | Schadsoftware unter deinem Benutzer kann den Agenten fragen, solange er läuft; beende ihn mit `passreach lock`. |
| `passreach`, `passreach-admin` und `passreachd` hinterlassen nie eine Core-Datei, und unter Linux können andere Programme ohne Root-Rechte ihren Speicher nicht lesen (ADR 0825). Nicht erfasst sind ein Absturzabbild des Browsers, das enthalten kann, was die Erweiterung im Speicher hat, sowie Auslagerung und Ruhezustand, die den Speicher auf die Platte schreiben. | Verschlüssele die Platte samt Auslagerungsspeicher. |
| Ein Browser löscht Daten, die die Erweiterung ersetzt hat, nicht aus seinen Dateien. Nach einer Änderung des Master-Passworts bleiben der alte Passwort-Umschlag und die alten versiegelten Geräteschlüssel im Browserprofil (ADR 0830). | Das alte Master-Passwort öffnet den Tresor aus diesen Dateien oder einer Kopie davon weiterhin, auch nach neuen Schlüsseln. Was hilft, steht in [Kapitel 7](07-sync-and-devices.md#jemand-kennt-das-alte-master-passwort). |
| In der Erweiterung läuft Argon2id in einer eigenen WebAssembly-Instanz, die nach jeder Ableitung gelöscht und verworfen wird (ADR 0544, 0696). Das Passwort selbst läuft durch JavaScript-Zeichenketten, die sich nicht löschen lassen. | Kopien des Master-Passworts können bis zur Speicherbereinigung im Browser-Speicher bleiben. |
| Agenten des Projekts haben den Code bis zum 26.12.2026 mehrmals unabhängig von seinen Autoren geprüft; ein externes Audit gab es nicht. Der Angriffsserver (T-01) findet keinen offenen Fehler mehr, prüft aber nur den nativen Client. Ein Lauf über 24 Stunden und langes Fuzzing endeten im Dezember 2026 ohne Befund. | Unbekannte Fehler sind wahrscheinlich. |

## Ein Sicherheitsproblem melden

Bitte melde eine Schwachstelle nicht in einem öffentlichen Issue. Wie du sie
meldest, steht in [`SECURITY.md`](../../../SECURITY.md) (Englisch).
