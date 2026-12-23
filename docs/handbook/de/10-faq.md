# 10. Häufige Fragen

### Kann ich PassReach für meine echten Passwörter benutzen?

**Wir empfehlen es noch nicht.** 0.2.0-alpha.1 hatte kein externes Audit und
für den größten Teil des Codes keine Sicherheitsprüfung, und es gibt bekannte
Lücken ([Kapitel 8](08-security-guide.md#abweichungen-der-alpha)). Entscheidest
du dich trotzdem dafür, geh nach [Kapitel 12](12-live-phase.md) vor: Pflege
deinen bisherigen Passwort-Manager mindestens vier Wochen daneben weiter.

### Gibt es ein Installationsprogramm, einen Eintrag im App-Store oder ein Docker-Image?

Für den Server gibt es ein Installationsskript, das ein Docker-Image aus dem
Quellcode baut und alles einrichtet
([Kapitel 3](03-server.md#betrieb-als-dienst)). CLI und Erweiterung baust du
aus dem Quellcode ([Kapitel 2](02-installation.md)). Signierte Releases,
Einträge der Erweiterung in den Stores der Browser und ein veröffentlichtes
Container-Image sind geplant
([Roadmap](../../../ROADMAP.md)).

### Warum fragt jeder CLI-Befehl nach meinem Master-Passwort?

Ohne Sitzung entsperrt jeder Befehl den Tresor und vergisst die Schlüssel am
Ende. Führe einmal `passreach unlock` aus: Die Befehle der nächsten 15 Minuten
brauchen dann kein Passwort. `passreach shell` tut dasselbe in einem Programm.

### Braucht der Server `--no-rate-limits`?

Nein. Ohne Sitzung meldet sich jeder einzelne CLI-Befehl neu an und erreicht
nach etwa fünf Befehlen die Anmeldegrenze. Führe zuerst `passreach unlock` aus:
Lesebefehle nutzen dann die CLI-Sitzung und melden sich nicht neu an
([Kapitel 5](05-cli.md#unlock)).

### Warum ist die Erweiterung gesperrt, wenn ich den Browser neu starte?

Die Schlüssel liegen nur im Arbeitsspeicher. Das Konto und der verschlüsselte
Tresor bleiben im Browser; zum Entsperren genügt dein Master-Passwort, auch
ohne Server.

### Kann ich meinen Server vom Handy oder von unterwegs erreichen?

Von anderen Rechnern: ja. Der Server lauscht nur auf Loopback, und
`tailscale serve` macht ihn in deinem eigenen Tailscale-Netz über HTTPS
erreichbar. `deploy/docker/install.sh` richtet das ein
([Kapitel 3](03-server.md#betrieb-als-dienst)). Für das Handy gibt es noch keine
App; die Android-App ist geplant. Behalte für das Handy deinen bisherigen
Passwort-Manager ([Kapitel 12](12-live-phase.md#9-die-ersten-vier-wochen)).

### Ich habe mein Master-Passwort verloren. Kann die Person, die den Server betreibt, es zurücksetzen?

Nein. Niemand kann es zurücksetzen, so ist es gewollt. Hast du vorher einen
[Wiederherstellungs-Code](08-security-guide.md#der-wiederherstellungs-code)
angelegt, kannst du damit ein neues Master-Passwort setzen. Ohne ihn lässt sich
der Tresor nach dem Sperren nicht mehr öffnen.

### Ich habe mein Notfallkit verloren, aber noch ein funktionierendes Gerät. Was nun?

Zeig es auf dem funktionierenden Gerät noch einmal an: `passreach kit --out
kit.txt` oder in der Erweiterung **Einstellungen → Sicherheit → Notfallkit
anzeigen**. Könnte jemand das alte Kit gefunden haben, starte eine
[Schlüsselrotation](07-sync-and-devices.md#schlüsselrotation): Danach öffnet
das alte Kit das Konto nicht mehr.

### Kann ich mich nur mit dem Account Secret Key anmelden?

Nein. PassReach braucht den vollständigen Kit-Link
(`passreach:kit?…`), der auch den Server, die Account ID und den Genesis-Hash
enthält.

### Kann ich meine Passwörter aus einem anderen Passwort-Manager importieren?

Ja, aus Bitwarden (JSON, unverschlüsselt oder passwortgeschützt, und
CSV), KeePass (XML-Export), Chrome/Edge und Firefox (Passwort-CSV) und aus
jeder anderen CSV mit Spaltenzuordnung: `passreach import
--bitwarden|--keepass|--csv <datei>` (siehe [CLI](05-cli.md#import)). KDBX,
CXF und 1PUX sind geplant. Für eine Sicherung deines Tresors außerhalb des Servers gibt es den
verschlüsselten Export: `passreach export --out <datei>` und
`passreach import --passreach <datei>` (siehe [CLI](05-cli.md#export)).

### Unterstützt PassReach Codes (TOTP), Passkeys, Anhänge oder Teilen?

- **Einmal-Codes:** ja, in der CLI und der Erweiterung.
- **Passkeys:** ja, auf Websites über die Erweiterung, wenn du es einschaltest
  ([Passkeys](06-extension.md#passkeys)). PassReach selbst mit einem Passkey zu
  entsperren ist geplant.
- **Anhänge:** ja, verschlüsselt auf deinem Gerät, bis 100 MiB mit
  `passreach attach` und bis 40 MiB in der Erweiterung. Eine Sicherung des
  Servers fasst insgesamt höchstens 64 MiB; bewahre große Dateien vorerst
  anderswo auf.
- **Teilen:** noch nicht, siehe [Roadmap](../../../ROADMAP.md).

### Welche Browser werden unterstützt?

Chrome/Chromium ab Version 121 und Firefox ab Version 140, wie im Manifest der
Erweiterung angegeben. Beide haben den automatischen Test mit dem echten
Client bestanden. In Firefox lässt sich die Erweiterung vorerst nur als
temporäres Add-on laden.

### Welche Version melden die Programme?

Ab 0.2.0-alpha.1 melden `passreach version`, `passreachd` und die Erweiterung
die Release-Version selbst (die Alpha 0.1.0-alpha.1 gab noch `0.0.0` aus). In
Firefox zeigt die Erweiterung `0.2.0.1`: Browser erlauben nur Zahlen mit
Punkten, deshalb wird eine Vorabversion auf eine vierte Zahl abgebildet
([Release-Kette](../../release.md#1-one-version), Englisch).

### Was ist das Demo-Backend (`--fake`)?

Ein Demo-Client, der in die CLI und in den Demo-Build der Erweiterung
eingebaut ist. Er läuft auf 200 erzeugten Beispiel-Einträgen, braucht keinen
Server und behält nichts. Das Master-Passwort ist
`correct horse battery staple`. Damit kannst du die Oberfläche ausprobieren;
mit deinem echten Konto hat es nichts zu tun.

### Warum Post-Quanten-Kryptografie?

Wer heute deinen verschlüsselten Datenverkehr aufzeichnet oder eine Sicherung
stiehlt, könnte sie entschlüsseln, sobald Quantencomputer die heutigen
Public-Key-Verfahren brechen. PassReach kombiniert für alles, was lange geheim
bleiben muss, ein klassisches mit einem Post-Quanten-Verfahren; ein Angreifer
muss also beide brechen. Einzelheiten:
[`docs/architecture/security-model.md`](../../architecture/security-model.md)
(Englisch) und
[`docs/03-sicherheitsarchitektur-krypto.md`](../../03-sicherheitsarchitektur-krypto.md).

### Wo kann ich den Entwurf nachlesen?

Die ausführlichen Entwurfsdokumente `docs/01`–`09` sind auf Deutsch. Die
englische Architektur-Dokumentation liegt in
[`docs/architecture/`](../../architecture/). [`docs/README.md`](../../README.md)
listet alle Dokumente auf.

### Wie melde ich einen Fehler oder ein Sicherheitsproblem?

Fehler: Eröffne ein Issue im Repository. Sicherheitsprobleme: Folge
[`SECURITY.md`](../../../SECURITY.md); bitte melde sie nicht in einem
öffentlichen Issue.
