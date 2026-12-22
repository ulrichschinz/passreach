# 10. Häufige Fragen

### Kann ich PassReach für meine echten Passwörter benutzen?

**Nein, noch nicht.** 0.1.0-alpha.1 hatte kein externes Audit und keine
Sicherheitsprüfung des Codes aus dem Alpha-Sprint, und mehrere
Schutzmechanismen sind noch nicht gebaut
([Kapitel 8](08-security-guide.md#abweichungen-der-alpha)). Benutze nur
Testdaten.

### Gibt es ein Installationsprogramm, einen Eintrag im App-Store oder ein Docker-Image?

Für den Server gibt es ein Installationsskript, das ein Docker-Image aus dem
Quellcode baut und alles einrichtet
([Kapitel 3](03-server.md#betrieb-als-dienst)). CLI und Erweiterung baust du
aus dem Quellcode ([Kapitel 2](02-installation.md)). Signierte Releases,
Einträge der Erweiterung in den Stores der Browser und ein veröffentlichtes
Container-Image sind geplant
([Roadmap](../../../ROADMAP.md)).

### Warum fragt jeder CLI-Befehl nach meinem Master-Passwort?

Die Alpha-CLI hält keine Sitzung und keinen lokalen Tresor: Jeder Befehl
entsperrt, holt den Tresor vom Server und vergisst ihn am Ende. Mit
`passreach shell` entsperrst du einmal für mehrere Befehle.

### Braucht der Server `--no-rate-limits`?

Nein. Ohne Sitzung meldet sich jeder einzelne CLI-Befehl neu an und erreicht
nach etwa fünf Befehlen die Anmeldegrenze. Führe zuerst `passreach unlock` aus:
Lesebefehle nutzen dann die CLI-Sitzung und melden sich nicht neu an
([Kapitel 5](05-cli.md#unlock)).

### Warum vergisst die Erweiterung mein Konto, wenn ich den Browser neu starte?

Die Alpha-Erweiterung hält das Konto und seine Schlüssel nur im
Arbeitsspeicher ihres Hintergrunds. Eine verschlüsselte lokale Kopie ist
geplant. Bis dahin meldest du dich nach jedem Neustart mit dem Kit-Link neu
an.

### Kann ich meinen Server vom Handy oder von unterwegs erreichen?

In der Alpha nicht. Der Server lauscht nur auf Loopback und spricht einfaches
HTTP. Der Entwurf erreicht den Server über ein privates Netz wie Tailscale mit
vorgeschaltetem TLS; die Android-App gehört zu Welle B. Beides ist geplant.

### Ich habe mein Master-Passwort verloren. Kann die Person, die den Server betreibt, es zurücksetzen?

Nein. Niemand kann es zurücksetzen, so ist es gewollt. Ohne das
Master-Passwort lässt sich der Tresor nicht öffnen.

### Ich habe mein Notfallkit verloren, aber noch ein funktionierendes Gerät. Was nun?

In der Alpha gibt es keinen Weg, das Kit noch einmal anzuzeigen oder ein
neues zu erstellen. Für ein Testkonto legst du ein neues Konto an. Das Kit
anzeigen und ersetzen (mit einem neuen Account Secret Key per
Schlüsselrotation) ist geplant.

### Kann ich mich nur mit dem Account Secret Key anmelden?

In der Alpha nicht. Der echte Client braucht den vollständigen Kit-Link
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

In der Alpha nicht. Alles davon ist geplant; siehe
[Roadmap](../../../ROADMAP.md). Der Passkey-Authenticator selbst ist gebaut
(ES256 und Ed25519, gespeichert in Login-Einträgen, siehe
[Passkeys](06-extension.md#passkeys)); Webseiten können ihn noch nicht
benutzen, weil die Brücke im Browser noch fehlt.
Anhänge: ja, in der CLI (`passreach attach`, bis 100 MiB) und in der
Eintragsansicht der Erweiterung (bis 40 MiB), verschlüsselt auf deinem Gerät.
Der Rest ist nicht in der Alpha; alles davon ist geplant; siehe
[Roadmap](../../../ROADMAP.md).


### Welche Browser werden unterstützt?

Chrome/Chromium ab Version 121 und Firefox ab Version 140, wie im Manifest der
Erweiterung angegeben. Die Alpha wurde in Chromium getestet; Firefox mit dem
echten Client wurde nicht erneut getestet.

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
