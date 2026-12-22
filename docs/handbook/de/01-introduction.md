# 1. Einführung

## Was PassReach ist

PassReach ist ein quelloffener Passwort-Manager, den du selbst betreibst. Ein
kleiner Server (`passreachd`) läuft auf einem Rechner, über den du die
Kontrolle hast, zum Beispiel auf einem Heimserver. Deine Geräte (der
Kommandozeilen-Client `passreach` und die Browser-Erweiterung für Chromium und
Firefox) halten den Tresor verschlüsselt und synchronisieren ihn über diesen
Server.

Was PassReach von anderen unterscheidet: **Der Tresor bleibt verschlossen,
und jede Manipulation fällt auf, selbst wenn jemand in deinen eigenen Server
einbricht.** Außerdem bleiben Daten, die heute aufgezeichnet werden, auch gegen
einen künftigen Quantencomputer geschützt. Alles wird auf deinen Geräten
verschlüsselt und signiert. Der Server speichert Chiffrat und signierte
Protokolle; er hat nie einen Schlüssel, der deinen Tresor öffnet.

PassReach entsteht in zwei Wellen:

- **Welle A**: der Kern, der Server, ein Admin-Werkzeug, die CLI, die
  Browser-Erweiterung und der Betrieb.
- **Welle B**: eine Android-App.

Geteilte Tresore (für eine Familie) und die Version 1.0 kommen danach.
Einzelheiten stehen in der [Roadmap](../../../ROADMAP.md) (Englisch).

## Das Bedrohungsmodell in einfachen Worten

Das vollständige Bedrohungsmodell steht in
[`spec/threat-model.md`](../../../spec/threat-model.md) (Englisch) und in
[`docs/02-bedrohungsmodell.md`](../../02-bedrohungsmodell.md). Kurz gesagt:
Das fertige PassReach soll dich vor diesen Angreifern schützen:

| Wer | Was PassReach leisten soll |
|---|---|
| **Jemand, der deinen Server kontrolliert** (ein Einbrecher, eine gestohlene Festplatte oder Sicherung, ein unredlicher Hoster) | Er erfährt keine Inhalte deiner Einträge und so wenig Metadaten wie möglich. Er kann deine Einträge nicht ändern, vertauschen, einschleusen, löschen oder auf einen alten Stand zurücksetzen, ohne dass deine Geräte es merken. Er kann keine eigenen Schlüssel oder Geräte einschmuggeln. |
| **Jemand, der heute deinen Datenverkehr aufzeichnet und später einen Quantencomputer hat** | Alles, was länger als eine Sitzung lebt, ist hybrid verschlüsselt: mit einem klassischen Verfahren *und* einem Post-Quanten-Verfahren, nie schwächer als eines von beiden. |
| **Eine bösartige Webseite** | Logins werden nur in die Seite gefüllt, zu der sie gehören, und nur nach einer Aktion von dir in der eigenen Oberfläche der Erweiterung. |
| **Jemand, der ein gesperrtes Gerät stiehlt** | Ein gesperrtes Gerät gibt ohne dein Master-Passwort nichts preis. |

Wogegen PassReach **nicht** schützen will (Nicht-Ziele):

- Schadsoftware auf einem Gerät, während es **entsperrt** ist (ein
  Keylogger, Schadsoftware mit Root-Rechten). Das kann kein
  Passwort-Manager in Software; PassReach hält nur die Zeitfenster kurz
  (automatisches Sperren).
- Vor deinem eigenen Server zu verbergen, **dass** und wann du PassReach
  benutzt.
- Jemanden, der dich zwingt, dein Passwort herauszugeben.
- Ein schwaches Master-Passwort, *wenn der Angreifer auch deinen Account
  Secret Key hat*. Dann steht ihm nur noch die Stärke der
  Schlüsselableitung (Argon2id) im Weg.
- Einen Server, der einfach den Dienst verweigert. Deine Geräte sollen für
  diesen Fall eine lokale Kopie behalten (geplant, siehe unten).

Zwei Geheimnisse schützen dein Konto: dein **Master-Passwort**, das du im Kopf
hast, und dein **Account Secret Key**, ein langer Zufallsschlüssel, den deine
Geräte speichern und der in deinem **Notfallkit** steht. Eine Kopie der
Server-Datenbank allein nützt nichts, um dein Passwort zu erraten, denn jeder
Rateversuch braucht zusätzlich den Account Secret Key.

## Was die Alpha kann

Das beschreibt 0.2.0-alpha.1 mit Stand vom 22.12.2026.

- **Server** `passreachd`: signiert jede Antwort mit einem hybriden Schlüssel
  (ML-DSA-87 + ECDSA P-384), hält Zustand und Anhänge in SQLite, prüft die
  Signaturen der Clients, gibt Einladungen zur einmaligen Nutzung aus und
  setzt Ratenbegrenzungen durch. Dazu verschlüsselte Sicherungen, das
  Zurückspielen, eine Selbstprüfung und ein Installationsskript für Docker mit
  Tailscale ([Kapitel 3](03-server.md#betrieb-als-dienst)).
- **CLI** `passreach`: ein Konto anlegen, Geräte per Pairing oder mit dem
  Kit-Link hinzufügen, alle Eintragsarten, Suche, Einmal-Codes, Anhänge,
  Import und Export, Bericht über schwache Passwörter, Verlauf der Einträge,
  eine Sitzung (`unlock`) und eine interaktive `shell`
  ([Kapitel 5](05-cli.md)).
- **Browser-Erweiterung** (Chromium und Firefox): ein Konto anlegen oder
  anmelden, Logins und Einmal-Codes füllen, neue Logins zum Speichern
  anbieten, den Tresor bearbeiten, Passkeys auf Websites, Generator, Import und
  verschlüsselter Export, Geräte ([Kapitel 6](06-extension.md)).
- **Offline**: Der Tresor bleibt verschlüsselt auf dem Gerät. Du kannst ohne
  Server entsperren, lesen und ändern; Änderungen werden später gesendet. Ein neu
  hinzugefügtes Gerät muss vorher einmal synchronisieren.
- **Geräte**: ein verlorenes Gerät entfernen, die Kontoschlüssel ersetzen,
  einen Wiederherstellungs-Code für ein vergessenes Master-Passwort einrichten
  ([Kapitel 8](08-security-guide.md#wenn-ein-gerät-verloren-geht)).

## Was die Alpha nicht kann

Das sind die bekannten Lücken und Abweichungen, am 22.12.2026 am Code
geprüft. Das Arbeitsprotokoll ist [`docs/STATUS.md`](../../STATUS.md)
(Englisch).

**Nicht geprüft**

- Es gab kein externes Audit.
- Die seit dem 14.12.2026 zusammengeführten Teile (Server, Client,
  Synchronisation, CLI, Erweiterung) hatten ihre Kritikrunden und
  Sicherheitsprüfungen noch nicht.
- Den Testserver, der die Clients absichtlich angreift (T-01), und den
  Dauertest über 24 Stunden (T-02) gibt es noch nicht. Der volle Prüflauf
  (`just ci`, mit Coverage und kurzem Fuzzing der Kern-Parser) lief am
  15.12.2026 durch. Die Parser für importierte Dateien werden nicht gefuzzt.

**Kann dich Daten oder den Zugang kosten**

- **Nach dem Zurückspielen einer Sicherung lehnen Geräte, die neuere
  Änderungen kennen, den Server ab** („Server nicht vertrauenswürdig“), statt
  diese Änderungen erneut zu senden. Sie lassen sich nicht entsperren, solange
  dieser Server erreichbar ist. Der Ausweg steht in
  [Kapitel 12](12-live-phase.md#wenn-der-server-verloren-ist).
- Ist `passreachd` angehalten, während `tailscale serve` noch für ihn antwortet,
  arbeiten die Geräte nicht offline weiter, sondern verweigern das Entsperren
  ([Kapitel 7](07-sync-and-devices.md#offline)).
- **Ein neu hinzugefügtes Gerät lässt sich erst offline entsperren, wenn es einmal
  synchronisiert hat.** Das gilt nach dem Anmelden mit dem Kit-Link, nach dem
  Pairing und nach der Wiederherstellung. Führe auf jedem neuen Gerät einmal
  `passreach sync` aus (Erweiterung: **Jetzt synchronisieren**)
  ([Kapitel 7](07-sync-and-devices.md#offline)).
- Eine Sicherung des Servers fasst höchstens 64 MiB. Mit großen Anhängen
  schlägt sie fehl.
- Ändern zwei Geräte denselben Wert, bleiben beide Werte erhalten, aber noch
  kein Programm kann den Konflikt zeigen oder auflösen
  ([Kapitel 7](07-sync-and-devices.md#konflikte)).
- Ein Export enthält den Inhalt von Anhängen nicht, nur ihre Namen und Größen;
  der Export nennt sie.

**Abweichungen vom Sicherheitsentwurf**

- Auf Linux, und in der Browser-Erweiterung auf jedem System, liegt der
  **Account Secret Key ohne Schutz durch das Betriebssystem** auf der Platte.
  Wer die Dateien deines Benutzers lesen kann, kann ihn lesen; dann schützt
  dich nur noch dein Master-Passwort. Auf macOS nutzt die CLI den
  Anmelde-Schlüsselbund.
- Ohne [Seed-Schlüssel](03-server.md#der-seed-schlüssel) liegt der
  **Signaturschlüssel des Servers unverschlüsselt** auf der Platte. Beide
  Installationsskripte richten einen ein.
- `passreachd` hat kein eigenes TLS und lauscht nur auf Loopback. HTTPS kommt
  von `tailscale serve`; für diese Verbindung sorgt PassReach nicht selbst für
  hybride Post-Quanten-Verschlüsselung.
- Das Master-Passwort wird **nicht normalisiert** (NFKC). Verwende nur
  einfache Buchstaben, Ziffern und ASCII-Zeichen, keine Umlaute oder Akzente.
- JavaScript-Kopien des Master-Passworts in der Erweiterung lassen sich nicht
  löschen.
- Einstellungen wie die Sperrzeit gelten nur, bis der Browser oder der
  Hintergrund der Erweiterung neu startet; danach gelten wieder die
  Vorgaben (Sperren nach 15 Minuten, Zwischenablage leeren nach 30 Sekunden).

**Noch nicht gebaut** (geplant, siehe [Roadmap](../../../ROADMAP.md))

- Entsperren mit PIN oder Passkey; ein QR-Code für das Pairing; geteilte
  Tresore; Karten und Identitäten in Formulare füllen; die Android-App; ein
  Konto auf eine andere Serveradresse umziehen; signierte Releases und Einträge
  in den Stores.

**Weniger getestet**

- Firefox mit dem echten Client hat seinen automatischen Test am 14.12.2026
  bestanden; der Test braucht einen laufenden Server und gehört nicht zu
  `just ci`. Edge, Brave und Vivaldi wurden nicht getestet.

## Lizenzen

PassReach ist je Komponente lizenziert, wie in Entscheidung D-01
([`docs/06-entscheidungen.md`](../../06-entscheidungen.md)) festgelegt und in
[`REUSE.toml`](../../../REUSE.toml) festgehalten. Die Lizenztexte liegen in
[`LICENSES/`](../../../LICENSES/).

| Teil | Lizenz |
|---|---|
| Server: `crates/pr-server` (`passreachd`), `crates/pr-admin` (`passreach-admin`) | AGPL-3.0-or-later |
| Kern-Crates (`crates/pr-*` außer den beiden oben), die CLI (`crates/pr-cli`), die Browser-Erweiterung (`apps/extension`), Werkzeuge (`tools/`), Spikes | MPL-2.0 |
| Spezifikation (`spec/`) und Dokumentation (`docs/`, `README.md`, `README.de.md`, `CONTRIBUTING.md`, `SECURITY.md`, `GOVERNANCE.md`, `ROADMAP.md`, `CHANGELOG.md`, `.github/pull_request_template.md`) | CC-BY-4.0 |
| `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1) | CC-BY-4.0 |
| Mitgelieferte Schriften in `design/fonts/` | OFL-1.1 |
| Phosphor-Icons in `design/icons/` | MIT |
| Testvektoren Dritter (Wycheproof; NIST ACVP; IETF-RFC-Vektoren) | Apache-2.0; NIST-Software; LicenseRef-IETF-Trust-Legal-Provisions |

Jede Quelldatei trägt ihren eigenen SPDX-Kopf; `reuse lint` prüft das.

## Wie es weitergeht

- PassReach bauen: [Kapitel 2](02-installation.md).
- Mit deinen eigenen Passwörtern starten: [Kapitel 12](12-live-phase.md).
- Den Entwurf verstehen: [`docs/architecture/overview.md`](../../architecture/overview.md)
  (Englisch).
