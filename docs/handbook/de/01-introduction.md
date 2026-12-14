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

Die Alpha 0.1.0-alpha.1 (14.12.2026) ist die erste Version, die du von Anfang
bis Ende betreiben kannst. Im Alpha-Testlauf vom 14.12.2026 hat Folgendes
funktioniert:

- **Server** `passreachd`: signiert jede Antwort mit einem hybriden Schlüssel
  (ML-DSA-87 + ECDSA P-384), hält seinen Zustand in SQLite, prüft die
  Signaturen der Clients, gibt Einladungen zur einmaligen Nutzung aus und
  setzt Ratenbegrenzungen durch.
- **CLI** `passreach`: ein Konto anlegen (`init`), sich auf einem zweiten
  Gerät mit dem Kit-Link anmelden (`login`), Logins hinzufügen, auflisten,
  suchen, anzeigen, bearbeiten, kopieren und löschen, Passwörter erzeugen,
  synchronisieren, dazu eine interaktive `shell`.
- **Zwei Geräte**: Eine Änderung auf einem CLI-Gerät kommt nach `sync` auf
  einem anderen an.
- **Browser-Erweiterung** (in Chromium getestet): mit dem Kit-Link anmelden,
  die Einträge auflisten, suchen, einen Eintrag anzeigen, das Popup mit
  Strg+Umschalt+L / ⌘⇧L öffnen und Benutzername und Passwort mit der
  Eingabetaste in ein Anmeldeformular füllen.

## Was die Alpha nicht kann

Das sind die bekannten Lücken und Abweichungen der Alpha, aus
[`docs/STATUS.md`](../../STATUS.md) (Abschnitt „Alpha sprint“) und
[`docs/START.md`](../../START.md). Ihretwegen gilt die Regel „nur Testdaten“.

**Nicht geprüft**

- Kein externes Audit. Keine Sicherheitsprüfung und keine Kritikrunde für den
  Code, der im Alpha-Sprint zusammengeführt wurde. Der volle CI-Lauf
  (`just ci`), Fuzzing und Coverage wurden auf diesem Stand nicht ausgeführt.

**Abweichungen vom Sicherheitsentwurf**

- Die Clients prüfen die **Signaturen der Server-Antworten noch nicht**. Sie
  prüfen nur, ob die Identität des Servers (`server_id`) zu der in der
  Einladung oder im Kit passt.
- Der **Account Secret Key liegt als einfache Datei** mit den Rechten 0600 in
  `<data-dir>/slots/`, nicht im Schlüsselbund des Betriebssystems. Wer deine
  Dateien lesen kann, kann ihn lesen.
- Der **Signaturschlüssel des Servers liegt unverschlüsselt** in seiner
  Datenbank, nur durch die Dateirechte 0600 geschützt.
- **Nur HTTP auf localhost, kein TLS.** Der Server weigert sich, auf etwas
  anderem als einer Loopback-Adresse zu lauschen.
- In der Erweiterung läuft Argon2id je Ableitung in einer frischen
  WebAssembly-Instanz (ADR 0544); JavaScript-Kopien des Passworts lassen
  sich nicht löschen.
- Das Master-Passwort wird **nicht normalisiert** (NFKC). Verwende in
  Test-Master-Passwörtern keine Zeichen außerhalb von ASCII.
- Die Browser-Erweiterung leert die Zwischenablage nach dem Kopieren nicht.

**Fehlende Speicherung auf dem Gerät**

- Die Clients halten den Tresor nicht auf der Festplatte. Zum Entsperren
  brauchst du den Server. Änderungen, die beim Ende eines Prozesses noch nicht
  synchronisiert sind, gehen verloren (die CLI synchronisiert nach `add`,
  `edit` und `rm` automatisch).
- Die Erweiterung hält das Konto nur im Arbeitsspeicher. Nach einem Neustart
  des Browsers oder einem Neuladen der Erweiterung musst du dich neu anmelden.
- Einzelne CLI-Befehle melden sich jedes Mal beim Server an, außer eine
  Sitzung läuft (`passreach unlock`); damit behält der Server seine
  Standard-Ratenlimits.
- Anhänge: Die Erweiterung schickt Dateien bis 40 MiB (die CLI bis 100 MiB).

**Noch nicht gebaut** (alles geplant, siehe [Roadmap](../../../ROADMAP.md))

- Entsperren mit PIN oder Passkey; Pairing in der Erweiterung und ein QR-Code
  für den Pairing-Link (die CLI kann Pairing schon); Codes (TOTP); Teilen; Import und Export;
  Schlüsselrotation; neue Logins von einer Webseite speichern; Füllen in
  iframes und im Shadow DOM; das Admin-Werkzeug (`passreach-admin` gibt nur
  seine Version aus); ein druckbares Notfallkit; `passreach doctor`; die
  Android-App.

**Nicht erneut getestet**

- Firefox mit dem echten Client wurde im Alpha-Lauf nicht erneut getestet.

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
- Den Entwurf verstehen: [`docs/architecture/overview.md`](../../architecture/overview.md)
  (Englisch).
