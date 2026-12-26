# 3. Den Server betreiben

`passreachd` ist der PassReach-Server. Er speichert die verschlüsselten
Tresore und die signierten Kontoketten aller Konten darauf, signiert jede
seiner Antworten und gibt Einladungen aus. Einen Schlüssel, der einen Tresor
öffnet, sieht er nie.

> **Grenzen der Alpha.** `passreachd` lauscht nur auf Loopback und hat kein
> eigenes TLS; andere Geräte erreichen ihn über `tailscale serve`. Ohne
> Seed-Schlüssel liegt sein Signaturschlüssel unverschlüsselt auf der Platte
> (siehe [Der Seed-Schlüssel](#der-seed-schlüssel)). Agenten des Projekts haben den
> Code bis zum 24.12.2026 mehrmals unabhängig von seinen Autoren geprüft; ein
> externes Audit gab es nicht.

## Den Server starten

```sh
passreachd --data ~/passreach-test/server --new-invite
```

Ausgabe beim ersten Start (Kennungen gekürzt):

```
passreachd 0.2.0-alpha.1
data       /path/to/passreach-test/server
base URL   http://127.0.0.1:8787
server_id  983b8f41…98a63ff
fingerprint TA5Y6QONHGE7TRLEIXXQJY5MXZXN6JCO43WMFZ4UPNNXZ6MKMP7Q
invite     a37edb42…da64573
valid      7 days, for one account
link       passreach:invite?u=http%3A%2F%2F127.0.0.1%3A8787&f=TA5Y6QON…MKMP7Q&t=UN7NWQTQ…DNGIVZQ
Ctrl-C or SIGTERM stops the server (in-flight requests finish first).
```

| Zeile | Bedeutung |
|---|---|
| `data` | das verwendete Datenverzeichnis |
| `base URL` | die Adresse, mit der sich Clients verbinden |
| `server_id` | die Identität des Servers: der Hash seines öffentlichen Signaturschlüssels, hexadezimal. Sie bleibt gleich, solange das Datenverzeichnis erhalten bleibt. |
| `fingerprint` | dieselbe Identität so, wie Nutzer sie bei `passreach init` sehen (Base32, der `f=`-Wert des Links). Gib sie ihnen über einen zweiten Kanal. |
| `invite` | das Einladungs-Token (nur mit `--new-invite`) |
| `valid` | wie lange die Einladung gilt (nur mit `--new-invite`) |
| `link` | der Einladungslink für die Person, die ein Konto anlegt (nur mit `--new-invite`) |

Der Server läuft im Vordergrund. **Strg-C** oder `SIGTERM` (das senden systemd und launchd beim Stoppen) beendet ihn geordnet (Exit-Status 0): Er nimmt keine Verbindungen mehr an, lässt laufende Anfragen bis zu 3 Sekunden zu Ende laufen und schließt ruhende Verbindungen. Jede Änderung wird in die Datenbank geschrieben, bevor der Server sie bestätigt; eine abgeschlossene Anfrage geht also nie verloren. Lässt sie sich nicht schreiben (Festplatte voll), bekommt der Client einen Fehler, der Server vergisst die Änderung, und der Client sendet sie später erneut. Offene Live-Sync-Ströme werden getrennt; die Clients verbinden sich selbst neu. Jede Antwort trägt `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` und eine `Content-Security-Policy`, die nichts erlaubt; Browser und Proxys speichern oder zeigen Server-Antworten also nie an. Abgelaufene Sitzungen, Enroll-Tokens und Challenges werden bei der nächsten Anmeldung aus der Datenbank entfernt; eine laufende Wiederherstellungs-Anmeldung (Enroll-Token) übersteht einen Neustart.

## Optionen

`passreachd` hat keine Konfigurationsdatei; alles wird auf der
Kommandozeile eingestellt.

| Option | Standard | Bedeutung |
|---|---|---|
| `--data DIR` | (Pflicht) | Datenverzeichnis. Wird angelegt, falls es fehlt (Rechte 0700). |
| `--port N` | `8787` | TCP-Port auf 127.0.0.1. |
| `--listen ADDR` | `127.0.0.1:8787` | Adresse und Port, zum Beispiel `127.0.0.1:9000` oder `[::1]:8787`. **Muss eine Loopback-Adresse sein**; alles andere wird abgelehnt. |
| `--new-invite` | aus | Beim Start eine neue Einladung erzeugen und ihren Link ausgeben. |
| `--no-request-log` | aus | Das Anfrageprotokoll abschalten. Standardmäßig schreibt passreachd je Anfrage eine Zeile nach stderr, zum Beispiel `ts=1765700000 event=request method=PUT path=/v1/pairing/{id}/hello status=200 ms=2 source=127.0.0.1`. Sie enthält keine Geheimnisse: keine Header, Tokens, Inhalte oder Query-Strings; Kennungen im Pfad (Pairing-Postfächer, Tresore, Blobs) erscheinen als `{id}`. |
| `--no-rate-limits` | aus | Die Ratenbegrenzung abschalten. Nur für Tests, nicht empfohlen: `passreach unlock` macht es überflüssig; siehe [Ratenbegrenzung](#ratenbegrenzung). |
| `--seed-key DATEI` | keiner | Schlüsseldatei, mit der der Signaturschlüssel des Servers in der Datenbank verschlüsselt wird; siehe [Der Seed-Schlüssel](#der-seed-schlüssel). Wird auch aus dem systemd-Credential `passreachd-seed-key` gelesen. |
| `--trusted-proxy` | aus | Das Programm, das sich von Loopback verbindet, ist ein Reverse-Proxy, der `X-Forwarded-For` setzt (`tailscale serve` tut das). Ratenbegrenzung, Anfrageprotokoll und Sicherheitsereignisse verwenden dann die Adresse des Clients (den letzten Eintrag des Headers) statt `127.0.0.1`. Die Installationsskripte setzen die Option. Nicht verwenden, wenn sich andere Programme direkt verbinden: Sie könnten jede Adresse vorgeben. |
| `-h`, `--help` | | Die Aufrufzeile ausgeben und mit Status 2 enden. |

`--port` und `--listen` setzen beide den Port; die zuletzt angegebene Option
gewinnt.

Beispiel für eine abgelehnte Adresse:

```
$ passreachd --data ~/passreach-test/server --listen 0.0.0.0:8787
--listen 0.0.0.0:8787: passreachd listens on loopback only (it has no TLS; put a reverse proxy in front of it)
```

Unterbefehle für Sicherungen (siehe [Sicherungen](#sicherungen)):

```
passreachd backup-key --out SCHLÜSSELDATEI
passreachd backup --data DIR --key SCHLÜSSELDATEI --out DATEI [--seed-key DATEI]
passreachd restore --from DATEI --key SCHLÜSSELDATEI --data DIR [--seed-key DATEI]
```

### Exit-Status

| Status | Wann |
|---|---|
| 0 | mit Strg-C oder SIGTERM beendet |
| 1 | der Server konnte nicht starten oder ist im Betrieb gescheitert, zum Beispiel `passreachd: cannot start: Address already in use (os error 48)` |
| 2 | ein Fehler in der Kommandozeile, auch `--help` |

## Das Datenverzeichnis

```
<data>/
  passreachd.sqlite3        the database (mode 0600)
  passreachd.sqlite3-wal    SQLite write-ahead log
  passreachd.sqlite3-shm    SQLite shared memory
  passreachd.lock           gehalten, solange passreachd läuft
  passreachd-backup.lock    gehalten während einer Sicherung oder eines Exports
  passreachd-before-v3.sqlite3  Kopie von vor einem Upgrade, nach 14 Tagen gelöscht
```

`passreachd.sqlite3` ist die Datenbank (Rechte 0600), die beiden anderen
Dateien sind das Write-Ahead-Log und der gemeinsame Speicher von SQLite.

Die Datenbank enthält:

- den **Signaturschlüssel** des Servers (ein hybrider Schlüssel aus
  ML-DSA-87 + ECDSA P-384), der beim ersten Start entsteht. Mit einem
  [Seed-Schlüssel](#der-seed-schlüssel) liegt er verschlüsselt darin; ohne
  liegt er unverschlüsselt darin, nur durch die Dateirechte geschützt, und wer
  diese Datei kopiert, kann sich als dein Server ausgeben.
- den Zustand des Servers: Konten, ihre signierten Kontoketten, die
  verschlüsselten Tresor-Datensätze, Geräte, Sitzungen und Einladungen. Bevor
  eine Änderung bestätigt wird, wird der ganze Zustand als ein Schnappschuss
  geschrieben. Von Einladungs-Tokens liegt nur ein Hash darin. Sicherheitsereignisse
  werden nach 400 Tagen gelöscht. Ältere Fassungen eines Datensatzes und alte
  Commits bleiben vorerst erhalten und zählen zum Kontingent des Kontos: Ein
  neues Gerät braucht sie noch, um sich anzumelden.
- **Anhänge**: die verschlüsselten Dateien, die Clients hochladen, je eine
  Zeile, geschrieben beim Abschluss des Uploads und auf das Kontingent des
  Kontos angerechnet (1 GiB je Konto für Tresordaten und Anhänge zusammen;
  darüber bekommen Uploads `QuotaExceeded`). Ihre Schlüssel hat der Server nie.

Die Datenbank enthält keine Inhalte von Einträgen in lesbarer Form, behandle
sie aber trotzdem als vertraulich (siehe
[Kapitel 8](08-security-guide.md#was-der-server-sieht-und-was-nicht)).

Behalte das Datenverzeichnis, solange du die Konten behalten willst. Löschst
du es, bekommt der Server beim nächsten Start eine neue Identität, und jeder
Client, der die alte kannte, verweigert die Verbindung.

## Einladungen

Ein Konto lässt sich nur mit einer Einladung des Servers anlegen.

- Starte den Server mit `--new-invite`, um **eine** Einladung zu erzeugen.
  Für die nächste startest du ihn wieder mit `--new-invite`; jeder Start mit
  dieser Option fügt eine Einladung hinzu.
- Jede Einladung reicht für **genau ein Konto**. Wird sie ein zweites Mal
  benutzt, scheitert das mit `InviteUsed`.
- Einladungen laufen nach **7 Tagen** ab (`passreach-admin invite create
  --expires-days N` setzt eine andere Frist). Unbenutzte Einladungen überstehen
  Neustarts.
- Der Link hat die Form
  `passreach:invite?u=<server address>&f=<server fingerprint>&t=<token>`,
  also Server-Adresse, Fingerabdruck des Servers und Token. Der Teil `f` ist
  der Fingerabdruck, den der Client anzeigt und dich bestätigen lässt.

Gib den Einladungslink nur der Person, für die er gedacht ist, und zwar über
einen Weg, dem du vertraust. Damit sie den Fingerabdruck unabhängig prüfen
kann, sag ihr den Wert `f` auf einem zweiten Weg (zum Beispiel persönlich);
der Client zeigt bei `init` denselben Wert.

### Einladungen mit passreach-admin verwalten

`passreach-admin` arbeitet direkt auf dem Datenverzeichnis. Befehle, die
etwas ändern, verweigern die Arbeit, solange `passreachd` auf diesem
Verzeichnis läuft (er hält `passreachd.lock`): Server anhalten, Befehl
ausführen, Server wieder starten. Auflisten geht auch bei laufendem Server.

```sh
passreach-admin --data DIR invite create [--for NAME] [--expires-days N] [--url URL] [--seed-key FILE]
passreach-admin --data DIR invite list
passreach-admin --data DIR invite revoke ID
passreach-admin --data DIR accounts list
passreach-admin --data DIR accounts quota ID MIB
passreach-admin --data DIR accounts delete ID [--yes]
passreach-admin --data DIR accounts export ID --key KEYFILE --out FILE [--seed-key FILE]
passreach-admin --data DIR accounts reopen ID|all [--yes]
passreach-admin --data DIR server info [--seed-key FILE]
passreach-admin --data DIR backup --key KEYFILE --out FILE [--seed-key FILE]
passreach-admin --data DIR doctor [--seed-key FILE] [--backups DIR] [--upstream ADDR] [--no-tailscale]
```

- `invite create` gibt Kennung, Token und Link der Einladung **einmal** aus.
  `--url` setzt die echte Serveradresse in den Link (zum Beispiel
  `--url https://<rechner>.<tailnet>.ts.net`); Vorgabe `http://127.0.0.1:8787`.
  Sie läuft nach 7 Tagen ab; `--expires-days` setzt 1 bis 3650. `--for NAME` vermerkt, für wen die
  Einladung ist (höchstens 64 Zeichen; nur das Admin-Werkzeug zeigt den
  Vermerk, Clients sehen ihn nie). Eine Einladung legt ein Konto an; gib
  also jeder Person ihre eigene Einladung: Mehrere Personen können je ein
  eigenes Konto auf einem Server haben.
- `invite list` zeigt Kennung, Ablauf, Zustand (`open`, `expired`, `used`),
  für wen sie ist und das Konto, das sie benutzt hat; nie das Token.
- `invite revoke ID` entfernt eine unbenutzte Einladung (die Kennung oder
  ihre ersten 4 oder mehr Hex-Ziffern). Benutzte Einladungen bleiben.
- `accounts list` zeigt Konto-ID, Anlagezeit (wie vom Client angegeben),
  Geräte (aktiv/alle), Tresore und für wen die Einladung war; keine
  Schlüssel oder Umschläge.
- `accounts quota ID MIB` setzt das Speicherkontingent eines Kontos in MiB
  (1 bis 1048576); `accounts list` zeigt es. Darüber hinaus werden neue
  Commits und Anhänge mit `QuotaExceeded` abgelehnt; Gespeichertes bleibt.
- `accounts delete ID` zeigt, was gelöscht würde (Geräte, Tresore, für wen).
  Mit `--yes` löscht es das Konto (ID oder ihre ersten 4 oder mehr
  Hex-Ziffern) mit **allen** Daten: Kette, Umschläge, Geräte, Tresore mit
  allen Commits und Records, Anhänge, Sitzungen, Audit-Ereignisse und die
  Einladung, die es angelegt hat. Danach wird die Datenbankdatei ohne das
  Konto neu geschrieben. Rückgängig machen lässt sich das nur mit einer vorher
  erstellten Sicherung; solche Sicherungen enthalten das Konto, bis sie gelöscht
  werden. Vorher den Server anhalten.
- `accounts reopen ID|all --yes` beendet nach einem `passreachd restore` die
  Wiederherstellungsphase eines Kontos oder aller Konten; ohne `--yes` zeigt es,
  von wann die Sicherung ist und welche Geräte noch fehlen (siehe
  [Sicherungen](#sicherungen)); `accounts list` zeigt sie als `restoring`.
- `accounts export ID --key KEYFILE --out FILE` zieht eine Person auf einen
  eigenen Server um: Es schreibt eine verschlüsselte Kopie dieses Servers,
  die nur dieses Konto enthält (gleiche Server-Identität, seine Tresore und
  Anhänge). Den Schlüssel erzeugst du mit `passreachd backup-key --out
  KEYFILE`; auf dem neuen Rechner `passreachd restore --from FILE --key
  KEYFILE --data NEUESVERZ` ausführen und dort `passreachd` starten. Die
  Geräte des Kontos arbeiten weiter, sobald ihre Serveradresse auf den neuen
  Rechner zeigt; der Fingerabdruck bleibt gleich. Der Tresorinhalt bleibt in
  der Datei Ende-zu-Ende verschlüsselt, die Datei ist zusätzlich mit dem
  Schlüssel versiegelt: FILE und KEYFILE getrennt aufbewahren. Geht auch
  bei laufendem Server. Nach einem gelungenen Umzug kannst du das Konto auf
  dem alten Server mit `accounts delete` löschen.
- `server info` zeigt die Server-ID (den Fingerabdruck, den die Clients
  festhalten), die Version und die Schemaversion der Datenbank.
- `backup` entspricht `passreachd backup` (siehe [Sicherungen](#sicherungen)).
- `doctor` prüft den Server und gibt je Prüfung eine Zeile aus, bei jedem
  Problem mit einer Zeile `fix:` (siehe unten). Er liest nur und läuft neben
  dem Server.
- `passreach-admin BEFEHL --help` erklärt jeden Befehl.

#### Den Server prüfen: passreach-admin doctor

```sh
sudo passreach-admin --data /var/lib/passreach/data doctor --seed-key /etc/passreach/seed-key
```

| Prüfung | `ok`, wenn | Sonst |
|---|---|---|
| `permissions` | Datenverzeichnis und Datenbank sind für Gruppe und andere gesperrt | FAIL; Abhilfe: `chmod 700 DIR && chmod 600 DIR/passreachd.sqlite3*` |
| `database` | die Integritätsprüfung von SQLite besteht | FAIL; Abhilfe: Server anhalten und die neueste Sicherung zurückspielen |
| `schema` | die Schemaversion ist die dieses Release | älter: WARN (passreachd migriert beim nächsten Start); neuer: FAIL (passendes `passreach-admin` installieren) |
| `state` | der gespeicherte Serverzustand lädt (zeigt Konten und Einladungen) | FAIL; Sicherung zurückspielen |
| `server key` | verpackt gespeichert und `--seed-key` öffnet ihn | unverpackt: WARN (passreachd mit Seed-Schlüssel starten, er verpackt beim Start); verpackt ohne `--seed-key`: nicht geprüft; falscher Schlüssel: FAIL |
| `old copy`, `leftovers` | erscheint nur, wenn es eine gibt: die Kopie von vor einem Upgrade (nach 14 Tagen gelöscht) oder Dateien einer abgebrochenen Sicherung: Klartext im Datenverzeichnis, eine unfertige `*.tmp-*` im Sicherungsverzeichnis (sie zählt nie als Sicherung) | leftovers: WARN; Abhilfe: eine Sicherung erstellen, sie löscht beides |
| `backups` | die neueste Sicherung in `--backups DIR` (Vorgabe `/var/backups/passreach`) ist höchstens 2 Tage alt | älter als 2 Tage: WARN, älter als 7 Tage oder keine: FAIL; Abhilfe: `passreachd-backup.timer` prüfen |
| `disk space` | mindestens 1 GiB frei | unter 1 GiB: WARN, unter 100 MiB: FAIL |
| `passreachd` | auf `--upstream` (Vorgabe `127.0.0.1:8787`) lauscht etwas | FAIL; Abhilfe: `systemctl status passreachd` |
| `tailscale serve` | `tailscale serve status` leitet an den Upstream weiter | keine Antwort: WARN; keine Regel: FAIL mit dem nötigen `tailscale serve`-Befehl. `--no-tailscale` lässt sie aus. |

Auf einem mit `deploy/install.sh` eingerichteten Server führt
`sudo passreach-admin-svc doctor` ihn als Dienstbenutzer mit übergebenem
Seed-Schlüssel aus; die Prüfung des Serverschlüssels läuft dann ohne
`--seed-key`.

Sicherungen werden an ihrem Inhalt erkannt (Kopf `PRDBAK2`, bei älteren `PRDBAK1`), nicht am
Namen. Der Exit-Status ist 1, wenn eine Prüfung fehlschlägt; Warnungen
zählen nicht. Der unverpackte Serverschlüssel wird nie gelesen: geprüft wird
nur seine Länge.

## Ports und Netzwerk

- `passreachd` bindet sich nur an eine Loopback-Adresse, standardmäßig
  `127.0.0.1:8787`.
- `passreachd` selbst hat kein TLS. Damit andere Geräte ihn erreichen, setzt
  du `tailscale serve` davor (HTTPS durch Tailscale, nur im Tailnet; siehe
  [Betrieb als Dienst](#betrieb-als-dienst)). Das hybride TLS des Entwurfs
  ist weiter geplant (siehe [Roadmap](../../../ROADMAP.md)).
- Erweiterung und CLI sprechen einfaches HTTP nur mit
  `localhost`/`127.0.0.1`. Ohne `tailscale serve` (oder ein anderes vorgeschaltetes
  HTTPS) müssen sie auf demselben Rechner laufen wie der Server.

Um zwei Server nebeneinander zu betreiben (etwa für Tests), gib jedem ein
eigenes `--data`-Verzeichnis und einen eigenen `--port`.

## Ratenbegrenzung

Standardmäßig setzt der Server die Ratenbegrenzungen aus `spec/api.md` §1.6
durch:

| Begrenzung | Wert |
|---|---|
| Anfragen ohne Anmeldung je Quelladresse | 30 pro Minute |
| Anmeldung (`auth/*`) und Wiederherstellung je Gerät oder Konto und Quelle | 10 pro Minute; danach eine Sperre, die sich von 60 s bis auf 15 Minuten verdoppelt |
| Anfragen je angemeldetem Gerät | 600 pro Minute |
| gescheiterte Token-Authentifizierungen je Quelle | 30 pro Minute |
| `POST /v1/pairing` | 10 je Gerät und Stunde (immer aktiv) |

Alle Quellen zusammen bekommen vor der Anmeldung höchstens 1200 signierte
Antworten pro Minute. Der Server hält außerdem höchstens 512 Verbindungen,
schließt stumme und begrenzt den Speicher für Anfragen, die gerade eintreffen.

**Lass die Begrenzung an.** Jeder einzelne CLI-Befehl ohne Sitzung meldet
sich neu an; mit den Standardgrenzen sperrt dich der Server nach etwa fünf
solchen Befehlen in einer Minute aus (`RateLimited` mit `PASSREACH_DEBUG=1`).
Führe zuerst `passreach unlock` aus: Es öffnet eine CLI-Sitzung
([Kapitel 5](05-cli.md#unlock)), und Lesebefehle nutzen sie dann ohne neue
Anmeldung (getestet: 30 Befehle hintereinander gegen einen Server mit
Standardgrenzen). `--no-rate-limits` ist nicht mehr nötig und nicht empfohlen;
es nimmt den Schutz gegen Passwort-Raten.

## Der Seed-Schlüssel

Mit einem Seed-Schlüssel liegt der Signaturschlüssel verschlüsselt in der
Datenbank (ADR 0694). Erzeuge ihn einmal, bewahre ihn **außerhalb** des
Datenverzeichnisses auf und sichere ihn getrennt:

```sh
head -c 32 /dev/urandom > ~/.config/passreachd-seed-key
chmod 600 ~/.config/passreachd-seed-key
passreachd --data ~/passreach/server --seed-key ~/.config/passreachd-seed-key
```

- Die Datei darf für Gruppe und andere nicht lesbar sein, sonst startet der
  Server nicht. Erlaubt sind 32 Rohbytes oder 64 Hexziffern.
- Unter systemd: `LoadCredential=passreachd-seed-key:/etc/passreach/seed-key`
  (oder `LoadCredentialEncrypted=`); der Server findet ihn dann ohne `--seed-key`.
- Ein vorhandener unverschlüsselter Schlüssel wird beim ersten Start mit
  Seed-Schlüssel verschlüsselt. Die `server_id` bleibt gleich. Ältere
  Sicherungen enthalten weiter den unverschlüsselten Schlüssel.
- Danach startet der Server nur noch mit dem richtigen Seed-Schlüssel. **Geht
  der Seed-Schlüssel verloren, ist die Identität des Servers verloren**, und
  die Clients lehnen die neue ab.
- Ohne Seed-Schlüssel gibt der Server bei jedem Start eine Warnung aus.

## Betrieb als Dienst

Es gibt zwei Wege. **Mit Docker** erledigt ein Skript alles: Es baut das
Image, meldet den Server als eigenes Gerät in deinem Tailnet an, richtet die
nächtliche Sicherung ein und gibt die erste Einladung aus:

```sh
sudo deploy/docker/install.sh
```

Was du vorher in Tailscale einstellst und wie du den Server betreibst, steht in
[`deploy/docker/README.md`](../../../deploy/docker/README.md) (Englisch).
**Ohne Docker** folgst du dem Rest dieses Abschnitts. Nutze auf einem Rechner
nur einen der beiden Wege.

`deploy/` enthält ein Installationsskript für einen Linux-Heimserver mit
systemd (`deploy/install.sh`), eine gehärtete Unit (`passreachd.service`,
Sandbox nach der Härtung in [`docs/04`](../../04-systemarchitektur.md) §9.5),
eine tägliche Sicherung (`passreachd-backup.service` + `.timer`) und die
Tailscale-Einrichtung (`deploy/tailscale/`). `passreachd` bleibt auf
Loopback; [Tailscale](https://tailscale.com/kb/1312/serve) stellt HTTPS
davor, sodass nur Geräte in deinem Tailnet ihn erreichen.

1. Auf dem Server bauen und installieren:

   ```sh
   cargo build --release --locked -p pr-server -p pr-admin
   sudo deploy/install.sh            # --dry-run zeigt vorher die Schritte
   ```

   Das Skript legt den Systembenutzer `passreach`, das Datenverzeichnis
   `/var/lib/passreach/data` (0700), `/etc/passreach/seed-key` (den
   [Seed-Schlüssel](#der-seed-schlüssel)) und `/etc/passreach/backup.key`
   an (beide root, 0600, einmal erzeugt und nie überschrieben), installiert
   die Units, aktiviert Dienst und Sicherungs-Timer und startet `passreachd`
   auf `127.0.0.1:8787`. Die Schlüssel erreichen den Dienst nur als
   systemd-Credentials (`LoadCredential=`); der Dienstbenutzer kann sie
   sonst nicht lesen. **Kopiere beide Schlüsseldateien weg von der
   Maschine**: Ohne Seed-Schlüssel ist die Serveridentität verloren, ohne
   Sicherungsschlüssel öffnet sich keine Sicherung. Ein erneuter Lauf
   aktualisiert Programm und Units und behält Schlüssel und Daten.

2. Eine Einladung erzeugen (der Dienst muss angehalten sein;
   `passreach-admin-svc` startet `passreach-admin` als Dienstbenutzer mit
   dem Seed-Schlüssel als Credential):

   ```sh
   sudo systemctl stop passreachd
   sudo passreach-admin-svc invite create --url https://<maschine>.<tailnet>.ts.net
   sudo systemctl start passreachd
   ```

3. Nur im eigenen Tailnet freigeben (das öffnet nichts ins Internet;
   **kein** `tailscale funnel` verwenden). `install.sh` lässt Tailscale
   unberührt; siehe `deploy/tailscale/README.md` (Kommandozeile oder
   `serve.json`):

   ```sh
   sudo tailscale serve --bg --https=443 http://127.0.0.1:8787
   tailscale serve status
   ```

   Clients verwenden dann `https://<maschine>.<tailnet>.ts.net` als
   Serveradresse. `tailscale serve` nennt `passreachd` die Adresse jedes
   Clients (`--trusted-proxy`), die Ratenlimits zählen also jedes Gerät für
   sich. Die
   CLI spricht TLS selbst (rustls mit dem Mozilla-Wurzelspeicher; das
   Let's-Encrypt-Zertifikat von `tailscale serve` wird geprüft) und lehnt
   einfaches `http://` zu allem außer Loopback ab. Die Erweiterung fragt
   den Browser beim Verbinden oder Anmelden nach Zugriff auf den
   `ts.net`-Host. Getestet im Dezember 2026 mit der
   Docker-Installation: Anmelden, Synchronisieren und Füllen mit der
   Erweiterung in Chrome über die Tailnet-Adresse.

Firewall: Im LAN muss nichts offen sein; `passreachd` lauscht nur auf
127.0.0.1, und die Unit verbietet allen anderen IP-Verkehr.

### Was getestet wurde

Auf einer x86_64-Maschine mit Arch Linux und systemd 262 (14.12.2026) hat
`just deploy-test` (`deploy/test-user-unit.sh`) die Units aus
`deploy/systemd/` als flüchtige **User-Units** ausgeführt (ohne root;
`User=`, `Group=` und `StateDirectory=` entfernt, Pfade in ein temporäres
Verzeichnis verlegt): `systemd-analyze verify` der echten Units bestand; der
Dienst startete mit dem Seed-Schlüssel als `LoadCredential`, beantwortete
signierte Antworten auf Loopback und speicherte den Seed verpackt (keine
Warnung); nach einem Neustart war die `server_id` dieselbe; ohne Credential
verweigerte `passreachd` den Start; die Sicherungs-Unit schrieb bei
laufendem Server eine `.prbak`. Nicht getestet: `install.sh` als root auf
einem echten System (nur `--dry-run`), Benutzer und Besitzrechte der
Verzeichnisse und `IPAddressDeny=` (ein User-Manager kann keine
IP-Firewall anwenden; systemd warnt und überspringt sie).

## Sicherungen

`passreachd` erstellt verschlüsselte Sicherungen, während er läuft
(ADR 0688).

Eine Sicherung darf beliebig groß sein; sie wird in versiegelten Teilen von
4 MiB geschrieben, und ein fehlender, vertauschter oder beschädigter Teil fällt
auf. Sicherungen älterer Versionen (`PRDBAK1`) lassen sich weiter
zurückspielen. Während der Arbeit braucht `backup` im Datenverzeichnis Platz für
eine zweite Kopie der Datenbank.

1. Einmalig einen Sicherungsschlüssel erzeugen und eine Kopie **außerhalb
   der Maschine** aufbewahren (Papier, USB-Stick in der Schublade). Ohne den
   Schlüssel öffnet sich keine Sicherung; wer Schlüssel und Sicherung hat,
   hat die Serverdaten (Tresorinhalte bleiben Ende-zu-Ende-verschlüsselt,
   aber der Signaturschlüssel des Servers steckt darin).

   ```sh
   sudo install -d -m 0700 /etc/passreach
   sudo passreachd backup-key --out /etc/passreach/backup.key
   ```

   `deploy/install.sh` hat das bereits erledigt; damit erhält der
   Sicherungsdienst auch den Seed-Schlüssel als Credential.

2. Sichern (jederzeit, der Server läuft weiter). Der Sicherungsdienst
   bekommt den Schlüssel als systemd-Credential:

   ```sh
   sudo systemctl start passreachd-backup.service      # jetzt eine Sicherung
   sudo systemctl enable --now passreachd-backup.timer # täglich um 03:15
   ls -l /var/backups/passreach
   ```

   Von Hand: `passreachd backup --data DIR --key SCHLÜSSELDATEI --out DATEI`
   (als Benutzer, der beides lesen kann). Der Dienst behält 30 Tage in
   `/var/backups/passreach`. Kopiere die Dateien auch von der Maschine weg
   (etwa mit `rsync` auf ein NAS); eine Sicherung auf derselben Platte
   überlebt keinen Plattenausfall. Die Dateien sind verschlüsselt und dürfen
   daher auf einer weniger vertrauenswürdigen Platte liegen.

3. In ein fehlendes oder **leeres** Datenverzeichnis zurückspielen (jedes
   andere wird abgelehnt und nicht angetastet) und den Server darauf starten.
   `--seed-key` ist der Seed-Schlüssel des gesicherten Servers; beide
   Installationsskripte legen einen an:

   ```sh
   sudo systemctl stop passreachd
   sudo mv /var/lib/passreach/data /var/lib/passreach/data.old
   sudo passreachd restore --from /var/backups/passreach/<datei>.prbak \
       --key /etc/passreach/backup.key --seed-key /etc/passreach/seed-key \
       --data /var/lib/passreach/data
   sudo chown -R passreach:passreach /var/lib/passreach/data
   sudo systemctl start passreachd
   ```

   `restore` prüft Schlüssel, Datei, Datenbank und dass der Serverschlüssel
   zur `server_id` in der Datei passt, und gibt diese `server_id` aus.
   Clients, die an diesen Server gebunden sind, nehmen ihn an, weil die
   Identität dieselbe ist.
   **Ein Zurückspielen setzt den Server auf den Stand der Sicherung zurück.**
   Spätere Änderungen fehlen auf dem Server, bis die Geräte, die sie noch haben,
   sie erneut senden; lies
   [Was ein Zurückspielen für die Clients bedeutet](#was-ein-zurückspielen-für-die-clients-bedeutet),
   **bevor** du den Server startest. Nach der Sicherung benutzte Einladungen
   gelten wieder: widerrufe sie. Bei einem Server ohne Seed-Schlüssel lass
   `--seed-key` weg. Für die Docker-Variante stehen die Befehle in
   [`deploy/docker/README.md`](../../../deploy/docker/README.md) (Englisch).

   Spiele die neueste Datei zurück, **die dein Konto enthält**. Auf einem frisch
   installierten Server kann die neueste Datei eine Sicherung dieses leeren
   Servers sein. Prüfe das mit `passreach-admin --data DIR accounts list` (mit
   Seed-Schlüssel zusätzlich `--seed-key DATEI`), bevor du den Server startest:
   Dein Konto muss in der Liste stehen.

Probiere ab und zu ein Zurückspielen auf einer anderen Maschine (oder in
einem anderen Verzeichnis und Port): Eine Sicherung, die du nie
zurückgespielt hast, ist eine Hoffnung, keine Sicherung. Die Schritte für die
Docker-Installation stehen in
[Kapitel 12](12-live-phase.md#5-das-zurückspielen-üben).

Mit [Seed-Schlüssel](#der-seed-schlüssel) liegt der Signaturschlüssel auch in der
Sicherung nur verschlüsselt vor; sichere die Seed-Schlüsseldatei getrennt, sonst
startet der zurückgespielte Server nicht.

### Was ein Zurückspielen für die Clients bedeutet

Eine zurückgespielte Sicherung ist ein älterer Stand. Was darin fehlt, haben nur
noch die Geräte. Damit kein Gerät vorher etwas anderes schreibt, versetzt
`passreachd restore` jedes Konto in eine **Wiederherstellungsphase**:

- Die Geräte melden sich an und lesen wie immer, und jedes sendet zurück, was dem
  Server fehlt: Einträge, Änderungen der Geräteliste, Passwortänderungen.
- Neue Änderungen bleiben auf dem Gerät gespeichert und warten. Die Geräte zeigen
  sie als ausstehend an.
- Die Phase endet nicht von selbst. Wenn alle Geräte da waren, bestätigst du
  einmal, dass keines fehlt.

So gehst du vor:

1. Entsperre bald **jedes** Gerät einmal, mit Verbindung und mit dem
   Master-Passwort. Fang mit Geräten an, die du **nach** der Sicherung hinzugefügt
   hast: Der Server kennt sie nicht und kann sie nicht nennen.
2. Öffne auf einem Gerät in der Erweiterung **Verbindung prüfen** (der Hinweis oben
   im Tresor führt dorthin), oder gib `passreach after-restore` ein. Du siehst, von
   wann die Sicherung ist, welche Geräte der Server kennt und welches noch nicht
   vollständig ist.
3. Sind alle verbunden, bestätige es dort oder mit `passreach after-restore confirm`.
   Danach gleichen sich alle Geräte wieder ab.

**Ein Gerät bleibt „noch nicht vollständig“, obwohl du es entsperrt hast?** Dann hat es
etwas, was dem Server fehlt. Sieh auf diesem Gerät unter **Verbindung prüfen** oder mit
`passreach after-restore` nach, was es sagt:

- **Es ist zurückgeblieben:** Übernimm dort seine Änderungen (siehe unten); danach gilt es
  als verbunden. Geht das nicht, mach ohne es weiter, wie unten beschrieben.
- **Es sendet nichts und hält vielleicht etwas zurück:** Es wartet auf Geräte, die vielleicht ohne es weitergemacht haben.
  Entsperre das Gerät, das du zuletzt benutzt hast. Hast du es nicht mehr, mach ohne es
  weiter. Halten zwei Geräte etwas zurück, nennt jedes das andere: Bestätige auf einem davon
  und mach dort auch ohne das andere weiter.
- **Ihm fehlen neue Schlüssel:** Exportiere dort, mach ohne es weiter, melde es neu an und
  importiere die Datei.

Ein Gerät, das zurückgeblieben ist oder etwas zurückhält, behält auch dann, wenn du ohne es
weitermachst, alles, was es hat. Entsperre es nach der
Bestätigung noch einmal: Es gleicht sich wieder ab oder sagt, was zu tun ist. Entferne es
nicht aus der Geräteliste, sonst kann es seine Änderungen nicht mehr übernehmen.

Sperre nach der Wiederherstellung das Gerät, auf dem du die Phase beendet hast, und
entsperre es einmal mit dem Master-Passwort: Bis dahin kann sich ein Gerät, das du ohne neue
Schlüssel entfernt hattest, vielleicht noch anmelden. Hast du die Phase auf dem Server
beendet, zeige stattdessen auf einem Gerät das Notfallkit an.

Was kein Gerät mehr hat, ist verloren.

**Ein Gerät in der Liste hast du nicht mehr** (verloren, kaputt, oder ein
abgebrochenes Hinzufügen)? Kreuze es beim Bestätigen an, oder nenne es mit
`--lost`. Ist es endgültig weg, entferne es danach aus der Geräteliste: Vorher behält
es seinen Zugang. Könnte es noch einmal auftauchen, lass es in der Liste. Ein
entferntes Gerät bleibt lesbar, wenn es etwas hat, was den anderen fehlt. Es kann
seine Änderungen aber nicht mehr übernehmen, nur noch exportieren.

**Dein einziges Gerät kam erst nach der Sicherung dazu** (etwa ein neues Telefon
anstelle des alten)? Der wiederhergestellte Server kennt es nicht. Wurde das neue Gerät
gekoppelt, bringt es beim Entsperren von selbst alles zurück; bestätige danach, dass das
alte fehlt. Hast du es mit dem Notfallkit angemeldet und seit der Sicherung das
Master-Passwort geändert, fragt es nach dem Passwort **aus der Zeit der Sicherung**:
**Verbindung prüfen → Alles von diesem Gerät zurückbringen**, oder
`passreach after-restore bring-over`. Dein heutiges Passwort bleibt gültig. Wurden auch
die Schlüssel geändert, geht das nicht: Exportiere auf diesem Gerät und nimm den Weg
über eine Datei, wie unten beschrieben. Dafür brauchst du Notfallkit und Passwort aus
der Zeit der Sicherung, oder ein neues Konto.

Wer den Server betreibt, kann die Phase auch dort beenden. Der Befehl zeigt
dieselben Angaben und ändert erst mit `--yes` etwas:

```sh
sudo systemctl stop passreachd
sudo passreach-admin --data /var/lib/passreach/data accounts reopen all
sudo passreach-admin --data /var/lib/passreach/data accounts reopen all --yes
sudo systemctl start passreachd
```

**Hast du nur noch das Notfallkit** (kein Gerät mehr), brauchst du diesen Befehl,
denn während der Phase nimmt der Server kein neues Gerät auf.

Was sich sonst ändert:

- Zum Anmelden gelten Notfallkit und Master-Passwort **aus der Zeit der
  Sicherung**, bis ein Gerät, das neuere kennt, mit dem Master-Passwort entsperrt
  wurde. Ein nach der Sicherung erstellter Wiederherstellungs-Code muss neu
  erstellt werden; `passreach recovery-code status` sagt es.
- Wurde das Master-Passwort nach der Sicherung geändert, meldet das Notfallkit eine Zeit
  lang mit keinem der beiden Passwörter an. Sperre und entsperre deshalb nach dem Ende der
  Phase ein Gerät mit dem **neuesten** Master-Passwort und probiere das Kit dann aus, indem
  du dich damit anmeldest. Ein Notfallkit, das noch nicht funktionieren würde, zeigt
  PassReach nicht an, sondern sagt es.
- Ein Gerät, das nach der Sicherung widerrufen wurde, hat wieder Zugang, bis sich
  ein Gerät verbunden hat, das davon weiß. Prüfe danach `passreach devices`.
- Anhänge, die nach der Sicherung hochgeladen wurden, kommen nicht von selbst
  zurück.
- Ein Gerät, das eine Schlüsselrotation nach der Sicherung noch nicht übernommen
  hatte, kann ihr vielleicht nicht mehr folgen. Sein Status sagt dann, dass neue
  Schlüssel nicht übernommen wurden, und seine nicht gesendeten Änderungen gibt es
  nur auf diesem Gerät: **zuerst exportieren**, dann mit dem neuen Notfallkit neu
  anmelden und die Datei importieren (Schritte 1 bis 5 unten).

**Nimm immer `passreachd restore`.** Wer das Datenverzeichnis kopiert oder die
Maschine auf einen früheren Stand zurücksetzt, startet diese Phase nicht. Speichert
dann ein Gerät zuerst, dem die neuesten Änderungen fehlen, hat das Konto zwei
Verläufe, und die Geräte mit den verlorenen Änderungen lehnen den Server ab.
Dasselbe geschieht mit einem Gerät, das erst nach deiner Bestätigung auftaucht.

**Ein Gerät ist zurückgeblieben.** Es bleibt lesbar und behält, was du darauf
speicherst, aber nichts davon erreicht ein anderes Gerät. Hol es zurück:

- in der Erweiterung **Verbindung prüfen → Änderungen übernehmen**, oder
- `passreach after-restore bring-over`.

Du gibst das Master-Passwort ein, das deine anderen Geräte verwenden. Das Gerät
schließt sich ihnen wieder an und nimmt mit, was nur es hat. Wurde ein Eintrag auf
beiden Seiten geändert, zeigt PassReach beide Werte.

**Das Notfallkit eines zurückgebliebenen Geräts** braucht vielleicht ein anderes Passwort als
das heutige, weil der Server noch das aus der Zeit der Sicherung hat. PassReach schreibt dann
neben das Kit, wann dieses Passwort gesetzt wurde. Ein Kit, das nichts öffnet, zeigt es nicht.

Vielleicht nennt PassReach Geräte, die du entfernt hattest und die der Server wieder
zulässt, weil das Entfernen mit der Sicherung verloren ging. Entferne sie auf einem
anderen Gerät noch einmal und versuche es dann erneut. Hat ein solches Gerät auf dem
wiederhergestellten Server schon etwas geschrieben, schließt sich dieses hier nicht an:
Prüfe auf einem anderen Gerät die Einträge, entferne die genannten Geräte,
[ändere die Schlüssel](07-sync-and-devices.md#schlüsselrotation) und nimm dann den Weg über eine Datei.

Geht das nicht, zum Beispiel weil die Schlüssel des Kontos inzwischen erneuert wurden
oder dieses Gerät entfernt wurde, sagt PassReach es. Dann bleibt der Weg über eine Datei:

1. `passreach export --out DATEI`, oder in der Erweiterung **Einstellungen → Daten
   → Verschlüsselt exportieren**. Das geht, während der Server abgelehnt wird.
2. `passreach --data-dir NEUES_VERZEICHNIS login` mit Notfallkit und
   Master-Passwort.
3. `passreach --data-dir NEUES_VERZEICHNIS import --passreach DATEI`. Einträge, die
   es mit gleichem Inhalt schon gibt, werden übersprungen; ein abweichender Eintrag
   kommt neben den anderen, und der Bericht nennt beide.
4. Füge Anhänge von Hand hinzu; der Export enthält nur ihre Namen.
5. Widerrufe das alte Gerät und lösche sein Datenverzeichnis, sobald alles da ist.

#### Wenn du ein zweites Mal zurückspielst

Jedes Zurückspielen setzt den Server erneut zurück. Was du dazwischen getan hast, haben
dann nur deine Geräte, und es gelten dieselben Schritte wie nach dem ersten Mal. Die
Reihenfolge ist jetzt wichtiger:

1. **Vor** dem zweiten Zurückspielen, falls der Server noch läuft: Hol jedes Gerät zurück,
   das zurückgeblieben ist (oben), und lass alle Geräte sich abgleichen.
2. Entsperre danach zuerst das Gerät, das du **zuletzt** benutzt hast, also das, auf dem du
   die Schlüssel erneuert, das Passwort geändert oder ein Gerät entfernt hast. Warte, bis
   **Verbindung prüfen** oder `passreach after-restore` es als verbunden zeigt.
3. Entsperre dann die anderen und bestätige am Ende, dass keines fehlt.

Ein Gerät, ohne das du nach dem ersten Mal weitergemacht hast, behält, was nur es hat. Es
wartet und sagt, dass es zurückgeblieben ist, sobald die anderen wieder da sind. Die anderen
nennen es so lange „noch nicht vollständig“. Übernimm dann seine Änderungen.

**Das zuletzt benutzte Gerät ist endgültig weg, und du hattest darauf die Schlüssel
erneuert.** Die anderen warten dann vielleicht auf Schlüssel, die niemand mehr zurückbringen
kann. PassReach sagt es, wenn du ohne dieses Gerät bestätigst. Noch einmal zurückspielen hilft
hier nicht. Exportiere auf jedem Gerät, das du noch hast, melde dich dann mit Notfallkit und
Master-Passwort **aus der Zeit der Sicherung** an und importiere die Dateien (Schritte 1 bis 5
oben). Hast du dieses Kit nicht mehr, importiere sie in ein neues Konto. Hattest du die
Schlüssel nicht erneuert, bestätige einfach ohne dieses Gerät: Die anderen machen dann mit
dem weiter, was sie haben.

**Die Bestätigung ist fehlgeschlagen.** Sagt PassReach, dass Änderungen schon auf dem Server
sein können, hatte das Gerät sie gesendet, bevor die Verbindung abbrach. Sieh dir die Liste
noch einmal an und bestätige erneut, auf demselben Gerät.

**Kein Gerät kommt weiter, und das neueste Notfallkit meldet nicht an.** Das geschieht, wenn
du nach dem ersten Zurückspielen die Schlüssel erneuert hast und nach dem zweiten zuerst ein
Gerät da war, das davon nichts wusste. Die Geräte mit den neuen Schlüsseln sagen dann, dass
sich die Schlüssel des Kontos unterscheiden. Sie bleiben lesbar, und nichts darauf ist
verloren. PassReach zeigt dort kein Kit an, das nichts öffnen würde. So kommst du heraus:

1. Exportiere vorsichtshalber auf **jedem** Gerät (Schritt 1 oben).
2. Lass alle Geräte gesperrt oder ihre Programme beendet und spiele die Sicherung noch einmal
   zurück, nach der du die Schlüssel erneuert hast. Hast du danach eine andere zurückgespielt,
   nimm nicht diese: Mit ihr kommt kein Gerät weiter.
3. Entsperre das Gerät mit dem neuesten Stand **zuerst**, warte, bis es verbunden ist, und
   bestätige dort das Ende der Phase. Nenne die anderen als fehlend.
4. Entsperre die anderen. Übernimm ihre Änderungen, oder nimm den Weg über die Datei, wenn
   sie sagen, dass neue Schlüssel fehlen.
5. Zeige das Notfallkit noch einmal an und probiere es aus, indem du dich damit anmeldest.

Funktioniert das Gerät, das zuerst da war, und willst du lieber dort weitermachen, brauchst
du kein weiteres Zurückspielen: Zeige das Notfallkit **auf diesem Gerät** an und hol die
Einträge der anderen über eine Datei. Ändere danach die Schlüssel noch einmal.

## Den Server aktualisieren

1. Beende den Server.
2. Erstelle eine Sicherung (siehe oben). Der Server behält außerdem selbst
   eine Kopie von vor dem Upgrade, siehe unten.
3. Baue die neue Version (`git pull`, dann
   `cargo build --release -p pr-server`).
4. Starte das neue Programm mit demselben `--data`-Verzeichnis.

Die Datenbank trägt eine Schemaversion. Beim Start hebt der Server eine
ältere Datenbank an Ort und Stelle an, in einer Transaktion: Schlägt das
fehl, bleibt die Datei auf ihrer alten Version und der Server startet nicht. Vorher
kopiert er die alte Datenbank nach `passreachd-before-v<n>.sqlite3` im
Datenverzeichnis und löscht diese Kopie nach 14 Tagen; ohne Platz für die Kopie
macht er kein Upgrade.
Eine Datenbank einer **neueren** Version oder eine Datei, die keine
`passreachd`-Datenbank ist, wird abgelehnt und nicht verändert; zurück zur
älteren Version kommst du nur über die Sicherung aus Schritt 2. Jede
Änderung an einem gespeicherten Format bringt eine getestete Migration mit
(ADR 0699), angefangen bei Datenbanken der Alpha. Behalte die Sicherung
trotzdem, bis die neue Version eine Weile gelaufen ist.

## Was der Server protokolliert

`passreachd` gibt die Startzeilen oben aus, je Anfrage eine Zeile auf der
Standardfehlerausgabe (Methode, Pfad ohne Kennungen, Status, Dauer und
Quelladresse; `--no-request-log` schaltet sie ab, siehe [Optionen](#optionen)),
eine Zeile, wenn er alte Daten löscht, und im Fehlerfall eine Zeile, die mit
`passreachd:` oder `cannot store the state:` beginnt.
