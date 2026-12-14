# 3. Den Server betreiben

`passreachd` ist der PassReach-Server. Er speichert die verschlüsselten
Tresore und die signierten Kontoketten aller Konten darauf, signiert jede
seiner Antworten und gibt Einladungen aus. Einen Schlüssel, der einen Tresor
öffnet, sieht er nie.

> **Grenzen der Alpha.** Der Alpha-Server lauscht nur auf Loopback (kein TLS),
> speichert seinen Signaturschlüssel ohne Seed-Schlüssel (siehe
> [Der Seed-Schlüssel](#der-seed-schlüssel)) unverschlüsselt auf der Festplatte und
> hatte keine Sicherheitsprüfung. Betreibe ihn nur auf deinem eigenen Rechner
> und mit Testdaten.

## Den Server starten

```sh
passreachd --data ~/passreach-test/server --new-invite
```

Ausgabe beim ersten Start (Kennungen gekürzt):

```
passreachd 0.0.0
data       /path/to/passreach-test/server
base URL   http://127.0.0.1:8787
server_id  983b8f41…98a63ff
invite     a37edb42…da64573
link       passreach:invite?u=http%3A%2F%2F127.0.0.1%3A8787&f=TA5Y6QON…MKMP7Q&t=UN7NWQTQ…DNGIVZQ
Ctrl-C stops the server.
```

| Zeile | Bedeutung |
|---|---|
| `data` | das verwendete Datenverzeichnis |
| `base URL` | die Adresse, mit der sich Clients verbinden |
| `server_id` | die Identität des Servers: der Hash seines öffentlichen Signaturschlüssels, hexadezimal. Sie bleibt gleich, solange das Datenverzeichnis erhalten bleibt. |
| `invite` | das Einladungs-Token (nur mit `--new-invite`) |
| `link` | der Einladungslink für die Person, die ein Konto anlegt (nur mit `--new-invite`) |

Der Server läuft im Vordergrund. **Strg-C** beendet ihn (Exit-Status 0).

## Optionen

`passreachd` hat in der Alpha keine Konfigurationsdatei; alles wird auf der
Kommandozeile eingestellt.

| Option | Standard | Bedeutung |
|---|---|---|
| `--data DIR` | (Pflicht) | Datenverzeichnis. Wird angelegt, falls es fehlt (Rechte 0700). |
| `--port N` | `8787` | TCP-Port auf 127.0.0.1. |
| `--listen ADDR` | `127.0.0.1:8787` | Adresse und Port, zum Beispiel `127.0.0.1:9000` oder `[::1]:8787`. **Muss in der Alpha eine Loopback-Adresse sein**; alles andere wird abgelehnt. |
| `--new-invite` | aus | Beim Start eine neue Einladung erzeugen und ihren Link ausgeben. |
| `--no-rate-limits` | aus | Die Ratenbegrenzung abschalten. Nur für Tests, nicht empfohlen: `passreach unlock` macht es überflüssig; siehe [Ratenbegrenzung](#ratenbegrenzung). |
| `--seed-key DATEI` | keiner | Schlüsseldatei, mit der der Signaturschlüssel des Servers in der Datenbank verschlüsselt wird; siehe [Der Seed-Schlüssel](#der-seed-schlüssel). Wird auch aus dem systemd-Credential `passreachd-seed-key` gelesen. |
| `--test-control` | aus | **Niemals verwenden.** Öffnet Steuer-Endpunkte ohne Authentifizierung und akzeptiert gefälschte Client-Signaturen. Gibt es nur für die Vertragstests. |
| `-h`, `--help` | | Die Aufrufzeile ausgeben und mit Status 2 enden. |

`--port` und `--listen` setzen beide den Port; die zuletzt angegebene Option
gewinnt.

Beispiel für eine abgelehnte Adresse:

```
$ passreachd --data ~/passreach-test/server --listen 0.0.0.0:8787
--listen 0.0.0.0:8787: the alpha listens on loopback only (no TLS, client signatures not yet verified)
```

Die Meldung sagt „client signatures not yet verified“ (Client-Signaturen noch
nicht geprüft); dieser Teil ist veraltet: Der Alpha-Server prüft
Client-Signaturen (außer mit `--test-control`). Der fehlende TLS-Schutz ist
der Grund, der weiter gilt.

### Exit-Status

| Status | Wann |
|---|---|
| 0 | mit Strg-C beendet |
| 1 | der Server konnte nicht starten oder ist im Betrieb gescheitert, zum Beispiel `passreachd: cannot start: Address already in use (os error 48)` |
| 2 | ein Fehler in der Kommandozeile, auch `--help` |

## Das Datenverzeichnis

```
<data>/
  passreachd.sqlite3        the database (mode 0600)
  passreachd.sqlite3-wal    SQLite write-ahead log
  passreachd.sqlite3-shm    SQLite shared memory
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
  verschlüsselten Tresor-Datensätze, Geräte, Sitzungen und Einladungen. Nach
  jeder Anfrage, die etwas ändert, wird der ganze Zustand als ein Schnappschuss
  geschrieben.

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
- Einladungen von `passreachd --new-invite` **laufen nicht ab**. Unbenutzte
  Einladungen überstehen Neustarts.
- Der Link hat die Form
  `passreach:invite?u=<server address>&f=<server fingerprint>&t=<token>`,
  also Server-Adresse, Fingerabdruck des Servers und Token. Der Teil `f` ist
  der Fingerabdruck, den der Client anzeigt und dich bestätigen lässt.

Gib den Einladungslink nur der Person, für die er gedacht ist, und zwar über
einen Weg, dem du vertraust. Damit sie den Fingerabdruck unabhängig prüfen
kann, sag ihr den Wert `f` auf einem zweiten Weg (zum Beispiel persönlich);
der Client zeigt bei `init` denselben Wert.

Ein Befehl zum Verwalten von Einladungen (`passreach-admin invite`) ist
geplant; das Programm `passreach-admin` der Alpha gibt nur seine Version aus.

## Ports und Netzwerk

- Die Alpha bindet sich nur an eine Loopback-Adresse, standardmäßig
  `127.0.0.1:8787`.
- Es gibt kein TLS. Der Entwurf setzt TLS 1.3 mit hybridem Schlüsseltausch vor
  den Server und erreicht ihn über ein privates Netz wie Tailscale (geplant,
  Arbeitspaket O-01; siehe [Roadmap](../../../ROADMAP.md)).
- Weil die Erweiterung einfaches HTTP nur mit `localhost`/`127.0.0.1`
  spricht, müssen Browser, CLI und Server in der Alpha auf demselben Rechner
  laufen.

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

PassReach liefert noch keine Dienstdefinition mit. Eine systemd-Unit mit
Sandbox-Profil, eine Anleitung für `tailscale serve` und Sicherungsskripte
sind **geplant** (Arbeitspaket O-01 in
[`docs/05-implementierungsplan.md`](../../05-implementierungsplan.md); siehe
[Roadmap](../../../ROADMAP.md)). Das Verzeichnis `deploy/` ist noch leer.

Bis dahin lässt du `passreachd` beim Testen in einem Terminal oder unter
einem Terminal-Multiplexer laufen. Wenn du eine eigene Unit schreibst, denk
daran, dass die Alpha nur auf Loopback lauscht und keinem Netz ausgesetzt
werden darf.

## Sicherungen

Der ganze Zustand des Servers liegt im Datenverzeichnis. So sicherst du ihn:

1. Beende den Server (Strg-C), damit die Datenbank und ihr Write-Ahead-Log
   zueinander passen.
2. Kopiere das vollständige Datenverzeichnis, samt den Dateien `-wal` und
   `-shm`, falls vorhanden:

   ```sh
   cp -a ~/passreach-test/server ~/passreach-test/server-backup-2026-12-14
   ```

3. Starte den Server wieder.

Zum Zurückspielen beendest du den Server, ersetzt das Datenverzeichnis durch
die Kopie und startest ihn wieder.

Bewahre Sicherungen so sicher auf wie das Datenverzeichnis selbst: Ohne
Seed-Schlüssel enthalten sie den unverschlüsselten Signaturschlüssel des
Servers. Mit Seed-Schlüssel sichere die Schlüsseldatei getrennt vom
Datenverzeichnis.

**Was ein Zurückspielen für die Clients bedeutet.** Eine zurückgespielte
Sicherung ist ein älterer Stand. Der Entwurf lässt Geräte bemerken, dass der
Server „zurückliegt“, und die fehlenden Änderungen erneut senden
(`diag-vault-behind` in der Erweiterung). Ob die Alpha-Clients jeden solchen
Fall beherrschen, wurde nicht getestet; da es keine lokale Kopie des Tresors
gibt, gehen Änderungen nach der Sicherung verloren, die kein Gerät mehr hat.
Automatische Sicherungen (Litestream-Vorlage, Skripte) sind geplant.

## Den Server aktualisieren

1. Beende den Server.
2. Sichere das Datenverzeichnis (siehe oben).
3. Baue die neue Version (`git pull`, dann
   `cargo build --release -p pr-server`).
4. Starte das neue Programm mit demselben `--data`-Verzeichnis.

Die Datenbank trägt eine Schemaversion. Beim Start hebt der Server eine
ältere Datenbank an Ort und Stelle an, in einer Transaktion: Schlägt das
fehl, bleibt die Datei auf ihrer alten Version und der Server startet nicht.
Eine Datenbank einer **neueren** Version oder eine Datei, die keine
`passreachd`-Datenbank ist, wird abgelehnt und nicht verändert; zurück zur
älteren Version kommst du nur über die Sicherung aus Schritt 2. Jede
Änderung an einem gespeicherten Format bringt eine getestete Migration mit
(ADR 0699), angefangen bei Datenbanken der Alpha. Behalte die Sicherung
trotzdem, bis die neue Version eine Weile gelaufen ist.

## Was der Server protokolliert

`passreachd` gibt nur die Startzeilen oben aus und im Fehlerfall eine Zeile,
die mit `passreachd:` beginnt, auf der Standardfehlerausgabe (zum Beispiel
`passreachd: cannot persist state: …`). Anfragen protokolliert er nicht.
Strukturierte Protokolle sind geplant.
