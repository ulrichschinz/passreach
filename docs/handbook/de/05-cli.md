# 5. Referenz des Kommandozeilen-Clients

`passreach` ist der Kommandozeilen-Client von PassReach. Er arbeitet mit
demselben Konto wie die Browser-Erweiterung und spricht mit deinem
`passreachd`.

> Benutze nur Testdaten. Siehe die [Warnung zur Alpha](index.md).

## Wie sich die Alpha-CLI verhält

Lies das zuerst; es erklärt die meisten Überraschungen.

- **Jeder Befehl ist eine eigene Sitzung.** Ein Befehl, der den Tresor
  braucht (`ls`, `get`, `add`, …), fragt nach dem Master-Passwort, meldet sich
  beim Server an, holt den Tresor, erledigt seine Arbeit und vergisst am Ende
  alles. Mit [`passreach shell`](#shell) bleibst du über mehrere Befehle
  hinweg entsperrt.
- **Der Server muss laufen**, sogar für `status`: Die CLI lädt beim Start das
  gespeicherte Konto und prüft den Server.
- **Änderungen werden sofort synchronisiert.** Nach `add`, `edit` und `rm`
  synchronisiert die CLI, bevor sie endet, denn die Alpha hält keine lokale
  Kopie des Tresors. Scheitert diese Synchronisation, sagt sie das und endet
  mit Status 1 (siehe [Exit-Status](#exit-status)).
- **`passreach unlock` öffnet eine Sitzung** für Lesebefehle, damit sie sich
  nicht neu anmelden und der Server seine Standard-Ratenlimits behält
  ([unlock](#unlock)). Starte den Server nicht mit `--no-rate-limits`.
- Abfragen (`Master password:` und Ähnliche) gehen auf die
  Standardfehlerausgabe, Ergebnisse auf die Standardausgabe. Verdeckte
  Abfragen schalten das Echo des Terminals ab. Ist die Standardeingabe kein
  Terminal (eine Pipe), liest jede Abfrage eine einfache Zeile, und neue
  Passwörter werden nur einmal abgefragt; so lassen sich Testläufe skripten.

## Aufruf

```
passreach [global options] <command> [arguments]
```

### Die eingebaute Hilfe

`passreach help`, `passreach --help` und `passreach <command> --help` geben
alle denselben Text aus. Das ist die Ausgabe des Alpha-Programms (die Hilfe
ist auf Englisch):

```
Usage: passreach [--fake [--empty] [--seed N]] [--data-dir DIR] [--lang en|de] <command> [args]

Account
  init [<invite-link>] [--yes]    create an account (prints the emergency kit)
  login [--kit-file PATH]         join an existing account on this device
                                  (emergency kit + master password)
  unlock                          start a CLI session (15 min idle): read
                                  commands then need no password
  lock                            end the session / lock the vault
  status                          account, lock, server trust, sync state
  sync [--watch]                  sync now; --watch follows changes live

Items
  ls [--favorites|--archive|--trash|--codes] [--tag T]
  search <terms…>                 full-text search (#tag, prefixes)
  match <url>                     items for a page address (autofill rules)
  get <item> [--show]             show fields; secrets only with --show
  totp <item>                     show the current one-time code and seconds left
  copy <item> [--field LABEL]     copy the password (or a field); cleared after 30 s
  add <name> [--url U]… [--username U] [--generate [--length N] [--no-symbols]]
             [--tag T]… [--notes N] [--favorite]
                                  add a login; asks for the password, empty = generate
  edit <item> [--name N] [--url U]… [--username U] [--password|--generate]
              [--tag T]… [--notes N] [--favorite|--no-favorite]
  rm <item> [--forever [--yes]]   move to the trash (or delete for good)
  generate [--length N] [--no-symbols] [--no-upper] [--no-lower] [--no-digits] [--easy]
  generate --words N [--separator S] [--capitalize] [--number]

  shell                           interactive session: stays unlocked between commands
  help, version

<item> is a name, an id, a unique id prefix (8 hex digits as `ls` shows) or a
search with one hit.

Backends: without --fake the real client is used (not in this build yet).
--fake runs pr-client's in-memory demo: sample vault, master password
"correct horse battery staple", nothing is kept after the process ends —
use `passreach --fake shell` for a session. --empty starts without account
(try `init` and `login`; demo kit key: see `passreach --fake demo-info`).
```

Eine Zeile dieses Textes ist veraltet: „the real client is used (not in this
build yet)“. In der Alpha **wird** der echte Client verwendet, sobald `--fake`
nicht angegeben ist.

## Globale Optionen

Globale Optionen dürfen überall in der Befehlszeile stehen, vor oder nach dem
Befehl.

| Option | Bedeutung |
|---|---|
| `--data-dir DIR` | Wo dieses Gerät seine Daten ablegt. Standard: `$PASSREACH_DIR`, sonst `~/.passreach`. Wird mit den Rechten 0700 angelegt, falls es fehlt. |
| `--lang en\|de` | Sprache der Meldungen aus dem Client-Kern (Fehlertexte). Standard: aus `LC_ALL`, `LC_MESSAGES` oder `LANG`, sonst Englisch. Die eigenen Texte der CLI sind in der Alpha Englisch. |
| `--fake` | Statt deines Servers das eingebaute Demo-Backend verwenden: ein Beispiel-Tresor mit 200 Einträgen, Master-Passwort `correct horse battery staple`, nach dem Ende des Prozesses bleibt nichts erhalten. |
| `--empty` | Mit `--fake`: ohne Konto starten (um `init` und `login` auszuprobieren). |
| `--seed N` | Mit `--fake`: Startwert für den erzeugten Beispiel-Tresor. |
| `--help` | Den Hilfetext ausgeben (wie `help`). |

Mit deutscher Spracheinstellung (oder `--lang de`) sieht ein Fehler aus dem
Client-Kern so aus, während die übrigen Zeilen Englisch bleiben (hier mit
drei falschen Passwörtern aus einer Pipe, daher stehen die Abfragen in einer
Zeile mit der Antwort):

```
$ printf 'wrong-pw\nwrong-pw\nwrong-pw\n' | passreach --lang de ls
Master password: Wrong password, try again.
Master password: Wrong password, try again.
Master password: error: Das passt nicht. [WrongPassword]
```

Schreibweise der Optionen: `--key value` und `--key=value` sind gleichwertig.
`--` beendet die Optionen; jedes Wort danach ist ein Argument. Wiederholbare
Optionen (`--url`, `--tag`) sammeln alle Werte; bei den anderen gewinnt der
letzte.

Hinweis: Jeder Befehl, der das echte Backend öffnet, legt das
Datenverzeichnis an, falls es fehlt, auch ein vertippter Befehl. Verwende
`--data-dir` (oder `PASSREACH_DIR`) durchgehend.

Wo der Account Secret Key liegt: auf **macOS** im Anmelde-Schlüsselbund
(Dienst `passreach-cli`, Konto `<data-dir>/<slot>`; ADR 0695). Eine Datei, die
eine ältere Version in `<data-dir>/slots/` hinterlassen hat, wird beim ersten
Gebrauch in den Schlüsselbund verschoben und dann gelöscht. Ein
Datenverzeichnis, dessen Pfad Leerzeichen oder Anführungszeichen enthält, wird
auf macOS abgelehnt; wähle einen anderen Pfad oder setze
`PASSREACH_FILE_SLOTS=1`. Auf **Linux** bleibt er eine einfache Datei (Rechte
0600) in `<data-dir>/slots/`.

## Einträge benennen: `<item>`

Wo ein Befehl `<item>` erwartet, kannst du Folgendes angeben; es wird in
dieser Reihenfolge versucht:

1. eine vollständige ID des Eintrags (32 Hex-Zeichen, wie `get` sie zeigt);
2. der genaue Name des Eintrags, ohne Rücksicht auf Groß- und Kleinschreibung;
3. ein eindeutiger Anfang der ID mit mindestens 4 Hex-Zeichen (`ls` zeigt 8);
4. eine Suche mit genau einem Treffer.

Namen von Einträgen darfst du ohne Anführungszeichen angeben; alle Wörter nach
dem Befehl werden mit Leerzeichen verbunden (`passreach get Example Forum`).
Passt ein Name auf mehrere Einträge, listet die CLI sie auf und verlangt die
ID:

```
error: "Bank" matches several items; use the id:
  68a24458  Bank
  945cddaa  Bank
```

## Befehle für das Konto

### init

```
passreach init <invite-link> [--yes] [--device-name NAME]
```

Legt auf diesem Gerät mit einem Einladungslink deines Servers ein neues Konto
an und gibt das Notfallkit aus. Interaktiv: Der Befehl lässt dich den
Fingerabdruck des Servers bestätigen (`--yes` überspringt das), fragt nach
einem neuen Master-Passwort (auf einem Terminal zweimal, mindestens 8 Zeichen),
gibt das Kit aus und wartet, bis du `saved` tippst. Ausführlich:
[Kapitel 4](04-first-account.md).

| Option | Bedeutung |
|---|---|
| `--yes` | Nicht fragen, ob der Fingerabdruck übereinstimmt. |
| `--device-name NAME` | Name dieses Geräts (Standard `PassReach CLI on <host name>`, höchstens so lang, wie der Client erlaubt). |

Ohne Link greift der Alpha-Build auf die Einladung des Demo-Backends zurück
(`(no invitation given; using the fake server's demo invitation)`), die mit
einem echten Server nichts nützt. Gib den Link immer an.

Scheitert, wenn das Gerät schon ein Konto hat (`AccountExists`) oder wenn
statt eines Links eine einfache `http(s)://`-Adresse angegeben ist.

Serveradressen im Link dürfen `https://` sein (zum Beispiel
`https://<maschine>.<tailnet>.ts.net` hinter `tailscale serve`; das
Zertifikat wird gegen den in die CLI eingebauten Mozilla-Wurzelspeicher
geprüft) oder einfaches `http://` auf Loopback (`127.0.0.1`, `localhost`,
`::1`). Jede andere `http://`-Adresse wird abgelehnt, bevor eine Verbindung
aufgebaut wird. Ein gescheiterter TLS-Handshake erscheint als `TLS: …`, nicht
als offline.

### login

```
passreach login [--kit-file PATH] [--device-name NAME]
```

Meldet dieses Gerät mit dem **Kit-Link** und dem Master-Passwort bei einem
vorhandenen Konto an. Ohne `--kit-file` fragt der Befehl nach dem Kit
(verdeckte Eingabe):

```
$ passreach --data-dir ~/passreach-test/cli-2 login --device-name second-test
Enter the kit link (passreach:kit?…, contains server and account) or the Account Secret Key from your emergency kit.
Emergency kit:
Master password:
Signed in; this device has joined the account.
Account: de2025ec…3d4669  Device: 0879ea07…416e0c
```

| Option | Bedeutung |
|---|---|
| `--kit-file PATH` | Den Kit-Link aus einer Datei lesen (Leerraum davor und dahinter wird ignoriert). |
| `--device-name NAME` | Name dieses Geräts. |

In der Alpha funktioniert nur der vollständige Kit-Link; ein bloßer Account
Secret Key scheitert mit `InvalidInput: kit (Malformed)`, auch wenn die
Abfrage ihn noch anbietet. Siehe
[Kapitel 7](07-sync-and-devices.md#ein-zweites-gerät-hinzufügen).

### pair

```
passreach pair start
passreach pair join [--link-file PFAD] [--device-name NAME]
```

Fügt ein Gerät per Pairing hinzu (`spec/protocol.md` §9.1). `pair start`
läuft auf einem angemeldeten Gerät: Es zeigt einen Pairing-Link (geheim,
10 Minuten), wartet auf das neue Gerät, zeigt dessen Namen und die
Sicherheitsnummer und fragt, ob beide Geräte dieselben Wörter zeigen; die
Zustimmung braucht das Master-Passwort. `pair join` läuft auf dem neuen Gerät:
Es liest den Link (verborgene Abfrage oder `--link-file`), zeigt die
Sicherheitsnummer und stellt dieselbe Frage. Die Schlüssel verlassen das
vorhandene Gerät erst, wenn beide Ja gesagt haben. Siehe
[Kapitel 7](07-sync-and-devices.md#ein-cli-gerät-per-pairing-hinzufügen).

### devices

```
passreach devices
passreach devices revoke <gerät> [--yes]
```

`devices` listet die Geräte des Kontos: Id-Präfix, Name, Plattform, wann der
Server es zuletzt gesehen hat und welches dieses Gerät oder widerrufen ist. `devices revoke` entfernt ein
anderes Gerät (Name, Id oder Id-Präfix mit mindestens 4 Ziffern): Es fragt,
ob das Gerät sicher gesperrt war (`--yes` beantwortet das mit Ja), dann
nach dem Master-Passwort. Das widerrufene Gerät verliert den Zugang bei
seinem nächsten Sync. Ein vielleicht entsperrtes Gerät braucht eine
Schlüsselrotation, die dieser Build noch nicht kann: Der Befehl lehnt ab und
ändert nichts. Siehe [Kapitel 7](07-sync-and-devices.md#deine-geräteliste).

### recovery-code

```
passreach recovery-code [status]
passreach recovery-code create [--yes]
passreach recovery-code remove [--yes]
```

Mit einem Wiederherstellungs-Code setzt du ein neues Master-Passwort, wenn
du es vergessen hast (auf einem neuen Gerät zusammen mit dem Notfallkit).
`status` sagt, ob einer eingerichtet ist. `create` fragt nach dem
Master-Passwort und zeigt einmalig einen neuen Code, als `RC-` und 13
Gruppen zu 4 Zeichen: schreib ihn auf und bewahre ihn beim Notfallkit auf.
War schon ein Code eingerichtet, ersetzt `create` ihn (es fragt vorher;
`--yes` überspringt die Frage), und der alte Code gilt nicht mehr. `remove`
fragt nach dem Master-Passwort und entfernt den Code; ein vergessenes
Master-Passwort lässt sich dann nicht mehr zurücksetzen. Wer deinen
Wiederherstellungs-Code und dein Notfallkit hat, kann deinen Tresor öffnen.
Auch eine Schlüsselrotation macht den Code ungültig.

### passwd (Alias: change-password)

```
passreach passwd
```

Ändert das Master-Passwort. Es fragt nach dem aktuellen Master-Passwort und
dem neuen (am Terminal zweimal); das neue braucht mindestens 8 Zeichen. Ein
falsches aktuelles Passwort ändert nichts. Deine anderen Geräte entsperren
nach ihrer nächsten Synchronisierung mit dem neuen Passwort. Notfallkit und
Wiederherstellungs-Code bleiben gültig.

### kit (Alias: emergency-kit)

```
passreach kit [--out PATH]
```

Zeigt dein Notfallkit erneut (Konto-ID, Server, Server-Fingerabdruck,
Account Secret Key und Kit-Link), nachdem es nach dem Master-Passwort
gefragt hat. Mit `--out` schreibt es das Kit stattdessen als Textdatei, die
nur du lesen kannst (Modus 600); eine vorhandene Datei wird nie
überschrieben. Drucke sie aus und lösche dann die Datei: Sie enthält deinen
Account Secret Key.

### recover

```
passreach recover [--kit-file PFAD] [--device-name NAME]
```

Für ein vergessenes Master-Passwort. Auf einem Gerät mit gesperrtem Konto
fragt es nach dem Wiederherstellungs-Code und einem neuen Master-Passwort
(zweimal); das Gerät behält seinen Platz in der Geräteliste. Auf einem Gerät
ohne Konto fragt es zuerst nach dem Kit-Link aus dem Notfallkit (oder liest
ihn aus `--kit-file`); das Gerät tritt dann wie bei `login` dem Konto bei,
und das neue Master-Passwort wird gesetzt. Deine anderen Geräte fragen beim
nächsten Entsperren nach dem neuen Passwort. Der Wiederherstellungs-Code
gilt weiter; erstelle einen neuen, falls jemand ihn gesehen haben könnte.

### unlock

```
passreach unlock
```

Fragt einmal nach dem Master-Passwort und startet eine **CLI-Sitzung**: Ein
kleiner Hintergrundprozess (der Agent) hält die entsperrten Schlüssel und die
Server-Sitzung nur im Arbeitsspeicher, nie auf der Festplatte. Er lauscht auf
dem Socket `<data-dir>/run/agent.sock` in einem Ordner, den nur du öffnen
kannst (Rechte 0700).

```
Unlocked. The session stays open for 15 min after the last command; `passreach lock` ends it.
```

Solange die Sitzung läuft, gehen die Lesebefehle `ls`, `search`, `get`,
`copy`, `status`, `sync` und `generate` an den Agenten: keine
Passwortabfrage und keine neue Anmeldung am Server, daher bleiben die
Standard-Ratenlimits des Servers an. `add`, `edit` und `rm` fragen weiterhin
nach dem Passwort und melden sich an. Nach 15 Minuten ohne Befehl sperrt der
Agent und endet; `passreach lock` beendet ihn sofort. Ohne Sitzung fragt jeder
Befehl wie bisher nach dem Passwort. Einträge mit „Passwort erneut abfragen“
lassen sich über die Sitzung nicht anzeigen (der Agent hat kein Terminal); der
Befehl scheitert dann, er zeigt das Geheimnis nie.

In der Shell entsperrt der Befehl für den Rest der Shell (`Unlocked.`).

### lock

```
passreach lock
```

Sperrt den Tresor (`Locked.`). Der Client versucht vorher, noch nicht
synchronisierte Änderungen zu senden. Vor allem in der Shell nützlich.

### status

```
passreach status
```

Zeigt den Zustand dieses Geräts. Braucht kein Passwort.

```
Vault:        locked
Account:      de2025ec…3d4669
This device:  aca3472e…7be093
Servers:      http://127.0.0.1:8787
Fingerprint:  TA5Y6QONHGE7TRLEIXXQJY5MXZXN6JCO43WMFZ4UPNNXZ6MKMP7Q
Server trust: ok
Connection:   online, connected to the server
```

`Connection` ist `online, connected to the server`, `online, syncing now` oder
`offline, changes will be sent later`. Ist der Tresor entsperrt (in der
Shell), sagen drei weitere Zeilen in einfachen Worten, was noch auf den Server
wartet, wann dieses Gerät zuletzt synchronisiert hat und ob Einträge zu prüfen
sind:

```
Pending:      2 changes waiting for the server
Last sync:    5 minutes ago
Conflicts:    none
```

`Last sync` zählt ab der letzten erfolgreichen Synchronisation seit dem Start
von CLI oder Agent (vorher `not yet on this device (since the last start)`).

| Feld | Werte |
|---|---|
| Vault (Tresor) | `no account`, `locked`, `unlocked` |
| Server trust (Vertrauen in den Server) | `ok`; `server behind (re-uploading)`; `restoring`; `SERVER UNTRUSTED (<reason>)`; `SERVER IDENTITY MISMATCH`; `key grant rejected` |
| Connection (Verbindung) | `online, connected to the server`, `online, syncing now`, `offline, changes will be sent later` |

Was die Vertrauenszustände bedeuten:
[Kapitel 9](09-troubleshooting.md#vertrauenszustände-des-servers).
Ohne Konto erscheinen nur `Vault`, `Server trust` und `Connection`.

### sync

```
passreach sync
```

Holt die Änderungen anderer Geräte und sendet die ausstehenden Änderungen
dieses Geräts:

```
Synced: 0 received, 0 sent, 0 new conflict(s).
```

Da jeder einzelne Befehl beim Entsperren den Tresor holt, ist `sync` vor allem
in der Shell nützlich oder um die Verbindung zu prüfen.

```
passreach sync --watch
```

Synchronisiert einmal, bleibt dann verbunden und holt jede Änderung eines
anderen Geräts binnen etwa einer Sekunde, bis du Strg-C drückst:

```
Synced: 0 received, 0 sent, 0 new conflict(s). Watching for changes (Ctrl-C ends).
Changed: 1 received, 0 new conflict(s).
```

Der Server schickt nur einen Hinweis, dass sich etwas geändert hat; die CLI
holt und prüft die Änderung dann wie bei jeder Synchronisation. Reißt die
Verbindung ab, meldet sie `Connection lost (...)` und versucht es nach 1 s
erneut, danach höchstens alle 60 s. Sperren des Tresors oder ein Server, der
die Prüfungen nicht besteht, beendet den Befehl mit einem Fehler. `--watch`
läuft nie im Sitzungsagenten. Ein Server erlaubt höchstens fünf solcher
Live-Verbindungen je Gerät.

## Befehle für Einträge

Die Alpha-CLI legt **Logins** an (Name, Benutzername, Passwort, Adressen,
Tags, Notizen, Favorit) und hängt an jeden Eintrag **Anhänge** an (`attach`).
Andere Arten von Einträgen sind geplant; Einmal-Codes importierter Einträge
funktionieren (`totp`, `get`).

### ls (Alias: list)

```
passreach ls [--favorites | --archive | --trash | --codes] [--tag TAG]
```

Listet Einträge auf, einen pro Zeile:

```
68a24458  Bank           *    login      bob  bank.test
3cfbe54c  Example Forum       login      alice  community.forum.test
7c3fa29b  Mail                login      carol
3 item(s)
```

Spalten: Anfang der ID, Name, Markierungen, Art, Untertitel (der
Benutzername), Host der ersten Adresse. Markierungen: `*` Favorit, `T` hat
einen Code, `^` Änderung noch nicht synchronisiert, `!` hat einen Konflikt.
Eine leere Liste gibt `(no items)` aus.

| Option | Listet |
|---|---|
| (keine) | alle Einträge, die nicht archiviert und nicht im Papierkorb sind |
| `--favorites` | Favoriten |
| `--archive` | archivierte Einträge (die Alpha-CLI kann nichts archivieren) |
| `--trash` | Einträge im Papierkorb |
| `--codes` | Einträge mit Einmal-Code |
| `--tag TAG` | nur Einträge mit diesem Tag; lässt sich mit den Optionen oben kombinieren |

### search (Alias: find)

```
passreach search <terms…>
```

Volltextsuche über die Einträge; gibt dieselbe Liste aus wie `ls`.
Wortanfänge passen (`search Exa` findet „Example Forum“); `#tag` sucht nach
einem Tag (`search '#test'`; setze es in Anführungszeichen, denn `#` beginnt
in den meisten Shells einen Kommentar).

### match (Alias: for)

```
passreach match <url>
```

Zeigt die Einträge für eine Seitenadresse nach denselben Regeln, mit denen
die Extension füllt: „Here“ (Treffer) und „Related sites“ (ein anderer Host
derselben Website; die Extension füllt diese nur nach einer Bestätigung).
Eine Adresse ohne `https://` gilt als `https`. Beispiel:
`passreach match login.shop.co.uk`.
Alle Begriffe müssen passen. Durchsucht werden Namen, Adressen,
Benutzernamen, Notizen, Feldbezeichnungen und die übrigen nicht geheimen
Felder; Passwörter und andere verborgene Werte nie. Ab fünf Zeichen wird ein
Tippfehler toleriert (`search mialbox` findet „Mailbox“). Die Treffer sind
geordnet: Name vor Adresse vor Benutzername vor dem Rest. Filter lassen sich
mit Wörtern mischen:

| Filter | Behält |
|---|---|
| `#arbeit` | Einträge mit dem Tag `arbeit` oder `arbeit/…` |
| `type:login` | Einträge eines Typs (`login`, `card`, `note`, `identity`, …) |
| `is:fav` | Favoriten |
| `is:totp` | Einträge mit Einmalcode |
| `is:passkey` | Einträge mit Passkey |

Beispiel: `passreach search 'type:login is:fav #arbeit mail'`.


### get (Alias: show)

```
passreach get <item> [--show]
```

Zeigt einen Eintrag. Geheime Felder bleiben verdeckt, außer mit `--show`:

```
Name:      Example Forum
ID:        3cfbe54c0df354ff6ced8c6decbe497b
Type:      login
URL:       https://community.forum.test
Tags:      test
Username:  alice
Password:  ******** (--show to reveal)
```

Mit `--show` steht das Passwort im Klartext da und kann so im Verlauf deines
Terminals landen. Nimm lieber `copy`. Weitere Zeilen erscheinen, wenn es etwas
zu zeigen gibt: `Notes:`, `Passkey: <Seite> (<Konto>)` je gespeichertem
Passkey, `Attachments: N`,
`Conflicts: N (resolve in the app)`, `(in the trash)`.

Ein Feld mit Einmal-Code (TOTP) zeigt auch ohne `--show` den aktuellen Code mit
den verbleibenden Sekunden, zum Beispiel `Totp:      492039 (17 s left)`; das
Geheimnis dahinter wird nie ausgegeben.

### totp (Alias: code)

```
passreach totp <item>
```

Gibt den aktuellen Einmal-Code des Eintrags aus und wie lange er gilt:
`492039  (17 s left of 30 s)`. Unterstützt: TOTP (RFC 6238) und HOTP
(RFC 4226) mit SHA-1, SHA-256 oder SHA-512, 6 bis 10 Stellen, beliebige
Periode, sowie Steam-Guard-Codes (5 Zeichen). Das Geheimnis darf eine
`otpauth://totp/…`-, `otpauth://hotp/…`- oder `steam://…`-URI oder ein
blankes Base32-Geheimnis sein. Unbekannte Parameter werden abgelehnt, nie
geraten.

### copy (Alias: cp)

```
passreach copy <item> [--field LABEL]
```

Kopiert das Passwort des Eintrags, oder das Feld mit der angegebenen
Beschriftung (ohne Rücksicht auf Groß- und Kleinschreibung), in die
Zwischenablage und gibt zum Beispiel
`Password of "Bank" copied; the clipboard is cleared in 30 s.` aus. Ein
kleiner Hilfsprozess leert die Zwischenablage nach 30 Sekunden, wenn sie dann
noch den kopierten Wert enthält.

Werkzeuge für die Zwischenablage: `pbcopy`/`pbpaste` unter macOS; unter Linux
`wl-copy`/`wl-paste`, wenn `WAYLAND_DISPLAY` gesetzt ist, sonst `xclip`. Der
Wert geht über die Standardeingabe an das Werkzeug, nie als Argument in der
Befehlszeile.

### add

```
passreach add <name> [--type TYPE [--field LABEL=VALUE]…] [--url URL]… [--username NAME] [--generate [--length N] [--no-symbols]]
                     [--tag TAG]… [--notes TEXT] [--favorite]
```

Legt ein Login an. Ohne `--generate` fragt der Befehl nach dem Passwort des
Eintrags (auf einem Terminal zweimal); eine leere Antwort erzeugt eines.

```
$ passreach add Bank --url https://bank.test --username bob --generate --length 24 --no-symbols --favorite
Master password:
Added "Bank" (68a24458).
A password was generated; `passreach copy 68a24458` copies it.
```

| Option | Bedeutung |
|---|---|
| `--url URL` | Eine Adresse der Website; für mehrere wiederholen. Der Host entscheidet, wo die Erweiterung das Login anbietet. |
| `--username NAME` | Der Benutzername. |
| `--generate` | Das Passwort erzeugen, statt danach zu fragen. |
| `--length N` | Länge eines erzeugten Passworts, 8 bis 128 (Standard 20). |
| `--no-symbols` | Erzeugtes Passwort ohne Sonderzeichen. |
| `--words N` … | Stattdessen eine Passphrase; alle Optionen von [generate](#generate-alias-gen) gelten. |
| `--tag TAG` | Ein Tag; für mehrere wiederholen. |
| `--notes TEXT` | Notizen. |
| `--favorite` | Als Favorit markieren. |
| `--type TYP` | Ein anderer Eintragstyp: `card`, `identity`, `note`, `ssh-key`, `wifi`, `software-license`, `bank-account`, `id-document`, `api-access`, `custom`. |
| `--field BESCHRIFTUNG=WERT` | Mit `--type`: ein Wert für das Feld mit dieser Beschriftung oder Art (zum Beispiel `email`); für mehrere wiederholen. Unbekannte Beschriftungen werden eigene Felder. |

Mit `--type` fragt der Befehl nach jedem Feld des Typs, das du nicht mit
`--field` angegeben hast; eine leere Antwort lässt das Feld leer. Versteckte
Felder (Kartennummer, Prüfnummer, PIN, privater Schlüssel, Passwort) werden
immer ohne Echo abgefragt und auf der Befehlszeile abgelehnt, weil die
Shell-Historie sie behalten würde.

```
$ passreach add "Visa" --type card --field "Cardholder name=Ada Lovelace"
Card number (hidden, empty to skip):
Expiry date (empty to skip): 12/2030
Security code (hidden, empty to skip):
PIN (hidden, empty to skip):
Added Card "Visa" (3f0c19aa).
```

### edit

```
passreach edit <item> [--name NAME] [--url URL]… [--username NAME] [--password | --generate [--length N] [--no-symbols]]
                      [--tag TAG]… [--notes TEXT] [--favorite | --no-favorite]
```

Ändert einen Eintrag. Nur die angegebenen Teile ändern sich; geheime Felder,
die du nicht anfasst, bleiben erhalten, ohne angezeigt zu werden.

- `--url` und `--tag` **ersetzen** die ganze Liste der Adressen oder Tags
  durch die angegebenen Werte.
- `--password` fragt nach einem neuen Passwort (leer = erzeugen);
  `--generate` erzeugt direkt eines.
- `--notes` ersetzt die Notizen.

```
$ passreach edit Bank --username bob2 --notes "test note"
Master password:
Updated "Bank".
```

Ohne Option zum Ändern scheitert der Befehl mit
`nothing to change; see `passreach help``.

### rm (Aliase: remove, delete)

```
passreach rm <item> [--forever [--yes]]
```

Verschiebt den Eintrag in den Papierkorb:
`Moved "Mail" to the trash (kept 30 days).`
Mit `--forever` fragt der Befehl `Delete "Mail" for good? [y/N]` und löscht
den Eintrag endgültig (auch einen, der schon im Papierkorb liegt); `--yes`
überspringt die Frage. Die Alpha-CLI hat keinen Befehl, um einen Eintrag aus
dem Papierkorb zurückzuholen.

### attach (Alias: attachment)

```
passreach attach ls <eintrag>
passreach attach add <eintrag> <datei> [--name N]
passreach attach get <eintrag> <anhang> [--out PFAD] [--force]
passreach attach rm <eintrag> <anhang> [--yes]
```

Dateien an einem Eintrag, je bis 100 MiB. `add` verschlüsselt die Datei auf
diesem Gerät mit einem eigenen Zufallsschlüssel (der im verschlüsselten
Eintrag liegt) und lädt nur den Geheimtext hoch:
`Attached "passport.pdf" (183204 bytes, encrypted) to "Bank".`
`--name` speichert einen anderen Dateinamen. `ls` zeigt je Anhang eine Zeile:
Anfang der ID, Größe in Byte und Name. `<anhang>` ist der Name (ohne
Unterschied von Groß- und Kleinschreibung) oder mindestens 4 Zeichen der ID.

`get` lädt den Anhang herunter, prüft und entschlüsselt ihn und schreibt ihn
unter seinem gespeicherten Dateinamen ins aktuelle Verzeichnis oder nach
`--out PFAD`. Die Datei entsteht mit den Rechten 0600 und ersetzt nie eine
vorhandene Datei, außer mit `--force`. Ein veränderter oder abgeschnittener
Download wird abgelehnt: `AttachmentDamaged`.

`rm` fragt `Remove "passport.pdf" from "Bank"? [y/N]` (`--yes` überspringt
das) und entfernt den Anhang vom Eintrag. Die verschlüsselte Datei bleibt
vorerst auf dem Server (ein anderes Gerät kann noch auf sie verweisen); lesbar
ist sie dort nie.

`attach` läuft nicht über eine laufende `unlock`-Sitzung; ohne Shell fragt
es nach dem Master-Passwort.

### import

```
passreach import --bitwarden <datei>
```

Importiert einen Bitwarden-JSON-Export (in Bitwarden: *Werkzeuge → Tresor
exportieren*, Format `.json` oder `.json (Verschlüsselt)` mit
*Passwortgeschützt*). Bei einem passwortgeschützten Export fragt die CLI
nach dem Exportpasswort. Ein falsches Passwort oder eine beschädigte Datei
bricht den Import ab, bevor etwas geschrieben wird. Ein mit dem
Bitwarden-*Kontoschlüssel* verschlüsselter Export ist außerhalb von
Bitwarden nicht lesbar; exportiere dann passwortgeschützt oder
unverschlüsselt.

Übernommen werden: Logins (Benutzername, Passwort, TOTP, alle URIs mit
ihrer Abgleichsregel), sichere Notizen, Notizen, eigene Felder (versteckte
bleiben versteckt), der Ordner als Tag, die Favoriten-Markierung und die
erneute Abfrage des Master-Passworts. Karten und Identitäten werden zu
typisierten Karten- und Identitätseinträgen (Kartennummer, Prüfnummer,
Ablauf als Monat/Jahr, Adresse in einem Feld), sodass die Erweiterung sie
wie hier angelegte Einträge ausfüllt. Nicht übernommen und im Bericht am Ende aufgeführt (nur Titel und
Feldnamen, nie Werte): verknüpfte Felder, Passwortverlauf,
Passkeys, SSH-Schlüssel, Organisations-Sammlungen. Lösche die
unverschlüsselte Exportdatei danach; sie enthält alle Passwörter im
Klartext.

```
passreach import --csv <datei> [--map title=Name,url=URL,username=User,password=Pass]
passreach import --keepass <datei>
```

`--csv` liest einen CSV-Export und erkennt das Format an der Kopfzeile:
Bitwarden-CSV, Chrome/Edge/Brave (*Einstellungen → Passwörter →
Exportieren*) und Firefox (*about:logins → Zugangsdaten exportieren*).
Jede andere CSV braucht `--map`, das für `title`, `url`, `username`,
`password`, `notes`, `totp` und `folder` die Spalte nennt (Groß- und
Kleinschreibung egal). Zeilen ohne Titel erhalten den Hostnamen der
Website. Nicht zugeordnete Spalten nennt der Bericht mit Namen.

`--keepass` liest einen KeePass-2.x-XML-Export (*Datei → Exportieren →
KeePass XML (2.x)*). Gruppen werden zu einem Tag (`Arbeit/Shop`),
KeePass-Tags bleiben Tags, Titel, Benutzername, Passwort, URL, Notizen und
TOTP (`otp`) landen in ihren Feldern, weitere Einträge werden eigene Felder
(geschützte bleiben versteckt). Papierkorb und Eintragsverlauf werden
übersprungen; Anhänge nennt der Bericht.

CSV- und KeePass-XML-Dateien enthalten alle Passwörter im Klartext; die CLI
erinnert daran, die Datei nach dem Import zu löschen.

### export

```
passreach export --out <datei>
passreach import --passreach <datei>
```

`export` schreibt alle Einträge außerhalb des Papierkorbs (Felder mit
Werten, Adressen mit Abgleichsregel, Tags, Notizen, Favorit, erneute
Abfrage, Archiv-Status, den Passwortverlauf sowie Namen und Größen der
Anhänge) in eine verschlüsselte Datei. Die CLI fragt zweimal nach einem
Exportpasswort (mindestens 8 Zeichen) und, falls ein Eintrag das
Master-Passwort erneut verlangt, einmal nach dem Master-Passwort. Die Datei
wird mit Argon2id (256 MiB) und XChaCha20-Poly1305 versiegelt (Format PRX1,
`spec/cddl/50-local.cddl`), immer neu angelegt (nie überschrieben) und ist
nur für dich lesbar. Bewahre das Exportpasswort auf: ohne es lässt sich die
Datei nicht öffnen.

`import --passreach` liest eine solche Datei in den geöffneten Tresor und
gibt einen Bericht aus. Ein falsches Passwort oder jede Änderung an der
Datei bricht den Import ab, bevor etwas geschrieben wird. Nicht
wiederhergestellt und im Bericht genannt: der Passwortverlauf (bleibt in der
Datei), Inhalte von Anhängen (nur die Namen stehen in der Datei),
verknüpfte Felder. Ein zweiter Import legt die Einträge doppelt an.

### generate (Alias: gen)

```
passreach generate [--length N] [--no-symbols] [--no-upper] [--no-lower] [--no-digits] [--easy]
passreach generate --words N [--separator S] [--capitalize] [--number]
passreach generate --user [--email ADDRESS | --domain DOMAIN]
```

Gibt ein zufälliges Passwort oder eine Passphrase auf stdout aus und eine
Entropie-Schätzung auf stderr, zum Beispiel `about 129 bits of entropy (very
strong)`. Braucht kein Passwort und speichert nichts.

- **Passwort** (Standard): 20 Zeichen aus Groß- und Kleinbuchstaben, Ziffern
  und Sonderzeichen; jede gewählte Klasse kommt mindestens einmal vor.
  `--length` erlaubt 8 bis 128; `--no-…` lässt eine Klasse weg; `--easy`
  lässt die leicht verwechselbaren `0 O 1 l I` und Anführungszeichen weg.
- **Passphrase**: Jede der Optionen `--words` (3 bis 20, Standard 5),
  `--separator` (bis 8 Zeichen, Standard `-`), `--capitalize`, `--number`
  (eine Ziffer hinter einem Wort) verlangt Wörter aus der großen
  EFF-Wortliste (7776 Wörter, je etwa 12,9 Bit).

`passreach generate --user` gibt stattdessen einen Benutzernamen aus: ein
Zufallswort mit zwei Ziffern (`favorable66`); mit `--email me@example.org`
eine Plus-Adresse (`me+lark@example.org`), mit `--domain example.org` eine
Adresse für eine Catch-all-Domain.

Passwort- und Passphrase-Optionen lassen sich nicht mischen. Jedes Zeichen
und jedes Wort wird gleichverteilt aus der Zufallsquelle des Betriebssystems
gezogen (ohne Modulo-Verzerrung). Dieselben Optionen gelten für
`add --generate` und `edit --generate`:

```
$ passreach generate --words 6 --capitalize --number --separator ' '
Savior Bakeshop8 Mumbo Abstract Conclude Discern
about 83 bits of entropy (strong)
```

## Shell

```
passreach shell
```

Eine interaktive Sitzung mit einem einzigen Client: einmal entsperren, viele
Befehle ausführen.

```
passreach 0.0.0 shell — `help` lists commands, `quit` ends.
passreach (locked)> unlock
Master password:
Unlocked.
passreach (unlocked)> ls
…
passreach (unlocked)> quit
```

- Die Eingabeaufforderung zeigt den Zustand: `(no account)`, `(locked)` oder
  `(unlocked)`.
- Jeder Befehl von oben funktioniert ohne das vorangestellte `passreach`;
  globale Optionen musst du nicht erneut angeben.
- Wörter werden an Leerzeichen getrennt; für Werte mit Leerzeichen nimmst du
  einfache oder doppelte Anführungszeichen (`add "My Bank" --username "a b"`).
- Befehle, die den Tresor brauchen, entsperren ihn beim ersten Gebrauch.
- `quit`, `exit` oder Strg-D beenden die Shell; dabei sperrt sie den Tresor.
- Fehler erscheinen als `error: …`, und die Shell läuft weiter.
- In der Shell synchronisieren `add`, `edit` und `rm` nicht automatisch;
  führe `sync` aus (oder `lock`, das ausstehende Änderungen sendet). Eine
  Änderung liegt auf dem Gerät (signiert und verschlüsselt), bevor der Befehl
  Erfolg meldet; was beim Ende der Shell nicht synchronisiert ist, bleibt
  erhalten und wird bei der nächsten Synchronisation gesendet.

## Weitere Befehle

| Befehl | Bedeutung |
|---|---|
| `help` | Den Hilfetext ausgeben. |
| `version` | `passreach <version>` ausgeben. |
| `demo-info` | Mit `--fake`: das Demo-Master-Passwort, die Demo-Einladung und das Demo-Kit ausgeben (Demowerte, keine Geheimnisse). |

`passreach doctor`, das die Diagnoseseite der Erweiterung erwähnt, ist
**geplant** und existiert in der Alpha nicht.

## Exit-Status

| Status | Wann |
|---|---|
| 0 | Erfolg; auch `help`, `version` und ein normales Ende von `shell` |
| 1 | jeder Fehler: falsche Argumente, unbekannter Befehl, falsches Passwort, Server nicht erreichbar, Eintrag nicht gefunden, abgebrochene Bestätigung. Die Meldung steht auf der Standardfehlerausgabe als `error: …`. Hat `add`, `edit` oder `rm` geklappt, die anschließende Synchronisation aber nicht, ist der Status 0, und auf der Standardfehlerausgabe steht der Hinweis `note: the change is saved on this device and goes to the server at the next sync (…)`. |

Fehlermeldungen aus dem Client-Kern enden mit einem festen Code in eckigen
Klammern, zum Beispiel `error: That does not match. [WrongPassword]` (auf
Deutsch `error: Das passt nicht. [WrongPassword]`). Die Codes stehen in
[Kapitel 9](09-troubleshooting.md).

## Umgebungsvariablen

| Variable | Wirkung |
|---|---|
| `PASSREACH_DIR` | Standard-Datenverzeichnis, wenn `--data-dir` fehlt. |
| `PASSREACH_FILE_SLOTS` | Wenn gesetzt (macOS): den Account Secret Key in einer Datei (Rechte 0600) in `<data-dir>/slots/` statt im Schlüsselbund halten. Schwächer; für Rechner ohne Anmeldung und Tests. |
| `PASSREACH_DEBUG` | Wenn gesetzt (auf einen beliebigen Wert), geben Fehler aus dem Client-Kern zusätzlich eine Zeile für Entwickler auf der Standardfehlerausgabe aus, zum Beispiel `debug: Server { code: "RateLimited" }`. Enthält keine Geheimnisse. |
| `PASSREACH_BACKEND` | `fake` wählt das Demo-Backend, wie `--fake`. |
| `LC_ALL`, `LC_MESSAGES`, `LANG` | Sprache der Kern-Meldungen, wenn `--lang` fehlt (`de_DE.UTF-8` zählt als Deutsch; `C` und `POSIX` werden ignoriert). |
| `HOME` | Für das Standard-Datenverzeichnis `~/.passreach`. |
| `WAYLAND_DISPLAY` | Wählt unter Linux `wl-copy` für die Zwischenablage. |

## Beispiele

Ein Testkonto anlegen, Einträge hinzufügen und wieder lesen:

```sh
p() { passreach --data-dir ~/passreach-test/cli "$@"; }   # a shell function; works in zsh and bash
p init 'passreach:invite?u=…&f=…&t=…'
p add "Example Forum" --url https://community.forum.test --username alice --tag test
p ls --tag test
p get Example Forum
p copy Example Forum
```

Die erste Zeile definiert eine Shell-Funktion `p`, die in zsh und bash
funktioniert.

In einer Sitzung arbeiten:

```sh
passreach --data-dir ~/passreach-test/cli shell
```

Einen Testlauf skripten (Passwörter aus einer Pipe; nur Testdaten):

```sh
printf 'test-master-pw\n' | passreach --data-dir ~/passreach-test/cli ls
```

Die CLI ohne Server mit Demodaten ausprobieren:

```sh
passreach --fake shell        # master password: correct horse battery staple
```
