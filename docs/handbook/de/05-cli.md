# 5. Referenz des Kommandozeilen-Clients

`passreach` ist der Kommandozeilen-Client von PassReach. Er arbeitet mit
demselben Konto wie die Browser-Erweiterung und spricht mit deinem
`passreachd`.

> PassReach ist eine Alpha. Lies die [Warnung zur Alpha](index.md), bevor du
> echte Passwörter speicherst.

## Wie sich die Alpha-CLI verhält

Lies das zuerst; es erklärt die meisten Überraschungen.

- **Jeder Befehl ist eine eigene Sitzung.** Ein Befehl, der den Tresor
  braucht (`ls`, `get`, `add`, …), fragt nach dem Master-Passwort, öffnet den
  Tresor, holt Neues, erledigt seine Arbeit und vergisst am Ende die Schlüssel.
  Mit [`passreach unlock`](#unlock) oder [`passreach shell`](#shell) bleibst du
  über mehrere Befehle hinweg entsperrt.
- **Sie arbeitet auch ohne Server.** Der Tresor bleibt verschlüsselt auf diesem
  Gerät. Ist der Server aus, zeigt `status` `offline`, und du kannst Einträge
  weiter lesen und ändern. Ein Konto anlegen, ein neues Gerät anmelden, Pairing
  und Anhänge brauchen den Server.
- **Änderungen werden sofort synchronisiert.** Nach `add`, `edit` und `rm`
  synchronisiert die CLI, bevor sie endet. Scheitert das, ist die Änderung
  schon auf diesem Gerät gespeichert; die CLI gibt einen Hinweis aus, endet mit
  Status 0 und sendet die Änderung bei der nächsten Synchronisation (siehe
  [Exit-Status](#exit-status)).
- **`passreach unlock` öffnet eine Sitzung** für Lesebefehle und einfache
  Änderungen, damit sie sich nicht neu anmelden und der Server seine Standard-Ratenlimits behält
  ([unlock](#unlock)). Starte den Server nicht mit `--no-rate-limits`.
- Abfragen (`Master password:` und Ähnliche) gehen auf die
  Standardfehlerausgabe, Ergebnisse auf die Standardausgabe. Verdeckte
  Abfragen schalten das Echo des Terminals ab. Ist die Standardeingabe kein
  Terminal (eine Pipe), liest jede Abfrage eine einfache Zeile, und neue
  Passwörter werden nur einmal abgefragt; so lassen sich Testläufe skripten
  (`recover` fragt immer zweimal nach dem neuen Passwort).
- Manche Befehle fragen noch einmal nach dem Master-Passwort, obwohl sie den
  Tresor gerade geöffnet haben: `passwd`, `recovery-code create` und `remove`,
  `rotate` und `devices revoke`. Das zweite Mal beweist, dass du es bist.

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
  init [<invite-link>] [--yes] [--device-name N]
                                  create an account (prints the emergency kit)
  login [--kit-file PATH]         join an existing account on this device
                                  (emergency kit + master password)
  pair start                      add a new device: shows a pairing link,
                                  then the safety number; approve with the
                                  master password
  pair join [--link-file PATH]    join an account from another device's
                                  pairing link (asks for it if no file)
  devices                         the account's devices (name, platform, last seen)
  devices rename <name>           give this device a new name, shown on all
                                  devices (update passreach on them first)
  devices revoke <device> [--yes] remove a device (name, id or id prefix);
                                  needs the master password. Rotates the keys
                                  unless the device was surely locked; --yes
                                  asks nothing and rotates (--out: the new kit
                                  as a file). Shows every device that stays;
                                  --keep / --drop <device> change that list.
                                  --revoke-only keeps the keys: this does not
                                  stop anyone who already has them
  rotate [--yes] [--out PATH]     rotate the account keys (lost device, or
                                  on demand): re-encrypts the vault, shows
                                  the new emergency kit (--out: as a file)
  rotate status                   whether a key rotation waits for its kit
  rotate confirm-kit              the new kit is printed or saved: finish
  recovery-code [status]          whether a recovery code is set up
  recovery-code create [--yes]    create (or replace) the recovery code; shown
                                  once; needs the master password
  recovery-code remove [--yes]    remove the recovery code (master password)
  passwd                          change the master password (asks for the
                                  current and the new one; other devices then
                                  unlock with the new one)
  kit [--out PATH]                show the emergency kit again (master
                                  password); --out writes it as a text file
                                  (mode 600) to print and then delete
  recover [--kit-file PATH]       forgot the master password: recovery code +
                                  new password (a new device also needs the kit)
  unlock                          start a CLI session (15 min idle): reads
                                  and simple changes then need no password
  lock                            end the session / lock the vault
  status                          account, lock, server trust, sync state
  sync [--watch]                  sync now; --watch follows changes live
  after-restore [status]          after the server was restored from a backup:
                                  which devices are missing
  after-restore confirm [--lost DEVICE]… [--yes]
                                  no device is missing: let them sync again
                                  (--lost: go on without this one)
  after-restore bring-over        on a device the others went on without:
                                  bring its changes over (master password)
  log [--limit N]                 security log: devices added/revoked, password,
                                  recovery code, key rotation, kit shown (alias security-log)
  doctor [<server-url>]           check the connection to the server step by step

Items
  ls [--favorites|--archive|--trash|--codes] [--tag T]
  search <terms…>                 full-text search (#tag, prefixes)
  match <url>                     items for a page address (autofill rules)
  get <item> [--show]             show fields; secrets only with --show
  totp <item>                     show the current one-time code and seconds left
  copy <item> [--field LABEL]     copy the password (or a field); cleared after 30 s
  type <item> [--field LABEL] [--enter] [--no-tab] [--delay S] [--yes] [--dry-run]
                                  type user name, Tab, password (or one field) into
                                  the window that has the focus after a countdown
                                  (osascript on macOS, xdotool/wtype on Linux)
  pick [<terms>] [--field LABEL] [--show]
                                  fuzzy-find an item, choose it from a numbered list,
                                  then copy it (or show it with --show)
  open <item> [--copy]            open the item's web address in the browser;
                                  --copy also copies the password (30 s)
  ssh-add <item> [--lifetime S] [--confirm]
                                  add an SSH key item to the running ssh-agent
                                  (through ssh-add's stdin, never a file)
  ssh-key <item>                  print the public key of an SSH key item
  add <name> --type ssh_key --key-file PATH
                                  store an SSH key from its file (and PATH.pub);
                                  asks nothing: other fields only from --field
  wifi-qr <item>                  show a Wi-Fi item as a QR code to join (needs qrencode)
  add <name> [--url U]… [--username U] [--generate [generator options]]
             [--tag T]… [--notes N] [--favorite] [--totp] [--reprompt]
                                  add a login; asks for the password, empty = generate;
                                  --totp asks for the one-time code secret or otpauth:// link
  add <name> --note --notes TEXT [--tag T]…
                                  add a secure note
  add <name> --type card|identity|… [--field Label=value]…
                                  add another item type (an unknown type lists
                                  them); hidden fields are asked for
  edit <item> [--name N] [--url U]… [--username U] [--password|--generate]
              [--tag T]… [--notes N] [--favorite|--no-favorite] [--totp]
              [--reprompt|--no-reprompt]
  rm <item> [--forever [--yes]]   move to the trash (or delete for good)
  attach ls <item>                list an item's attachments
  attach add <item> <file> [--name N]
                                  encrypt and upload a file (at most 100 MiB)
  attach get <item> <attachment> [--out PATH] [--force]
                                  download and decrypt (file mode 0600)
  attach rm <item> <attachment> [--yes]
                                  remove an attachment from the item
  restore <item>                  bring an item back from the trash
  restore <item> --revision N     bring back an old version (see history)
  empty-trash [--yes]             delete everything in the trash for good
  archive <item> / unarchive <item>
                                  move into / out of the archive
  fav <item> / unfav <item>       mark / unmark as favourite
  duplicate <item>                copy an item ("… (copy)")
  tags                            every tag with its item count
  conflicts [--show]              items changed on two devices, with both values
  conflicts resolve <item> [--number N] --keep|--use-other
                                  keep the values the item has now or take the
                                  other ones; --number: only this one
  health                          weak, reused and old passwords, logins without 2FA
                                  (and sites that offer it), logins without address;
                                  offline, nothing is sent
  run --env VAR=<item>[#field]… -- <command> [args]
                                  run a command with secrets in its environment
                                  (password unless #field names another field)
  history <item>                  revisions of an item (who, when, what)
  history restore <item> --revision N
                                  go back to an older revision (as a new one)
  import --bitwarden <file>       import a Bitwarden JSON export (plain or password-protected)
  import --passreach <file>       import an encrypted PassReach export (PRX1)
  import --csv <file> [--map M]   import a CSV (Bitwarden, Chrome/Edge, Firefox; others with
                                  --map title=Name,url=URL,username=User,password=Pass,...)
  import --keepass <file>         import a KeePass 2.x XML export
                                  every import leaves out what the vault already has and
                                  says so (--include-duplicates imports it anyway), and
                                  names everything it could not take over
  export --out <file>             encrypted export of all items with history, passkeys and
                                  trash (PRX1); asks for master and export password
  export --format bitwarden --out <file>
                                  password-protected Bitwarden JSON (for Bitwarden apps)
  generate [--length N] [--no-symbols] [--no-upper] [--no-lower] [--no-digits] [--easy]
                                  random password (default 20 characters, all classes;
                                  --easy leaves out 0 O 1 l I and quotes)
  generate --words N [--separator S] [--capitalize] [--number]
                                  passphrase from the EFF large word list (default 5 words, separator -)
  generate --user [--email ADDRESS | --domain DOMAIN]
                                  user name: random word, plus address or catch-all address

  shell                           interactive session: stays unlocked between commands;
                                  Tab completes commands and item names, up/down
                                  recalls earlier lines (kept in memory only)

Settings and tools
  settings                        account settings (shared with the extension)
  settings set default-match host|domain|exact|prefix|never
  settings set servers URL[,URL…] server endpoints (https://, 1 to 8)
  settings never-save add|rm HOST never offer to save logins on HOST
  config [list]                   show the CLI settings
  config set <key> <value>        server (URL), lock-minutes (1-480, session idle time)
  config get|unset <key>, config path
  completions bash|zsh|fish       print a shell completion script
  man                             print the man page (roff)
  help, version

Scripting
  --json                          JSON output for ls, search, get, totp, status,
                                  devices, tags, history, duplicate, health,
                                  attach ls, conflicts,
                                  log, recovery-code, doctor, settings, config
                                  (get --json shows hidden values only with --show)
  Exit codes: 0 ok, 1 error, 2 wrong usage, 3 locked / no account / wrong
  password, 4 no or ambiguous match, 5 cancelled

<item> is a name, an id, a unique id prefix (8 hex digits as `ls` shows) or a
search with one hit.

Backends: without --fake the real client (your account on passreachd) is used.
--fake runs pr-client's in-memory demo: sample vault, master password
"correct horse battery staple", nothing is kept after the process ends —
use `passreach --fake shell` for a session. --empty starts without account
(try `init` and `login`; demo kit key: see `passreach --fake demo-info`).
```

## Globale Optionen

Globale Optionen dürfen überall in der Befehlszeile stehen, vor oder nach dem
Befehl.

| Option | Bedeutung |
|---|---|
| `--data-dir DIR` | Wo dieses Gerät seine Daten ablegt. Standard: `$PASSREACH_DIR`, sonst `~/.passreach`. Wird mit den Rechten 0700 angelegt, falls es fehlt. |
| `--lang en\|de` | Sprache der Meldungen aus dem Client-Kern (Fehlertexte). Standard: aus `LC_ALL`, `LC_MESSAGES` oder `LANG`, sonst Englisch. Die meisten eigenen Texte der CLI gibt es nur auf Englisch. |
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

Ohne Link greift diese Version auf die Einladung des Demo-Backends zurück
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
Enter the kit link (passreach:kit?…) from your emergency kit; on a signed-in device `passreach kit` shows it.
Kit link:
Master password:
Signed in; this device has joined the account.
Account: de2025ec…3d4669  Device: 0879ea07…416e0c
```

| Option | Bedeutung |
|---|---|
| `--kit-file PATH` | Den Kit-Link aus einer Datei lesen (Leerraum davor und dahinter wird ignoriert). |
| `--device-name NAME` | Name dieses Geräts. |

Nur der vollständige Kit-Link funktioniert; ein bloßer Account
Secret Key scheitert mit `InvalidInput: kit (Malformed)`. Siehe
[Kapitel 7](07-sync-and-devices.md#ein-zweites-gerät-hinzufügen).

Danach ist das Gerät fertig: Es öffnet sich auch ohne Server.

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
passreach devices rename <name>
passreach devices revoke <gerät> [--yes] [--revoke-only]
                  [--keep <gerät>]... [--drop <gerät>]... [--out PFAD]
```

`devices` listet die Geräte des Kontos: Id-Präfix, Name, Plattform, wann der
Server es zuletzt gesehen hat und welches dieses Gerät oder widerrufen ist.
`devices rename` gibt **diesem** Gerät einen neuen Namen (1 bis 64 Byte, keine
Steuerzeichen; einen Namen mit Leerzeichen in Anführungszeichen setzen). Der Name wird in die
Kontokette signiert, und jedes Gerät zeigt ihn nach seinem nächsten Sync. Ein
Gerät kann nur sich selbst umbenennen. **Aktualisiere PassReach vorher auf
allen deinen Geräten**: Eine Version ohne diesen Befehl verweigert den Sync,
sobald ein Gerät umbenannt wurde.

`devices revoke` entfernt ein
anderes Gerät (Name, Id oder Id-Präfix mit mindestens 4 Ziffern). Es fragt,
ob das Gerät sicher gesperrt war, zeigt jedes Gerät, das bleibt (wann und von
wem hinzugefügt), und fragt nach dem Master-Passwort. Geräte, die das
entfernte Gerät hinzugefügt hat, bleiben nur, wenn du sie mit `--keep`
nennst; `--drop` entfernt ein weiteres.

Außer wenn du sagst, dass es sicher gesperrt war, werden zusätzlich die
Kontoschlüssel rotiert (wie bei `passreach rotate`, unten): Das neue Notfallkit
wird gezeigt und du bestätigst es; danach werden die Logins aufgelistet, die
das Gerät lesen konnte. `--yes` stellt keine Fragen und nimmt diesen sicheren
Weg; mit `--out` kommt das neue Kit in eine Datei und die Rotation wird
abgeschlossen. `--revoke-only` behält die Schlüssel: Der Server weist das Gerät
ab dann ab, aber wer die Schlüssel schon von diesem Gerät hat, kann weiter
lesen, was er kopiert hat. Siehe [Kapitel 7](07-sync-and-devices.md#deine-geräteliste).

### after-restore

```sh
passreach after-restore [status]
passreach after-restore confirm [--lost GERÄT]… [--yes]
passreach after-restore bring-over
```

Nur nach dem Zurückspielen einer Server-Sicherung
([Kapitel 3](03-server.md#was-ein-zurückspielen-für-die-clients-bedeutet)).
Ohne Unterbefehl zeigt es, von wann die Sicherung ist, welche Geräte der Server
kennt und welche noch nicht vollständig sind. `confirm` fragt für jedes davon, ob es
ohne dieses Gerät weitergehen soll, dann, ob nach der Sicherung ein Gerät dazukam, und
lässt danach alle wieder abgleichen. `--lost` beantwortet die erste Frage für ein Gerät
(Name oder ID), `--yes` die zweite; ist dann noch ein Gerät nicht vollständig, das du
nicht genannt hast, ändert der Befehl nichts. Hält das Gerät, auf dem du den Befehl
ausführst, selbst etwas zurück, steht das unter der Liste. `bring-over` holt ein Gerät zurück, ohne das die anderen
weitergemacht haben: Es fragt nach dem Master-Passwort der anderen Geräte und
übernimmt alles, was nur dieses Gerät hat.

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
Gruppen zu 4 Zeichen: Schreib ihn auf und bewahre ihn **getrennt** vom
Notfallkit auf, denn beide zusammen öffnen deinen Tresor.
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
nach ihrer nächsten Synchronisierung mit dem neuen Passwort und nennen bis dahin
das Gerät, das es geändert hat
([Kapitel 7](07-sync-and-devices.md#das-master-passwort-wurde-auf-einem-anderen-gerät-geändert)).
Notfallkit und Wiederherstellungs-Code bleiben gültig.

Danach fragt es, ob jemand anders das alte Master-Passwort kennen könnte. Die
Eingabetaste lässt es bei der Vorgabe Nein, ebenso das Ende der Eingabe eines Skripts.
Mit `y` oder `j` geht es direkt mit [`rotate`](#rotate-alias-rotate-keys) weiter: Prüfe die Geräte, die
bleiben, und bewahre das neue Notfallkit auf. Wird das unterbrochen, ist das Passwort
trotzdem geändert, und PassReach sagt bei jedem Entsperren und in `status`, dass die
Schlüssel noch nicht erneuert sind; `passreach rotate` holt es nach.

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

### rotate (Alias: rotate-keys)

```
passreach rotate [--yes] [--keep <gerät>]... [--drop <gerät>]... [--out PFAD]
passreach rotate status
passreach rotate confirm-kit [--yes]
```

Rotiert die Kontoschlüssel (nach einem verlorenen Gerät oder auf Wunsch):
fragt zuerst (`--yes` überspringt die Fragen), zeigt jedes Gerät, das bleibt
(wie `devices revoke`), fragt dann nach dem Master-Passwort;
verschlüsselt jeden Eintrag neu, zeigt das neue Notfallkit (mit `--out` als
Datei mit Modus 600) und fragt, ob es gedruckt oder gespeichert ist. Ja
schließt die Rotation ab; Nein lässt sie offen bis
`passreach rotate confirm-kit`. Das alte Kit öffnet das Konto nicht mehr, und
ein Wiederherstellungscode wird ungültig. Vernichte das alte Kit, sobald eine neue
Sicherung des Servers außerhalb des Servers liegt; ältere Sicherungen öffnen sich
nur damit. `status` meldet,
ob eine Rotation offen ist und wie viele Einträge neu verschlüsselt sind.
Solange eine Rotation offen ist, schließt `rotate` diese ab; mit `--keep` oder
`--drop` ersetzt eine neue Rotation für andere Geräte sie.
Andere Geräte übernehmen die neuen Schlüssel bei ihrem nächsten entsperrten
Sync; siehe [Kapitel 7](07-sync-and-devices.md#schlüsselrotation).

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

Vor jedem Befehl sieht der Agent nach, was andere `passreach`-Befehle auf diesem
Gerät inzwischen geändert haben, auch ohne den Server. Wurden inzwischen auf diesem
Gerät die Schlüssel erneuert (`rotate`, auch als Teil von `passwd`), endet die Sitzung:
Nur das Master-Passwort öffnet die neuen Schlüssel, deshalb fragt der Befehl danach.

Solange die Sitzung läuft, gehen diese Befehle an den Agenten: keine
Passwortabfrage und keine neue Anmeldung am Server, daher bleiben die
Standard-Ratenlimits des Servers an.

- lesen: `ls`, `search`, `match`, `get`, `copy`, `totp`, `status`, `sync`,
  `generate` (ohne die Entropie-Schätzung), `tags`, `history`, `health`,
  `devices`, `security-log`, `conflicts` (die Liste), `recovery-code status`,
  `rotate status`, `settings` (die Liste), `attach ls`, `ssh-key`, `wifi-qr`
  sowie die Werte für `run --env`, `type` und `pick` (der Befehl selbst läuft in deiner Shell);
- ändern (danach sofort synchronisiert): `fav`/`unfav`,
  `archive`/`unarchive`, `rm` (in den Papierkorb), `restore`, `duplicate`,
  `edit` ohne `--password` und `--totp` sowie `add` mit `--generate`,
  `--note` oder `--type … --key-file`.

Alles, was eine Antwort im Terminal braucht (ein neues Passwort, ein
Code-Geheimnis, eine Bestätigung wie bei `rm --forever`), mit Dateien arbeitet
(`import`, `export`, `attach add/get`) oder das Master-Passwort erneut
nachweist (`kit`, `passwd`, `recovery-code create`, `devices revoke`), läuft
in deinem eigenen Prozess und fragt nach dem Passwort. Nach 15 Minuten ohne Befehl sperrt der
Agent und endet; `passreach lock` beendet ihn sofort. Ohne Sitzung fragt jeder
Befehl wie bisher nach dem Passwort. Einträge mit „Passwort erneut abfragen“
lassen sich über die Sitzung nicht anzeigen (der Agent hat kein Terminal); der
Befehl scheitert dann, er zeigt das Geheimnis nie. Eine Änderung an so einem
Eintrag läuft stattdessen in deinem eigenen Prozess und fragt dort.
Ohne Sitzung erreichen etwa fünf Befehle pro Minute das Anmeldelimit des
Servers; die CLI sagt dann „Der Server begrenzt gerade die Anfragen von dieser
Adresse“ (Code `RateLimited`). Eine Minute warten oder `passreach unlock`
verwenden.

`cannot open the session socket: path must be shorter than SUN_LEN` heißt: Der
Pfad des Datenverzeichnisses ist zu lang für einen Socket (etwa 100 Zeichen
samt `/run/agent.sock`). Wähle ein kürzeres `--data-dir`.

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
Shell oder mit einer Sitzung), sagen drei weitere Zeilen in einfachen Worten, was noch auf den Server
wartet, wann dieses Gerät zuletzt synchronisiert hat und ob Einträge zu prüfen
sind:

```
Pending:      2 changes waiting for the server
Last sync:    5 minutes ago
Conflicts:    none
```

`Last sync` ist die letzte erfolgreiche Synchronisation dieses Geräts; sie
bleibt gespeichert, wenn das Programm endet.

| Feld | Werte |
|---|---|
| Vault (Tresor) | `no account`, `locked`, `unlocked` |
| Server trust (Vertrauen in den Server) | `ok`; `SERVER UNTRUSTED (<reason>)`; `SERVER IDENTITY MISMATCH`. Nach dem Zurückspielen einer Server-Sicherung: `server behind (re-uploading)` oder `restoring (waits for your devices: passreach after-restore)`. `aus dem Konto entfernt`: Ein anderes Gerät hat dieses entfernt; `neue Schlüssel fehlen`: Die Kontoschlüssel wurden gewechselt, und dieses Gerät hat die neuen nicht bekommen; dazu steht jeweils, was du tun kannst. `status` prüft den Tresor nicht und kann deshalb `ok` zeigen, während `ls` und `sync` mit `[ServerUntrusted]` scheitern; dann zählt der Fehler. |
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

Da jeder einzelne Befehl beim Entsperren Neues holt, ist `sync` vor allem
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

Die CLI legt **Logins** an (Name, Benutzername, Passwort, Adressen, Tags,
Notizen, Favorit, Einmal-Code), **sichere Notizen** (`add --note`) und jede
andere Art von Eintrag (`add --type`, siehe [add](#add)). Dateien hängst du mit
[`attach`](#attach-alias-attachment) an.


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
| `--archive` | archivierte Einträge (siehe [`archive`](#weitere-befehle-für-einträge)) |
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

#### Suchbegriffe und Filter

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
`Conflicts: N (see: passreach conflicts)`, `(in the trash)`.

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

### type

```
passreach type <item> [--field LABEL] [--enter] [--no-tab] [--delay SEKUNDEN] [--yes] [--dry-run]
```

Tippt die Anmeldung in das Fenster, das den Tastaturfokus hat: für
Desktop-Apps, Systemdialoge, Remote-Desktops und alles, was die
Browser-Erweiterung nicht ausfüllen kann. Standardmäßig tippt es den
Benutzernamen, drückt Tab und tippt das Passwort (nur das vorhandene, wenn
der Eintrag nur eins davon hat). `--field LABEL` tippt stattdessen ein
einzelnes Feld: eine Feldbeschriftung (ohne Rücksicht auf Groß- und
Kleinschreibung) oder eines der Wörter `username`, `password` und `totp`
(der aktuelle Einmalcode). `--enter` drückt am Ende die Eingabetaste,
`--no-tab` tippt nur den Benutzernamen (für Anmeldungen, die je Seite einen
Wert abfragen).

Bevor etwas getippt wird, nennt `type`, was es tippen wird, ohne Werte (zum
Beispiel `Username (5 Zeichen), Tab, Password (20 Zeichen)`), und fragt nach
einer Bestätigung. Nach `j` läuft ein Countdown (`--delay`, standardmäßig 3
Sekunden, höchstens 30); wechsle währenddessen in das Zielfenster und klicke
in das erste Eingabefeld. `--yes` überspringt die Frage (der Countdown läuft
trotzdem), `--dry-run` zeigt nur den Plan und tippt nichts. Ohne Terminal
für die Antwort und ohne `--yes` wird nichts getippt. Läuft eine
CLI-Sitzung (`passreach unlock`), wird der Eintrag über die Sitzung gelesen;
das Master-Passwort wird dann nicht abgefragt, außer bei Einträgen mit
erneuter Abfrage.

Werkzeuge: `osascript` (System Events, in macOS eingebaut), `xdotool` unter
X11 und `wtype` unter Wayland (wlroots-Compositoren wie Sway; GNOME und KDE
bieten es nicht). Werte gehen über die Standardeingabe an das Werkzeug, nie
als Argument in der Befehlszeile; die Fehlerausgabe des Werkzeugs wird nie
angezeigt, weil sie den Wert zitieren könnte.

Grenzen:

- PassReach sieht nicht, welches Fenster beim Ende des Countdowns den Fokus
  hat: Das Fenster im Vordergrund bekommt die Tastenanschläge, auch ein
  Chatfenster. Prüfe das vor dem Bestätigen; `--dry-run` zeigt, was getippt
  würde.
- Unter macOS braucht die Terminal-App (Terminal, iTerm2, …) die
  Berechtigung für Bedienungshilfen: Systemeinstellungen › Datenschutz &
  Sicherheit › Bedienungshilfen. Ohne sie bricht `type` mit einem Hinweis
  darauf ab.
- Zeichen außerhalb von ASCII können je nach Tastaturbelegung und Ziel-App
  anders ankommen. Geschützte Eingabefelder, die künstliche Tastenanschläge
  sperren (manche Spiele, manche Passwortabfragen mit „Secure Input“),
  bekommen nichts.
- Werte mit Zeilenumbruch, Tab oder anderen Steuerzeichen werden abgelehnt
  (sie würden Tasten drücken, die du nicht verlangt hast); nimm dafür
  `copy`.
- Windows wird noch nicht unterstützt.

### pick

```
passreach pick [<terms>] [--field LABEL] [--show]
```

Unscharfe Suche über die Namen der Einträge: Die Buchstaben von `<terms>`
müssen in dieser Reihenfolge im Namen vorkommen, nicht unbedingt
nebeneinander (`pick gh` findet `GitHub`). Treffer an Wortanfängen und
zusammenhängende Buchstaben stehen vorn. Bei genau einem Treffer wird der
Eintrag sofort genommen; sonst erscheinen bis zu 15 Treffer mit Nummern, und
`Number (1-N, empty cancels):` fragt nach der Wahl. Der gewählte Eintrag wird
dann wie bei `copy` kopiert (Passwort oder das mit `--field` genannte Feld;
nach 30 s gelöscht) oder mit `--show` wie bei `get` angezeigt (Geheimnisse
bleiben verborgen). Eine leere Antwort bricht ab (Exit-Code 5); ohne
`<terms>` kommt jeder Eintrag in Frage. Läuft eine CLI-Sitzung
(`passreach unlock`), listet und kopiert `pick` über die Sitzung; das
Masterpasswort wird dann nicht abgefragt.

### SSH-Schlüssel, Webadressen und WLAN

```
passreach add <name> --type ssh_key --key-file PATH [--field Comment=TEXT]
passreach ssh-add <item> [--lifetime SECONDS] [--confirm]
passreach ssh-key <item>
passreach open <item> [--copy]
passreach wifi-qr <item>
```

- `add --type ssh_key --key-file ~/.ssh/id_ed25519` speichert den privaten
  Schlüssel aus der Datei und, falls `~/.ssh/id_ed25519.pub` vorhanden ist,
  den öffentlichen. Die Schlüsseldatei kann danach von der Platte gelöscht
  werden.
- `ssh-add <item>` übergibt den privaten Schlüssel über die Standardeingabe
  an `ssh-add -`, sodass der laufende ssh-agent (`SSH_AUTH_SOCK`) ihn hält;
  der Schlüssel wird nie in eine Datei geschrieben. `--lifetime 3600`
  entfernt ihn nach einer Stunde wieder aus dem Agenten (`ssh-add -t`),
  `--confirm` lässt den Agenten vor jeder Verwendung fragen (`ssh-add -c`).
  Bei einem Schlüssel mit Passphrase fragt ssh-add danach. Ohne laufenden
  Agenten bricht der Befehl mit einem Hinweis ab (`eval "$(ssh-agent)"`).
- `ssh-key <item>` gibt den öffentlichen Schlüssel aus, zum Beispiel für
  `~/.ssh/authorized_keys` oder einen Git-Host (`--json` liefert Name und
  Schlüssel). Das geht auch über eine CLI-Sitzung.
- `open <item>` öffnet die erste Webadresse des Eintrags im
  Standardbrowser (`open` unter macOS, `xdg-open` unter Linux). Geöffnet
  werden nur `http://`- und `https://`-Adressen (oder ein bloßer Hostname,
  als `https://`), nie `file:`, `javascript:` oder App-Links. `--copy`
  kopiert zusätzlich das Passwort; es wird nach 30 s gelöscht.
- `wifi-qr <item>` zeigt einen WLAN-Eintrag (Felder `Network name`,
  `Password`, `Security`) als QR-Code im Terminal; Telefone treten dem Netz
  durch Scannen bei. Nötig ist `qrencode` (`brew install qrencode`,
  `apt install qrencode`). Der Code enthält das Passwort: Zeigen Sie ihn nur
  Personen, die dem Netz beitreten dürfen.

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

Weitere Optionen von `add`:

- `--note` legt statt eines Logins eine sichere Notiz an: ohne Benutzername,
  Passwort oder Einmal-Code; der Text kommt aus `--notes`, zum Beispiel
  `passreach add Tür --note --notes "Code 1234"`.
- `--totp` fragt (verdeckt, damit es nicht im Verlauf der Shell landet) nach
  einem Einmal-Code-Geheimnis in Base32 oder einem `otpauth://`-Link und
  speichert es als Einmal-Code-Feld; `passreach totp <item>` zeigt dann den Code.
- `--reprompt` lässt den Eintrag vor dem Zeigen oder Kopieren eines
  Geheimnisses noch einmal nach dem Master-Passwort fragen.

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

`edit` nimmt außerdem `--totp` (fragt verdeckt nach einem neuen
Einmal-Code-Geheimnis) und `--reprompt` oder `--no-reprompt`. `--no-reprompt`
fragt nach dem Master-Passwort, ebenso das Wiederherstellen einer Fassung aus
der Zeit vor `--reprompt`.

### rm (Aliase: remove, delete)

```
passreach rm <item> [--forever [--yes]]
```

Verschiebt den Eintrag in den Papierkorb:
`Moved "Mail" to the trash (kept 30 days).`
Mit `--forever` fragt der Befehl `Delete "Mail" for good? [y/N]` und löscht
den Eintrag endgültig (auch einen, der schon im Papierkorb liegt); `--yes`
überspringt die Frage. `passreach restore <item>` holt ihn zurück (siehe „Weitere Befehle
für Einträge“).
Ein Eintrag, den `ls` ohne Namen als `(damaged)` zeigt, hat keine Fassung, die
dieses Gerät lesen kann. Er kann nicht in den Papierkorb; `rm <id> --forever`
löscht ihn.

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

Übernommen werden alle Eintragsarten: Logins (Benutzername, Passwort, TOTP,
alle URIs mit ihrer Abgleichsregel, Passkeys), sichere Notizen, Karten,
Identitäten und SSH-Schlüssel, dazu eigene Felder jeder Art (versteckte
bleiben versteckt, verknüpfte bleiben verknüpft), der Passwortverlauf mit
Datum, Anlage- und Änderungsdatum, Ordner und Sammlungen als Tags, die
Favoriten-Markierung, die erneute Abfrage des Master-Passworts, Archiv und
Papierkorb. Karten und Identitäten werden zu typisierten Einträgen
(Kartennummer, Prüfnummer, Ablauf als Monat/Jahr, Adresse in einem Feld),
sodass die Erweiterung sie wie hier angelegte Einträge ausfüllt.

Was PassReach nicht übernehmen kann, steht im Bericht am Ende (nur Titel und
Namen, nie Werte), zum Beispiel Angaben, die PassReach nicht kennt. Er nennt
auch, was übernommen wird, aber hier anders wirkt: Einmal-Codes, die nicht
lesbar sind oder nach Benutzung gezählt werden, und Adressen mit einem regulären
Ausdruck, der hier auf die ganze Adresse passen muss. Was Bitwarden ohne Hinweis
aus seinem Export weglässt, kann der Bericht nicht nennen: Anhänge, den
Papierkorb (stell dort vorher wieder her, was du brauchst) und Einträge, die
einer Organisation gehören (exportiere auch deren Tresor). Lies den Bericht,
bevor du Bitwarden aufgibst. Lösche die unverschlüsselte Exportdatei danach; sie
enthält alle Passwörter im Klartext.

Derselbe Import ein zweites Mal legt nichts doppelt an: Einträge, die mit
gleichem Inhalt schon im Tresor sind, zählt der Bericht als „already in the
vault“. Mit `--include-duplicates` werden sie trotzdem importiert. Gibt es
einen Eintrag mit gleichem Namen, Benutzernamen und Adressen, aber anderem
Inhalt (etwa einem anderen Passwort), bleiben beide, und der Bericht nennt
sie. Bricht ein Import ab, ist kein Eintrag angelegt.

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
Website. Nicht zugeordnete Spalten nennt der Bericht mit Namen. Dateien, die
Anführungszeichen mit einem Backslash schützen (`\"`), wie KeePass 1 sie
schreibt, werden erkannt und so gelesen. Eine Zeile, deren Anführungszeichen zu
keiner der beiden Formen passen, wird importiert und genannt: Vergleiche sie mit
der Quelle.

`--keepass` liest einen KeePass-2.x-XML-Export (*Datei → Exportieren →
KeePass XML (2.x)*). Gruppen werden zu einem Tag (`Arbeit/Shop`),
KeePass-Tags bleiben Tags, Titel, Benutzername, Passwort, URL und Notizen
landen in ihren Feldern, weitere Einträge werden eigene Felder
(geschützte bleiben versteckt). Einmal-Codes behalten Länge, Zeitraum und
Verfahren; gelesen werden die Angaben von KeePass selbst (`TimeOtp-…`), von
KeePassXC und KeeOtp (`otp`) und von KeeTrayTOTP (`TOTP Seed`). Was hier keinen
Code ergibt, etwa ein nach Benutzung gezählter (`HmacOtp-…`), bleibt in
versteckten Feldern, und der Bericht nennt es. Ebenso nennt er einen Verweis auf
einen anderen Eintrag (`{REF:…}`): Er wird als dieser Text übernommen, trag
also den echten Wert ein. Einträge im Papierkorb, ältere Fassungen,
Ablaufdaten, Anhänge, URL-Überschreibungen, Auto-Type-Sequenzen,
Plugin-Daten und Notizen von Gruppen werden nicht übernommen; der Bericht
nennt sie je Eintrag oder Gruppe.

Eine Bitwarden-CSV trennt mehrere Adressen mit Kommas und kennzeichnet ein
Komma innerhalb einer Adresse nicht. Ist nicht klar, welches gemeint ist,
nennt der Bericht den Eintrag; der JSON-Export hat dieses Problem nicht.

CSV- und KeePass-XML-Dateien enthalten alle Passwörter im Klartext; die CLI
erinnert daran, die Datei nach dem Import zu löschen.

### export

```
passreach export --out <datei>
passreach import --passreach <datei>
```

`export` schreibt alle Einträge samt Archiv und Papierkorb in eine
verschlüsselte Datei: Felder mit Werten, Adressen mit Abgleichsregel, Tags,
Notizen, Markierungen, Datumsangaben, Passwortverlauf und Passkeys. Von
Anhängen stehen nur Name und Größe darin; das und alles andere, was fehlt,
nennt die CLI am Ende. Sie fragt immer nach dem Master-Passwort, auch in
einem entsperrten Tresor, und zweimal nach einem Exportpasswort (mindestens
8 Zeichen). Die Datei wird mit Argon2id (256 MiB) und XChaCha20-Poly1305
versiegelt (Format PRX1, `spec/cddl/50-local.cddl`), vor dem Schreiben einmal
zur Probe geöffnet, immer neu angelegt (nie überschrieben) und ist nur für
dich lesbar. Bewahre das Exportpasswort auf: ohne es lässt sich die Datei
nicht öffnen.

`import --passreach` liest eine solche Datei in den geöffneten Tresor, auch
in den eines anderen, leeren Kontos, und stellt jeden Eintrag vollständig
wieder her. Ein falsches Passwort oder jede Änderung an der Datei bricht den
Import ab, bevor etwas geschrieben wird. Einträge, die schon da sind, werden
wie oben übersprungen. Anhänge musst du von Hand neu anlegen. Dateien aus
älteren Versionen bleiben lesbar. Dieselbe Datei liest und schreibt auch die
Erweiterung (*Einstellungen → Daten*).

### export --format bitwarden

```
passreach export --format bitwarden --out <file>
```

Für die parallele Nutzung von Bitwarden-Apps (zum Beispiel auf dem Handy)
schreibt dies Bitwardens **passwortgeschützten** JSON-Export: Argon2id
(3 Durchläufe, 64 MiB, 4 Spuren) mit zufälligem Salt, AES-256-CBC mit
HMAC-SHA256. In einer Bitwarden-App *Daten importieren* wählen, Format
*Bitwarden (json)*, und das Export-Passwort eingeben. Logins behalten
Benutzername, Passwort, Einmal-Code, Adressen mit Abgleichsregel und
Passwortverlauf, Karten bleiben Karten; alle anderen Einträge werden sichere
Notizen. Weitere Felder werden benutzerdefinierte Felder (verborgene bleiben
verborgen). Der erste Tag wird der Ordner, weitere stehen als letzte Zeile
`Tags: …` in den Notizen. Passkeys, Anhänge und der Papierkorb sind nicht
enthalten. Eintragsarten, Abschnittstitel, eigene Namen für Benutzername,
Passwort oder Code, Feldarten wie Datum oder E-Mail und Abgleichsregeln
außerhalb von Logins gibt es in Bitwarden nicht. Die CLI nennt das bei jedem
Eintrag, den es betrifft. Einen unverschlüsselten Export gibt es nicht.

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

## Weitere Befehle für Einträge

Diese Befehle tun, was das Eintragsmenü der Erweiterung tut.

| Befehl | Was er tut |
|---|---|
| `restore <item>` (Alias `untrash`) | Holt einen Eintrag aus dem Papierkorb zurück. `<item>` wird im Papierkorb gesucht. Ausgabe: `Restored 1a2b3c4d from the trash.` |
| `empty-trash [--yes]` | Löscht nach der Frage `Delete every item in the trash for good? [y/N]` alle Einträge im Papierkorb endgültig; `--yes` überspringt die Frage. Ein Nein endet mit Exit-Status 5. |
| `archive <item>` / `unarchive <item>` | Verschiebt einen Eintrag ins Archiv (nicht mehr in `ls`, aber auffindbar) oder zurück; `unarchive` sucht den Eintrag im Archiv. |
| `fav <item>` / `unfav <item>` | Markiert einen Eintrag als Favorit (`ls --favorites`) oder nimmt die Markierung weg. |
| `duplicate <item>` (Alias `dup`) | Legt eine Kopie des Eintrags an und gibt ihre Kurz-ID und ihren Namen aus. |
| `tags` | Listet alle Tags mit der Zahl der Einträge, die sie tragen. |
| `history <item>` | Listet die Versionen eines Eintrags, neueste zuerst: Nummer, Zeit (UTC), Gerät und was sich geändert hat (Schlüsselnamen oder Feldbezeichnungen, nie Werte); die aktuelle ist mit `(current)` markiert. Das Gerät behält die letzten 10 synchronisierten Versionen; eine noch nicht synchronisierte Änderung steht oben als aktuelle. |
| `restore <item> --revision N` (auch `history restore <item> --revision N`) | Geht zu Version `N` zurück. Der alte Inhalt (Name, Felder, Adressen, Tags, Notizen) wird eine neue Version; Papierkorb- oder Archivzustand, Anhänge, Passkeys und Passwortverlauf bleiben, und ein Passwort, das die Wiederherstellung ersetzt, kommt in den Passwortverlauf. Nichts geht verloren. Ausgabe: `Restored revision 3 of Mail; it is now revision 5.` |
| `health` | Passwort-Gesundheit wie im Bericht der Erweiterung, offline berechnet (nichts wird gesendet): Punktzahl, schwache Passwörter, Gruppen mehrfach verwendeter Passwörter, alte Passwörter (über ein Jahr unverändert), Logins ohne zweiten Faktor, davon die, deren Seite Einmalcodes anbietet (eingebaute Liste), und Logins ohne Adresse. `--json` für Skripte (Schlüssel `score`, `checked`, `weak`, `reused`, `old`, `no_second_factor`, `totp_offered`, `no_url`). Einen Befund behebt `passreach edit <id> --generate`. |
| `attach ls <item>` | Listet die Anhänge eines Eintrags (Größe und Name; `--json`). |
| `attach add <item> <datei> [--name N]` | Fügt eine Datei als verschlüsselten Anhang hinzu (höchstens 100 MiB); der Name ist ohne `--name` der Dateiname. |
| `attach get <item> <anhang> [--out PFAD] [--force]` | Speichert einen Anhang in eine **neue** Datei mit den Rechten 0600 (eine vorhandene Datei wird nur mit `--force` überschrieben). `<anhang>` ist sein Name oder der Anfang seiner ID. |
| `attach rm <item> <anhang> [--yes]` | Entfernt einen Anhang nach einer Rückfrage; `--yes` überspringt sie. |
| `run --env VAR=<item>[#field]… -- <command> [args]` | Startet einen Befehl mit Geheimnissen in seiner Umgebung, zum Beispiel `passreach run --env PGPASSWORD=db-prod -- psql -h db`. Ohne `#field` wird das Passwort verwendet; `#Token` wählt das Feld mit der Beschriftung `Token` (ein Einmalcode-Feld liefert den aktuellen Code). Geheimnisse stehen nie in der Befehlszeile oder auf der Platte. Schlägt der Befehl fehl, meldet `passreach` seinen Status und endet mit 1. |

Änderungen mit diesen Befehlen werden wie bei `add` und `edit` zuerst auf
diesem Gerät gespeichert und gleich danach an den Server geschickt.

### emergency-kit (Alias: kit)

```
passreach emergency-kit [--out PATH]
```

Fragt nach dem Master-Passwort und zeigt das Notfall-Kit noch einmal:
Konto, Server, Fingerabdruck, Genesis-Hash und den Account Secret Key. Mit
`--out` landet es statt im Terminal in einer neuen Datei mit den Rechten
0600. Drucke es aus und lösche die Datei.

## Kontosicherheit und Diagnose

| Befehl | Was er tut |
|---|---|
| `change-password` (Alias `passwd`) | Fragt nach dem aktuellen Master-Passwort und zweimal nach dem neuen und ändert es. Das Notfall-Kit bleibt gültig. |
| `recovery-code [status]` | Sagt, ob ein Recovery-Code gesetzt ist (`--json`: `{"recovery_code": true}`). |
| `recovery-code create` | Legt nach dem Master-Passwort einen Recovery-Code an und zeigt ihn **einmal**. Schreibe ihn auf und bewahre ihn getrennt vom Notfall-Kit auf. |
| `recovery-code remove` | Entfernt nach dem Master-Passwort den Recovery-Code. |
| `log` (auch `security-log`) | Das Sicherheitsprotokoll, neueste zuerst: Geräte hinzugefügt und widerrufen, Master-Passwort geändert, Wiederherstellungs-Code erstellt, benutzt oder entfernt, Schlüssel erneuert (diese stammen aus der geprüften Kontokette, jedes Gerät zeigt dasselbe) und auf diesem Gerät: Notfallkit angezeigt, geheime Werte angezeigt, Anhänge geöffnet, fehlerhafte Kontodaten gefunden (mit dem Gerät, das sie geschrieben hat). Jede Zeile zeigt Zeit (UTC), Ereignis und Gerät mit Namen; `--limit N` zeigt die neuesten N, `--json` liefert `kind`, `label`, `time`, `device_id`, `device_name`, `item_id`. |
| `conflicts [--show]` | Einträge, die an zwei Stellen geändert wurden: jeder Konflikt mit Nummer, dem jetzigen Wert des Eintrags, dem anderen Wert, dessen Gerät und Zeit. Verborgene Werte nur mit `--show`. `--json` liefert `number`, `label`, `current`, `other`, `device_name` und `time`. |
| `conflicts resolve <item> [--number N] --keep\|--use-other` | Löst alle Konflikte des Eintrags oder nur Nummer `N`: `--keep` behält die jetzigen Werte des Eintrags, `--use-other` übernimmt die anderen (ein ersetztes Passwort kommt in den Passwortverlauf) und gibt jeden sichtbaren Wert aus, den es ersetzt. Gibt es zu einem Wert mehrere andere, braucht `--use-other` die Angabe `--number`. |
| `doctor [<server-url>]` | Prüft die Verbindung zu einem Server Schritt für Schritt und zeigt jeden Schritt: Name, Verbindung, sichere Verbindung, Server-Identität (gegen den Fingerabdruck, dem dein Konto vertraut; bei einem Server, den kein Konto nutzt, nur, ob er seine Antworten stimmig signiert), Anmeldung (wenn entsperrt) und die lokale Tresorkopie (wenn entsperrt). Danach dieses Gerät: lokaler Speicher, noch nicht synchronisierte Änderungen, Konflikte. Jeder fehlgeschlagene Schritt hat eine Zeile `fix:`; der Exit-Status ist dann ungleich null. Die Uhr wird nicht geprüft (das Protokoll überträgt keine Serverzeit). Ohne URL nimmt er den Server des Kontos, sonst `config server`. `--json` liefert `steps` (`step`, `outcome` `ok`/`failed`/`skipped`/`not_checked`, `error`, `remedy`) und `problems`. |

## Kontoeinstellungen: settings

`passreach settings` zeigt und ändert die Einstellungen, die auch die
Einstellungsseite der Erweiterung zeigt.

> Der Abgleich für neue Adressen bleibt auf diesem Gerät gespeichert. Die Liste
> „nie speichern“ und die gleichwertigen Domains liegen nur im Arbeitsspeicher:
> Eine Änderung mit der CLI ist weg, sobald der Befehl endet (in `passreach
> shell`: sobald die Shell endet). Deine anderen Geräte erreicht noch keine
> Einstellung.

```
passreach settings                                  # anzeigen (auch --json)
passreach settings set default-match domain         # Abgleich für neue Adressen
passreach settings set servers https://a.example,https://b.example
passreach settings never-save add bank.example      # dort nie Speichern anbieten
passreach settings never-save rm bank.example
```

`servers` nimmt 1 bis 8 `https://`-Endpunkte in der Reihenfolge, in der sie
versucht werden; jeder muss die gepinnte Server-Identität vorweisen, sonst
wird er nicht benutzt.

## Einstellungen: config

`passreach config` hält einige Einstellungen der CLI in `<data-dir>/config`
(einfache Zeilen `key = value`, keine Geheimnisse). Der Tresor muss dafür
nicht entsperrt sein.

```
passreach config                      # alle Schlüssel mit Werten
passreach config set lock-minutes 30  # Sitzung sperrt nach 30 Minuten ohne Nutzung
passreach config set server https://vault.example.net
passreach config get lock-minutes
passreach config unset server
passreach config path                 # wo die Datei liegt
```

| Schlüssel | Bedeutung |
|---|---|
| `lock-minutes` | Minuten ohne Nutzung, bis eine CLI-Sitzung (`unlock`) sperrt; 1 bis 480, Standard 15. `PASSREACH_AGENT_IDLE_SECS` hat Vorrang. |
| `server` | Eine Server-Adresse, die `passreach doctor` prüft, solange es noch kein Konto gibt. Sie muss mit `https://` beginnen (`http://` nur für `localhost`). Sie leitet kein Konto um: Ein Konto bleibt bei der Serveradresse, mit der es angelegt wurde. |

Ungültige Werte werden abgelehnt, dann wird nichts geschrieben.

## Für Skripte: --json

Die lesenden Befehle nehmen `--json` an und geben ein JSON-Dokument auf der
Standardausgabe aus: `ls`, `search`, `get`, `totp`, `status`, `devices`,
`tags`, `history`, `duplicate`, `health`, `attach ls`, `conflicts`, `log`, `recovery-code`, `doctor`, `settings` und `config`. Listen sind Arrays von Objekten
mit `id`, `name`, `type`, `subtitle`, `host`, `tags`, `favorite`,
`has_totp`, `pending` und `conflict`.

`get --json` ergänzt `revision`, `urls`, `notes`, `attachments` (Anzahl) und
`fields`. Der `value` eines verborgenen Felds ist `null`, außer mit
`--show` – dieselbe Regel wie bei der Textausgabe.

```
passreach ls --json | jq -r '.[] | select(.favorite) | .name'
passreach get Mail --json --show | jq -r '.fields[] | select(.kind=="Password") | .value'
passreach status --json | jq .lock
```

## Shell-Vervollständigung und Manpage

```
passreach completions bash > ~/.local/share/bash-completion/completions/passreach
passreach completions zsh  > "${fpath[1]}/_passreach"
passreach completions fish > ~/.config/fish/completions/passreach.fish
passreach man > passreach.1 && man ./passreach.1
```

Im Quellbaum schreibt `just cli-docs` die Manpage nach `dist/passreach.1`
und die drei Vervollständigungsskripte nach `dist/completions/`.

## Shell

```
passreach shell
```

Eine interaktive Sitzung mit einem einzigen Client: einmal entsperren, viele
Befehle ausführen.

```
passreach 0.2.0-alpha.1 shell — `help` lists commands, Tab completes, up/down recalls, `quit` ends.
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
- Zeilenbearbeitung im Terminal: Links/Rechts, Pos1/Ende (Strg-A/Strg-E),
  Rücktaste, Strg-U (bis zum Zeilenanfang löschen), Strg-W (ein Wort
  löschen), Strg-C (Zeile verwerfen).
- Hoch/Runter holen frühere Zeilen dieser Shell zurück. Der Verlauf bleibt
  im Arbeitsspeicher und wird nie auf die Platte geschrieben; Zeilen mit
  `--show`, `run`-Zeilen und Zeilen, die mit einem Leerzeichen beginnen,
  werden nicht gemerkt.
- Tab ergänzt als erstes Wort den Befehlsnamen und nach einem
  Eintragsbefehl (`get`, `copy`, `pick`, `edit`, `rm`, `totp`, `history`, …)
  den Namen des Eintrags, in Anführungszeichen, wenn er Leerzeichen enthält.
  Namen werden nur angeboten, solange der Tresor entsperrt ist. Mehrere
  Kandidaten erscheinen unter der Zeile.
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

`passreach doctor` prüft die Verbindung zum Server; siehe „Kontosicherheit und Diagnose“.

## Exit-Status

| Status | Wann |
|---|---|
| 0 | Erfolg; auch `help`, `version` und ein normales Ende von `shell` |
| 1 | jeder andere Fehler: Server nicht erreichbar, Fehler im Speicher oder einer Datei, ungültiger `config`-Wert |
| 2 | falscher Aufruf: unbekannter Befehl oder unbekannte Option, fehlendes Argument |
| 3 | der Tresor ist gesperrt, es gibt kein Konto, oder das Passwort war falsch |
| 4 | kein Eintrag oder Gerät passt, oder die Angabe ist mehrdeutig |
| 5 | eine Rückfrage wurde mit Nein beantwortet |

Liest niemand mehr die Ausgabe (`passreach ls | head`), führt der Befehl seine
Arbeit zu Ende, und der Status ist der der Arbeit. Lässt sich die Ausgabe aus
einem anderen Grund nicht schreiben, etwa weil die Platte voll ist, ist der Status
1, und die Meldung sagt, dass der Befehl ausgeführt wurde, seine Ausgabe aber
nicht vollständig ist.

Die Meldung steht auf der Standardfehlerausgabe als `error: …`. Hat eine
Änderung geklappt, die anschließende Synchronisation aber nicht, ist der
Status 0, und auf der Standardfehlerausgabe steht der Hinweis
`note: the change is saved on this device and goes to the server at the next sync (…)`.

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
