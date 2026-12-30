# 9. Fehlerbehebung

Dieses Kapitel listet die Meldungen, die Server, CLI und Erweiterung der
Alpha zeigen können, mit Ursache und Abhilfe. Die Texte stammen aus dem Code
und aus dem Meldungskatalog in [`i18n/de/`](../../../i18n/de/) (englisch:
[`i18n/en/`](../../../i18n/en/)). Wo eine Meldung einen Wert enthält, steht
er in spitzen Klammern, zum Beispiel `<host>`.

Server und CLI sprechen in der Alpha Englisch; ihre Meldungen stehen hier
unverändert. Nur die Meldungen aus dem Client-Kern erscheinen bei deutscher
Spracheinstellung auf Deutsch (siehe
[Meldungen des Client-Kerns](#meldungen-des-client-kerns-cli-und-erweiterung)).
Die Erweiterung zeigt ihre Texte auf Deutsch, wenn dein Browser auf Deutsch
eingestellt ist.

## Mehr Einzelheiten bekommen

- **CLI:** Setze `PASSREACH_DEBUG=1`. Fehler aus dem Client-Kern geben dann
  zusätzlich eine Zeile für Entwickler aus, zum Beispiel:

  ```
  $ PASSREACH_DEBUG=1 passreach sync
  Master password:
  debug: Server { code: "RateLimited" }
  error: The server is limiting requests from this address for a moment. Wait a minute and try again; `passreach unlock` avoids signing in for every command. [RateLimited]
  ```

  Mit deutscher Spracheinstellung beginnt die letzte Zeile mit
  `error: Der Server begrenzt gerade die Anfragen von dieser Adresse.` Die Zeile `debug:`
  enthält keine Geheimnisse.
- Fehler aus dem Client-Kern enden mit einem **Code in eckigen Klammern**,
  etwa `[WrongPassword]`. Hat der Katalog keinen Text für einen Fehler, gibt
  die CLI nur den Code aus, manchmal mit Einzelheiten:
  `error: InviteUsed`, `error: InvalidInput: kit (Malformed)`.
- **Sprache:** Kern-Meldungen folgen `--lang` oder deiner Spracheinstellung.
  Siehst du `That does not match.` statt `Das passt nicht.`, ist deine
  Spracheinstellung nicht Deutsch; füge `--lang de` hinzu.
- Im Terminal können Zahlen in Kern-Meldungen zwischen unsichtbaren
  Richtungszeichen stehen (`⁨8⁩`). Das ist eine Nebenwirkung der
  Meldungsbibliothek und harmlos.

## Häufige Probleme

| Symptom | Ursache | Abhilfe |
|---|---|---|
| Ein CLI-Befehl scheitert mit `cannot load the stored account: Offline` | der Server ist nicht erreichbar, und dieses Gerät hat noch keine gespeicherte Kopie des Kontos (mit einer sehr alten Version angelegt) | den Server einmal mit demselben `--data` und Port starten; danach klappt das Laden offline |
| Nach ein paar CLI-Befehlen: `Der Server begrenzt gerade die Anfragen von dieser Adresse. … [RateLimited]` | jeder einzelne Befehl meldet sich an; die Anmeldegrenze des Servers (10 Anmeldeanfragen pro Minute, etwa fünf Befehle) ist erreicht | zuerst `passreach unlock` ausführen (CLI-Sitzung) oder `passreach shell` benutzen; sonst warten: die Sperre dauert 60 s und verdoppelt sich bei wiederholten Treffern, bis 15 Minuten |
| Die Erweiterung will nach einem Neustart des Browsers neu eingerichtet werden | die Erweiterung wurde entfernt (ein temporäres Add-on in Firefox verschwindet bei jedem Neustart), oder der Browser löscht beim Schließen die Daten der Erweiterungen | mit dem Kit-Link neu anmelden ([Kapitel 6](06-extension.md#anmelden)) |
| Der Status sagt, dass der Server zurückgespielt wurde und auf deine Geräte wartet | auf dem Server wurde eine Sicherung zurückgespielt; das Konto nimmt neue Änderungen an, sobald sich jedes Gerät verbunden hat und du das bestätigst | jedes Gerät einmal mit Verbindung entsperren, dann in der Erweiterung unter **Verbindung prüfen** oder mit `passreach after-restore confirm` bestätigen. Ist eines verloren oder bleibt es „noch nicht vollständig“, hilft [Kapitel 3](03-server.md#was-ein-zurückspielen-für-die-clients-bedeutet). Auf keinem Gerät etwas löschen |
| Einmal dauert das Entsperren einige Sekunden länger als sonst | dieses Gerät prüft die Signatur jeder Änderung, die es noch nicht geprüft hat: nach dem Anmelden, nach neuen Schlüsseln und nach vielen Änderungen. Das dauert je Änderung etwa 1 bis 2 ms in der CLI und etwa 4 ms in der Erweiterung | warten; das nächste Entsperren ist wieder schnell. Es bleiben etwa 0,2 s je 1000 jemals gemachter Änderungen |
| Auf einem anderen Gerät geänderte Einträge erscheinen nicht in der Erweiterung | der Tresor ist gesperrt, oder die Verbindung zum Server ist weg | entsperren; **Jetzt synchronisieren** drücken |
| In der Erweiterung geänderte Einträge fehlen auf anderen Geräten | der Server war nicht erreichbar (Status „offline“ oder „N ausstehend“) | sie gehen von selbst hinaus; **Jetzt synchronisieren** versucht es sofort |
| Strg+Umschalt+L tut nichts | das Kürzel ist vom Browser oder einer anderen Erweiterung belegt | eine andere Taste festlegen ([Kapitel 6](06-extension.md#tastenkürzel)) |
| Die Eingabetaste im Popup füllt nicht | der Eintrag ist kein Treffer für die Seite (siehe [Füllregeln](06-extension.md#die-füllregeln)), oder das Formular steckt in einem iframe mit `sandbox` | die Adresse des Eintrags prüfen; **Trotzdem füllen** nur, wenn du sicher bist; bei solchen Formularen stattdessen kopieren |
| In deinem Home-Verzeichnis ist ein neues Datenverzeichnis aufgetaucht | jeder `passreach`-Befehl ohne `--data-dir` öffnet `~/.passreach` und legt es an | immer dasselbe `--data-dir` angeben oder `PASSREACH_DIR` setzen |
| `passreach login` mit deinem Account Secret Key scheitert mit `InvalidInput: kit (Malformed)` | es braucht den vollständigen Kit-Link | die Zeile einfügen, die mit `passreach:kit?` beginnt |

## Server (`passreachd`)

| Meldung | Ursache | Abhilfe |
|---|---|---|
| `usage: passreachd --data DIR [--port N] [--listen ADDR] [--new-invite] [--trusted-proxy] [--no-rate-limits] [--no-request-log] [--seed-key FILE]` | `--help` wurde angegeben | (Exit-Status 2 ist Absicht) |
| `--data is required` | kein Datenverzeichnis angegeben | `--data DIR` ergänzen |
| `unknown argument <arg>` | eine vertippte oder unbekannte Option | die Optionen in [Kapitel 3](03-server.md#optionen) prüfen |
| `<option> needs a value` | `--data`, `--port` oder `--listen` am Ende ohne Wert | den Wert angeben |
| `--port: invalid digit found in string`, `--port: number too large to fit in target type` | der Port ist keine Zahl von 1 bis 65535 | einen gültigen Port angeben |
| `--listen: invalid socket address syntax` | die Adresse hat nicht die Form `IP:port` | zum Beispiel `127.0.0.1:8787` oder `[::1]:8787` |
| `--listen <addr>: passreachd listens on loopback only (…)` | eine Adresse außerhalb von Loopback, etwa `0.0.0.0` | `127.0.0.1` oder `::1` verwenden und `tailscale serve` davorsetzen ([Kapitel 3](03-server.md)) |
| `passreachd: cannot start: Address already in use (os error 48)` (unter Linux mit anderer Nummer) | ein anderes Programm oder ein anderer `passreachd` belegt den Port | ihn beenden oder `--port` verwenden |
| `passreachd: <dir>: <reason>` oder `passreachd: sqlite: <reason>` | das Datenverzeichnis lässt sich nicht anlegen oder die Datenbank nicht öffnen | Pfad und Rechte prüfen; prüfen, dass kein zweiter Server dasselbe Verzeichnis nutzt |
| `passreachd: stored server key has the wrong length`, `passreachd: server key: …` | die Datenbank ist beschädigt oder stammt aus einer inkompatiblen Version | eine Sicherung zurückspielen |
| `passreachd: database schema <n> is newer than this passreachd (<m>)` | das Datenverzeichnis wurde von einer neueren Version benutzt | wieder die neuere Version starten oder die Sicherung von vor der Aktualisierung einspielen |
| `passreachd: the database is not a passreachd database` | `--data` zeigt auf ein Verzeichnis, dessen `passreachd.sqlite3` zu etwas anderem gehört | Pfad prüfen; die Datei bleibt unverändert |
| `cannot store the state: <reason>` | das Schreiben des Zustands nach SQLite ist gescheitert (Festplatte voll, Rechte) | Platz schaffen, Rechte prüfen; bestätigt wurde nur, was gespeichert ist, und die Clients senden die Änderung erneut |
| `passreachd: signing failed: …` | der Server konnte eine Antwort nicht signieren; Clients lehnen sie ab | neu starten; melden, wenn es wieder passiert |
| `passreachd: the OS random generator failed; stopping` | das Betriebssystem liefert keinen Zufall | der Server bricht absichtlich ab; das System prüfen |

## CLI: Start und Argumente

| Meldung | Ursache | Abhilfe |
|---|---|---|
| `error: unknown command "<x>"; see `passreach help`` | vertippter Befehl | `passreach help` |
| `error: unknown option --<x>` | der Befehl kennt diese Option nicht | den Befehl in [Kapitel 5](05-cli.md) nachschlagen |
| `error: option --<x> does not apply here` | eine gültige Option eines anderen Befehls | entfernen |
| `error: option --<x> needs a value` | eine Option mit Wert am Ende der Zeile | den Wert angeben |
| `error: option --<x> takes no value` | `--flag=value` bei einer Option ohne Wert | `=value` weglassen |
| `error: --length: not a number: <x>` | `--length` ist keine Zahl | eine Zahl von 8 bis 128 angeben |
| `error: InvalidInput: length (OutOfRange)` | `--length` unter 8 oder über 128 | 8 bis 128 |
| `error: --seed: not a number: <x>` | `--seed` (Demo-Backend) ist keine Zahl | eine Zahl angeben |
| `error: usage: passreach <command> …` | ein nötiges Argument fehlt (Name des Eintrags, Suchbegriffe) | ergänzen |
| `error: cannot create data dir <dir>: <reason>` | das Datenverzeichnis lässt sich nicht anlegen | Pfad und Rechte prüfen |
| `error: cannot open the local store in <dir>: …` | `client.sqlite3` lässt sich nicht öffnen | Rechte prüfen; vielleicht hält ein anderes Programm die Datei |
| `error: cannot load the stored account: Offline` | der Server ist nicht erreichbar, und dieses Gerät hat noch keine gespeicherte Kopie | den Server einmal starten |
| `error: cannot load the stored account: <other>` | das gespeicherte Konto ließ sich nicht laden | mit `PASSREACH_DEBUG=1` ausführen; das alte Datenverzeichnis behalten und dich in einem neuen mit dem Kit-Link anmelden |
| `error: Keine Eingabe für „<Abfrage>“: Die Standardeingabe ist zu Ende oder kein Terminal. …` | die Eingabe endete, wo ein Passwort erwartet wurde | in einem Terminal eintippen; oder zuerst in einem Terminal `passreach unlock` ausführen. Ist schon eine Sitzung offen, fragt der Eintrag erneut nach dem Master-Passwort: `passreach lock` ausführen, dann den Befehl |
| `error: input/output error: the two entries do not match` | das wiederholte Passwort ist anders | erneut eingeben |
| `this build has no fake backend (feature `fake`)` | `--fake` in einem Build ohne das Demo-Feature | einen normalen Build verwenden |

## CLI: Konto und Entsperren

| Meldung | Ursache | Abhilfe |
|---|---|---|
| `error: no account on this device: run `passreach init` or `passreach login` first` | das Datenverzeichnis enthält kein Konto | `--data-dir` prüfen; ein Konto anlegen oder beitreten |
| `Wrong password, try again.` | falsches Master-Passwort (Versuch 1 und 2) | erneut eingeben |
| `error: Das passt nicht. [WrongPassword]` (englisch `That does not match.`) | falsches Master-Passwort beim dritten Versuch oder bei `login`; auch auf einem Gerät, das mit Schlüsselrotation widerrufen wurde; auch bei `login` nach dem Zurückspielen einer Sicherung, die älter ist als deine letzte Passwortänderung oder Schlüsselrotation | Passwort und Tastaturbelegung prüfen; auf einem anderen Gerät die Geräteliste ansehen; nach dem Zurückspielen das Kit und das Passwort aus der Zeit der Sicherung nehmen ([Kapitel 12](12-live-phase.md#wenn-der-server-verloren-ist)) |
| `error: unlock failed` | drei falsche Versuche | den Befehl erneut ausführen |
| `error: PassReach accounts are created with an invitation link from your server (passreach:invite?u=…&f=…&t=…), not a plain URL. Ask your server admin for one (`passreach-admin invite`).` | `init` hat eine `http(s)://`-Adresse bekommen | den Einladungslink von `passreach-admin invite create` oder `passreachd --new-invite` verwenden |
| `error: Mit diesem Link kann PassReach nichts anfangen. Kopiere ihn noch einmal vollständig. [InviteInvalid]` | der Link ist beschädigt, unvollständig oder dem Server unbekannt | den ganzen Link kopieren, in einfachen Anführungszeichen |
| `error: InviteUsed` | die Einladung wurde schon für ein Konto benutzt | um eine neue Einladung bitten (`passreachd --new-invite`) |
| `error: aborted: fingerprint not confirmed` | du hast auf „Does it match?“ nicht mit `y` geantwortet | den Fingerabdruck vergleichen; passt er nicht, nicht weitermachen und der Person Bescheid sagen, die den Server betreibt |
| `error: Das Master-Passwort braucht mindestens 8 Zeichen. [PasswordTooShort]` | Master-Passwort kürzer als 8 Zeichen | ein längeres wählen ([Kapitel 8](08-security-guide.md#ein-gutes-master-passwort)) |
| `error: AccountExists` | `init` oder `login` in einem Datenverzeichnis, das schon ein Konto hat | ein anderes `--data-dir` verwenden |
| `error: InvalidInput: kit (Malformed)` | `login` hat etwas anderes als einen vollständigen Kit-Link bekommen | die ganze Zeile `passreach:kit?…` einfügen |
| `Kit not confirmed. The account works; `passreach kit` shows the kit again.` | die Eingabe endete, bevor du `saved` getippt hast | das Konto besteht; `passreach kit` ausführen (fragt nach dem Master-Passwort) und das Kit aufbewahren |
| `(no invitation given; using the fake server's demo invitation)` | `init` ohne Link | deinen Einladungslink angeben |

## CLI: Einträge und Zwischenablage

| Meldung | Ursache | Abhilfe |
|---|---|---|
| `error: no item matches "<x>"` | kein Eintrag hat diesen Namen, diesen ID-Anfang oder ist der einzige Suchtreffer | `passreach ls` oder `search` |
| `error: "<x>" matches several items; use the id:` mit einer Liste | Name oder Suche sind mehrdeutig | die 8-stellige ID aus der Liste verwenden |
| `error: nothing to change; see `passreach help`` | `edit` ohne Option zum Ändern | zum Beispiel `--username` ergänzen |
| `error: aborted` | du hast `rm --forever` oder `attach rm` nicht bestätigt (Exit-Status 5) | mit `y` antworten oder `--yes` ergänzen |
| `error: the item has no field "<label>"` | `copy --field` mit unbekannter Beschriftung | `passreach get <item>` zeigt die Beschriftungen |
| `error: the item has no password field; use --field <label>` | `copy` bei einem Eintrag ohne Passwort | mit `--field` ein Feld nennen |
| `error: cannot copy a linked field` | das Feld verweist auf ein anderes Feld | das ursprüngliche Feld kopieren |
| `error: input/output error: no clipboard tool found (pbcopy, wl-copy or xclip)` | Linux ohne `wl-copy` oder `xclip` | eines davon installieren |
| `error: input/output error: the clipboard tool failed` | das Werkzeug für die Zwischenablage meldete einen Fehler | die Display-Sitzung prüfen (`WAYLAND_DISPLAY`, `DISPLAY`) |
| `note: the change is saved on this device and goes to the server at the next sync (<error>)` | `add`, `edit` oder `rm` hat geklappt und liegt auf dem Gerät, aber die Synchronisation direkt danach nicht (Exit-Status 0) | die Ursache beheben (Server, Ratenbegrenzung) und `passreach sync` ausführen; die Änderung geht nicht verloren |

## CLI: Shell

| Meldung | Ursache | Abhilfe |
|---|---|---|
| `error: unterminated quote` | ein öffnendes Anführungszeichen ohne schließendes | das Anführungszeichen schließen |
| `error: already in the shell` | `shell` innerhalb der Shell getippt | nichts zu tun |

## Meldungen des Client-Kerns (CLI und Erweiterung)

Diese Meldungen kommen aus dem Client-Kern. In der CLI erscheinen sie als
`error: <Text> [<Code>]`, in der Erweiterung als Text allein. Fehler ohne Text
erscheinen in der CLI als Code, in der Erweiterung als „Das hat nicht
geklappt. Versuche es noch einmal.“

| Code | Text (Deutsch) | Text (Englisch) | Ursache | Abhilfe |
|---|---|---|---|---|
| `WrongPassword` | Das passt nicht. | That does not match. | falsches Master-Passwort | erneut eingeben |
| `Locked` | Dein Tresor ist zu. | Your vault is locked. | der Tresor muss erst entsperrt werden | entsperren |
| `TooManyAttempts`, `RateLimited` | Versuche es in `<n>` Sekunden noch einmal. | Try again in `<n>` seconds. | zu viele Versuche | warten |
| `PasswordTooShort` | Das Master-Passwort braucht mindestens `<min>` Zeichen. | Your master password needs at least `<min>` characters. | Master-Passwort zu kurz | ein längeres wählen |
| `InviteInvalid` | Mit diesem Link kann PassReach nichts anfangen. Kopiere ihn noch einmal vollständig. | PassReach cannot use this link. Copy it again in full. | beschädigte oder unbekannte Einladung | erneut kopieren |
| `SessionExpired` | Die Anmeldung ist abgelaufen. Entsperre deinen Tresor, dann meldet sich dieses Gerät neu an. | Your sign-in has expired. Unlock your vault, and this device signs in again. | der Server hat die Sitzung verworfen | erneut entsperren |
| `UnknownDevice`, `DeviceRevoked` | Dieses Gerät hat keinen Zugang mehr zu deinem Tresor. Wenn du es weiter nutzen willst, füge es von einem anderen Gerät aus neu hinzu. | This device no longer has access to your vault. To keep using it, add it again from another device. | der Server kennt dieses Gerät nicht, oder es wurde widerrufen | mit dem aktuellen Kit-Link neu anmelden |
| `GrantRejected` | Die Schlüssel deines Kontos wurden gewechselt, und dieses Gerät hat die neuen nicht bekommen. Was darauf ist, bleibt lesbar, aber es synchronisiert nicht mehr. Exportiere hier zuerst deinen Tresor, denn nicht gesendete Änderungen gibt es nur auf diesem Gerät. Melde dich dann mit dem neuesten Notfallkit neu an und importiere die Datei. Wenn niemand ein solches Notfallkit hat, lege ein neues Konto an und importiere die Datei dort. | The keys of your account were changed, and this device did not get the new ones. What is on it stays readable, but it no longer syncs. Export your vault here first, because changes that were not sent are only on this device. Then sign in again with the newest emergency kit and import the file. If nobody has such a kit, create a new account and import the file there. | ein anderes Gerät hat die Schlüssel rotiert und dieses ausgelassen | [Kapitel 7](07-sync-and-devices.md#schlüsselrotation) |
| `AccountFormatOld` | Dieses Konto stammt aus einer alten Testversion und lässt sich nicht mehr verwenden. Es wurde nichts verändert. Exportiere den Tresor mit jener Version. Entferne dann die Daten von PassReach von diesem Gerät, lege ein neues Konto an und importiere die Datei. | This account was made by an old test version and cannot be used any more. Nothing was changed. Export the vault with that version. Then remove the PassReach data from this device, create a new account and import the file. | das Konto stammt aus einer Testversion, deren Datenformat nicht mehr gelesen wird | dem Text folgen |
| `Offline` | Dieses Gerät ist offline. | This device is offline. | der Server ist nicht erreichbar | den Server starten, die Adresse prüfen |
| `Server` (Server zurückgespielt) | Dein Server wurde aus einer Sicherung wiederhergestellt und wartet, bis sich alle deine Geräte verbunden haben. … | Your server was restored from a backup and waits until all your devices have connected. … | auf dem Server wurde eine Sicherung zurückgespielt | jedes Gerät einmal entsperren ([Kapitel 3](03-server.md#was-ein-zurückspielen-für-die-clients-bedeutet)) |
| `Server` | Der Server hat einen Fehler gemeldet. | The server reported an error. | der Server hat mit einem Fehler geantwortet, den der Client nicht selbst behandelt | mit `PASSREACH_DEBUG=1` ausführen, um den Code zu sehen |
| `ServerUntrusted` | siehe [Vertrauenszustände des Servers](#vertrauenszustände-des-servers) | | Daten vom Server haben eine Prüfung nicht bestanden | nichts ändern; der Person Bescheid sagen, die den Server betreibt |
| `ServerIdentityMismatch` | Der Server antwortet, aber er ist nicht deiner. | The server responds, but it is not yours. | der Schlüssel des Servers ist nicht der, den sich dein Konto gemerkt hat, oder eine Antwort trug keine gültige `PassReach-Server-Sig` (verändert, wiederholt oder vom Mock-Server) | siehe unten |
| `PinUnavailable` | PIN-Entsperren ist gerade aus. Entsperre mit dem Master-Passwort. | PIN unlock is off for now. Unlock with your master password. | Entsperren per PIN gibt es noch nicht | das Master-Passwort verwenden |
| `PairingMismatch`, `PairingAlreadyAnswered` | Texte zum Pairing | pairing texts | ein Gerät hat die Sicherheitsnummer abgelehnt, oder ein anderes Gerät hat den Link zuerst beantwortet | neu beginnen mit `passreach pair start`; hast du den Link nicht selbst beantwortet, hat ihn jemand anders |
| `DevicesChanged` | Deine Geräte haben sich inzwischen geändert. Prüfe die Liste noch einmal und bestätige dann. | Your devices have changed in the meantime. Check the list again, then confirm. | ein Gerät kam hinzu oder ging weg, während du die Liste angesehen hast; geändert wurde nichts | die neue Liste prüfen und bestätigen |
| `PairingExpired` | (kein Text) | | der Pairing-Link ist älter als 10 Minuten, oder das vorhandene Gerät wurde gesperrt oder hat das Pairing beendet | neu beginnen mit `passreach pair start` |
| `QuotaExceeded` | (kein Text) | | der Speicherplatz deines Kontos auf dem Server ist voll | nicht benötigte Anhänge löschen oder die Person, die den Server betreibt, um mehr bitten (`passreach-admin accounts quota`) |
| `TooLarge` | (kein Text) | | der Eintrag oder die Datei ist größer als erlaubt | verkleinern; Anhänge: 100 MiB in der CLI, 40 MiB in der Erweiterung |
| `AttachmentDamaged` | (kein Text) | | der Anhang auf dem Server ist unvollständig oder verändert; gespeichert wird nichts | die Datei aus deinem Original neu anhängen |
| `WrongFilePassword` | (kein Text; die CLI sagt `wrong password or damaged file`) | | das Exportpasswort öffnet die Datei nicht | das Passwort prüfen; importiert wurde nichts |
| `InvalidState: <reason>` | (kein Text) | | die Aktion passt nicht zum jetzigen Zustand, zum Beispiel das Zurückholen eines Eintrags, der nicht im Papierkorb liegt | den Grund lesen; mit `passreach status` nachsehen |
| `KdfTooWeak` | (kein Text) | | der Server hat zu schwache Werte für die Schlüsselableitung geschickt; das Gerät lehnt sie ab | nicht weitermachen; der Person Bescheid sagen, die den Server betreibt |
| `InviteUsed` | (kein Text) | | Einladung schon benutzt | neue Einladung |
| `AccountExists` | (kein Text) | | das Gerät hat schon ein Konto | anderes Datenverzeichnis |
| `NoAccount` | (kein Text) | | kein Konto auf diesem Gerät | `init` oder `login` |
| `BadCredentials` | (kein Text) | | der Server hat Kit oder Passwort abgelehnt | Kit-Link und Passwort prüfen |
| `InvalidInput: <argument> (<reason>)` | (kein Text) | | eine Eingabe war fehlerhaft, leer oder außerhalb des erlaubten Bereichs, zum Beispiel `kit (Malformed)` oder `length (OutOfRange)` | die Eingabe korrigieren |
| `NotFound: <what>` | (kein Text) | | der Eintrag oder ein anderes Objekt existiert nicht | Name oder ID prüfen |
| `Unsupported` | Diese Funktion gibt es in diesem Build noch nicht (`<feature>`). | This function is not available in this build yet (`<feature>`). | die Funktion ist nicht gebaut, zum Beispiel das Lesen eines Bitwarden-Exports, der mit dem Bitwarden-Kontoschlüssel verschlüsselt ist | siehe [Roadmap](../../../ROADMAP.md) |
| `Internal: <detail>` | (kein Text) | | ein unerwarteter interner Fehler; das Detail enthält keine Geheimnisse | mit dem Detail melden |

### Vertrauenszustände des Servers

`passreach status` zeigt `Server trust:`; die Erweiterung zeigt „Server nicht
vertrauenswürdig“ und ein rotes Banner. Ein einzelnes `passreach status` prüft den
Tresor nicht: Es kann `ok` zeigen, obwohl der Server abgelehnt wird. Es zählt der
Fehler von `passreach ls` oder `passreach sync`; endet er mit `[ServerUntrusted]`,
gilt die Zeile `SERVER UNTRUSTED`.

| Zustand | Bedeutung | Was tun |
|---|---|---|
| `ok` | alles geprüft | nichts |
| `server behind (re-uploading)`, `restoring` | auf dem Server wurde eine Sicherung zurückgespielt. Dieses Gerät sendet zurück, was fehlt, oder wartet auf die anderen Geräte und deine Bestätigung | jedes Gerät einmal entsperren, dann `passreach after-restore` ([Kapitel 3](03-server.md#was-ein-zurückspielen-für-die-clients-bedeutet)). Wurde keine Sicherung zurückgespielt, zeigt der Server einen älteren Stand, als er sollte: frag die Person, die ihn betreibt |
| `SERVER UNTRUSTED (<reason>)` | Daten vom Server haben eine Prüfung nicht bestanden, zum Beispiel eine gebrochene Signatur oder ein älterer Stand als einer, der schon geprüft wurde (`Rollback`). Das Gerät übernimmt nichts. Die Erweiterung erklärt: „Eine Antwort des Servers ist nicht echt unterschrieben. Jemand könnte sie verändert haben.“ oder „Der Server zeigt einen Stand deines Tresors, der nicht zu dem passt, was dieses Gerät schon sicher kennt. Das ist ein Warnzeichen: Jemand könnte den Server verändert haben.“ | wurden die Daten des Servers ohne `passreachd restore` zurückkopiert, oder haben die anderen Geräte nach einem Zurückspielen ohne dieses weitergemacht: `passreach after-restore bring-over`, siehe [Kapitel 3](03-server.md#was-ein-zurückspielen-für-die-clients-bedeutet). Sonst nichts ändern und der Person Bescheid sagen, die den Server betreibt |
| `SERVER IDENTITY MISMATCH` | „Der Server antwortet, aber er ist nicht deiner. Sein Fingerabdruck stimmt nicht mit dem überein, den du bei der Einrichtung bestätigt hast.“ | nichts ändern. Wurde das Datenverzeichnis des Servers gelöscht, hat der Server eine neue Identität: eine Sicherung zurückspielen |
| `aus dem Konto entfernt` | ein anderes Gerät hat dieses entfernt, und sie waren nicht auf demselben Stand; der Server ist nicht schuld | exportieren, das Gerät neu hinzufügen, importieren ([Kapitel 7](07-sync-and-devices.md#ein-entferntes-gerät)) |
| `neue Schlüssel fehlen` | die Schlüssel des Kontos wurden gewechselt, und dieses Gerät hat keine gültigen neuen bekommen | exportieren, mit dem neuesten Notfallkit neu anmelden, importieren |

## Verbindungsmeldungen im Katalog

Der Katalog hat ausführliche Texte für Verbindungsprobleme (DNS,
Zeitüberschreitungen, abgewiesene Verbindungen, VPN, Anmeldeseiten von
WLANs, Probleme mit TLS-Zertifikaten). Ein nicht erreichbarer Server zeigt sich
meist als `Offline` („Dieses Gerät ist offline.“), und der Tresor bleibt
benutzbar. `passreach doctor` und **Verbindung prüfen** in der Erweiterung
nennen den Schritt, der scheitert:

| Text (Überschrift) | Bedeutung |
|---|---|
| Der Server ist von hier aus nicht erreichbar. | wahrscheinlich nur aus deinem Heimnetz erreichbar; schalte dein VPN ein |
| Das Netz verlangt eine Anmeldung. | ein WLAN im Hotel oder Zug will zuerst eine Anmeldung |
| Der Servername wird nicht gefunden. | DNS kennt den Servernamen nicht |
| Der Server antwortet nicht. | Zeitüberschreitung |
| Der Server nimmt keine Verbindung an. | der Rechner antwortet, aber auf dem Port lauscht nichts |
| Der Server hat einen Fehler gemeldet. | der Server hat mit einem Fehler geantwortet |
| Der Server bittet um eine Pause. | der Server ist da, hat aber in kurzer Zeit zu viele Anfragen bekommen; PassReach versucht es von selbst wieder |
| Die Verbindung ist nicht sicher. | ein TLS-Problem: abgelaufenes Zertifikat, falscher Name, nicht vertrauenswürdiger Aussteller, abgefangene Verbindung, veraltete Verschlüsselung |

## Erweiterung: Anmeldung und Einrichtung

| Meldung | Ursache | Abhilfe |
|---|---|---|
| Dieser Server braucht den ganzen Kit-Link aus deinem Notfallkit (beginnt mit passreach:kit?). | es wurde nur der Account Secret Key eingegeben | den vollständigen Kit-Link einfügen |
| Gib eine Server-Adresse mit https:// ein. | die Server-Adresse ist keine `http(s)://`-Adresse | `http://127.0.0.1:8787` eingeben (der Text nennt https; lokales http funktioniert) |
| PassReach braucht deine Erlaubnis, diesen Server zu erreichen. | die Anfrage des Browsers nach der Berechtigung wurde abgelehnt, oder der Zugriff wurde in den Einstellungen des Browsers zurückgenommen | erneut anmelden oder koppeln und den Zugriff erlauben; auf einem eingerichteten Gerät **Verbindung prüfen** öffnen und auf **Zugriff erlauben** klicken |
| Das passt nicht. | falsches Master-Passwort | erneut eingeben |
| Das hat nicht geklappt. Versuche es noch einmal. | ein Fehler ohne eigenen Text, zum Beispiel ist der Server nicht erreichbar oder das Kit wurde abgelehnt | prüfen, dass der Server läuft und der Kit-Link vollständig ist |
| Diese Einladung gilt nicht mehr. Eine Einladung gilt sieben Tage. Lass dir von der Person, die den Server betreibt, eine neue geben. | der Einladungslink wurde nicht angenommen. Dieser Text erscheint auch bei einem beschädigten Link. Einladungen gelten 7 Tage; `passreach-admin invite create --expires-days` setzt eine andere Frist. | den Link noch einmal vollständig kopieren; oder um einen neuen bitten |
| Mit dieser Einladung wurde schon ein Konto angelegt. … | jede Einladung gilt für ein Konto | ist es dein Konto: zurück, dann **Ich habe schon ein Konto** und der Kit-Link; sonst um eine neue Einladung bitten |
| Füge zuerst den Einladungslink ein. / Füge zuerst den Kopplungslink ein. | das Feld ist leer | den Link einfügen; Einladung und Kopplung haben je ein eigenes Feld |
| Mit diesem Link kann PassReach nichts anfangen. Kopiere ihn noch einmal vollständig. | der Link ist fehlerhaft | erneut kopieren |
| Das Master-Passwort braucht mindestens 8 Zeichen. | zu kurz | ein längeres wählen |
| Die beiden Eingaben sind nicht gleich. | die beiden Eingaben unterscheiden sich | beide erneut eingeben |
| Bestätige zuerst, dass du das Notfallkit aufbewahrt hast. | das Kästchen im Schritt „Notfallkit“ ist nicht angehakt | das Kit aufbewahren, das Kästchen anhaken |
| Das kann diese Vorabversion noch nicht. | die Funktion ist nicht gebaut (im letzten Schritt der Einrichtung: PIN und Passkey) | siehe [Roadmap](../../../ROADMAP.md) |
| Dieses Gerät ist noch nicht eingerichtet. | kein Konto in diesem Browser | **Einrichten** → anmelden |

## Erweiterung: Sperrbildschirm

| Meldung | Ursache | Abhilfe |
|---|---|---|
| Gib zuerst dein Master-Passwort ein. | leeres Feld | eintippen |
| Das passt nicht. / Bisher ein Versuch. / Bisher `<n>` Versuche. | falsches Master-Passwort | erneut eingeben |
| Versuche es in `<n>` Sekunden noch einmal. | zu viele Versuche | warten |
| Die Feststelltaste ist an. | Feststelltaste | ausschalten |

## Erweiterung: Popup und Tresor

| Meldung | Ursache | Abhilfe |
|---|---|---|
| Dieser Tab ist keine Website. | der aktuelle Tab ist eine Browserseite oder ein neuer Tab | zuerst die Website öffnen |
| Für diese Seite ist nichts gespeichert. | kein Eintrag für diese Seite | **Login anlegen** oder suchen |
| Keine Treffer für „`<query>`“. | die Suche hat nichts gefunden | Esc leert die Suche |
| Wähle zuerst einen Eintrag aus. | Eingabetaste oder Alt+Taste ohne Auswahl | mit ↑/↓ einen Eintrag wählen |
| Dieser Eintrag hat keinen Benutzernamen. / Dieser Eintrag hat kein Passwort. | dem Eintrag fehlt das Feld | den Eintrag bearbeiten |
| Für diesen Eintrag gibt es keinen Code. | der Eintrag hat keinen Einmal-Code | einen hinzufügen: **Bearbeiten** → **Feld hinzufügen** → Einmal-Code |
| Nicht ausgefüllt: Diese Seite passt nicht sicher zum Eintrag oder ist unverschlüsselt (http). | das Füllen brauchte eine Bestätigung | im Popup bestätigen, wenn du sicher bist |
| Auf dieser Seite wurde kein Anmeldefeld gefunden. Nichts wurde ausgefüllt. | kein Feld für Benutzername oder Passwort in der Seite oder ihren Rahmen derselben Website, oder der Browser sperrt die Seite | stattdessen kopieren und einfügen |
| Das hat nicht geklappt. Versuche es noch einmal. | bei „Verbindung prüfen“: der Server hat geantwortet, aber nicht als PassReach-Server; sonst: ein Fehler ohne eigenen Text | Adresse prüfen; `passreach doctor` ausführen |
| Eine ausführliche Diagnose zeigt der Befehl „passreach doctor“ im Terminal. | Hinweis auf der Diagnoseseite | `passreach doctor` ausführen; auf dem Server `passreach-admin --data DIR doctor` |
| noch kein Konto auf diesem Gerät | die Erweiterung ist nicht eingerichtet | auf der Einrichtungsseite anmelden |
