# 12. Mit echten Passwörtern starten

Dieses Kapitel führt dich vom leeren Server bis zum Alltag mit deinen eigenen
Passwörtern. Geh es von oben nach unten durch; jeder Schritt baut auf dem
vorigen auf. Nimm dir einen Nachmittag Zeit.

## 1. Bevor du anfängst

PassReach ist eine Alpha. Das solltest du vor deiner Entscheidung wissen:

- Agenten des Projekts haben den Code bis zum 26.12.2026 mehrmals unabhängig von
  seinen Autoren geprüft; ein externes Audit gab es nicht.
- Der Dauertest über 24 Stunden endete ohne Befund. Er prüft den Server und den
  nativen Client, nicht die Browser-Erweiterung.
- Nach dem Zurückspielen einer Server-Sicherung muss sich jedes Gerät einmal
  verbinden, und du bestätigst, dass keines fehlt, bevor das Konto neue Änderungen
  annimmt
  ([Wenn der Server verloren ist](#wenn-der-server-verloren-ist)).
- Für das Handy gibt es keine App.

Die übrigen Lücken stehen in
[Kapitel 1](01-introduction.md#was-die-alpha-nicht-kann).

Deshalb gilt für das ganze Kapitel eine Regel: **Dein bisheriger
Passwort-Manager bleibt.** Mindestens vier Wochen lang ist er dein Rückweg, und
du hältst ihn aktuell. Auf dem Handy bleibt er, bis es für PassReach eine App
gibt.

Du brauchst:

- einen Linux-Server (x86_64 oder arm64) mit Docker samt den Erweiterungen
  compose und buildx und etwa 6 GB freiem Platz;
- ein Konto bei [Tailscale](https://tailscale.com) und Tailscale auf jedem
  Rechner, der PassReach nutzen soll;
- verschlüsselte Festplatten in diesen Rechnern (FileVault, LUKS, BitLocker);
- Papier, einen Stift oder Drucker und einen USB-Stick;
- drei sichere Orte: zum Beispiel dein Zuhause, das eines Verwandten und einen
  dritten Ort oder einen Menschen, dem du vertraust
  ([Abschnitt 3](#3-schlüssel-und-notfallkit-sicher-aufbewahren) sagt, was wohin kommt).

## 2. Den Server installieren

1. Einmalig in der Verwaltung von Tailscale:
   - Zugriffsregeln (access controls): das Tag erlauben, mit
     `"tagOwners": {"tag:passreach": ["autogroup:admin"]}`;
   - DNS: MagicDNS und HTTPS-Zertifikate einschalten;
   - Schlüssel (keys): einen Auth-Key mit dem Tag `tag:passreach` anlegen, nicht
     wiederverwendbar und nicht „ephemeral“.
2. Auf dem Server:

   ```sh
   git clone https://github.com/ulrichschinz/passreach.git
   cd passreach
   sudo deploy/docker/install.sh --check   # prüft nur, ändert nichts
   sudo deploy/docker/install.sh
   ```

Das Skript baut den Server, erzeugt zwei Schlüssel, tritt deinem Tailscale-Netz
bei, richtet eine nächtliche Sicherung ein, prüft das Ergebnis und gibt einen
**Einladungslink** aus. Der Link legt genau ein Konto an und erscheint nur
einmal. Bricht das Skript ab, sagt es, warum; behebe das und starte es noch
einmal.

Lass den Ordner `passreach` an seinem Platz, denn die nächtliche Sicherung
benutzt ihn. Führe auf diesem Rechner nicht zusätzlich `deploy/install.sh` aus.
Mehr zum Skript steht in
[`deploy/docker/README.md`](../../../deploy/docker/README.md) (Englisch).

Danach auf deinem eigenen Rechner:

1. Baue die CLI und die Erweiterung ([Kapitel 2](02-installation.md)). Für diesen
   Server baust du die Erweiterung mit `just ext-build-alpha`, ohne
   `PR_DEV_HOSTS=1`.
2. Leg mit dem Einladungslink dein Konto an, in der CLI
   ([Kapitel 4](04-first-account.md)) oder in der Erweiterung
   ([Kapitel 6](06-extension.md#ein-konto-in-der-erweiterung-anlegen)).

Nimm als Master-Passwort fünf bis sieben zufällige Wörter. Umlaute und Akzente
funktionieren auf jedem Rechner. Lass Zeichen weg, die du nicht auf jeder deiner
Tastaturen tippen kannst.

## 3. Schlüssel und Notfallkit sicher aufbewahren

Erledige das, bevor du das erste echte Passwort speicherst. Du brauchst Kopien
von vier Dingen:

| Was | Wo es liegt | Wofür du es brauchst |
|---|---|---|
| **Seed-Schlüssel** | Server: `/etc/passreach/seed-key` | öffnet die Identität des Servers; nötig für jedes Zurückspielen |
| **Sicherungsschlüssel** | Server: `/etc/passreach/backup.key` | öffnet die Sicherungen; nötig für jedes Zurückspielen |
| **Notfallkit** | erscheint beim Anlegen des Kontos | meldet ein neues Gerät an, zusammen mit dem Master-Passwort |
| **Wiederherstellungs-Code** | legst du selbst an | setzt ein neues Master-Passwort, wenn du es vergisst |

**Die zwei Schlüssel des Servers.** Ohne **beide** lässt sich keine Sicherung
zurückspielen. Zeig sie auf dem Server an und schreib sie ab oder drucke sie
aus:

```sh
sudo od -An -tx1 -v /etc/passreach/seed-key | tr -d ' \n'; echo
sudo cat /etc/passreach/backup.key; echo
```

Jeder ist eine Zeile mit 64 Zeichen. In eine Datei getippt, taugt so eine Zeile
wieder als Schlüsseldatei. Bewahre die Kopien nicht auf dem Server auf und
**nicht neben den Sicherungsdateien**. Leg sie nicht nur in PassReach ab: Du
brauchst sie genau dann, wenn PassReach weg ist.

**Das Notfallkit.** Bewahre den ganzen Kit-Link (`passreach:kit?…`) auf Papier
auf, an zwei Orten. So druckst du ihn noch einmal:

```sh
passreach kit --out kit.txt    # fragt nach dem Master-Passwort
# kit.txt drucken, danach:
rm kit.txt
```

In der Erweiterung: **Einstellungen → Sicherheit → Notfallkit anzeigen**. Bewahre
das Kit nie zusammen mit dem Master-Passwort auf.

**Der Wiederherstellungs-Code.**

```sh
passreach recovery-code create
```

Er erscheint nur einmal. Schreib ihn auf und bewahre ihn **an einem anderen Ort
als das Kit** auf: Wer beides hat, kann deinen Tresor öffnen.

Eine einfache Aufteilung: zu Hause das Kit; am zweiten Ort ein verschlossener
Umschlag mit dem Wiederherstellungs-Code und den zwei Schlüsseln des Servers; und
eine zweite Kopie des Kits an einem dritten Ort oder bei einem Menschen, dem du
vertraust. Schreib auf keines dieser Papiere das Master-Passwort.

## 4. Die erste Sicherung machen

Das Skript hat eine Sicherung für jede Nacht gegen 03:30 Uhr eingerichtet. Die
Dateien liegen verschlüsselt in `/srv/passreach/backups` und bleiben 30 Tage. Leg
ein, zwei Test-Einträge an und mach dann eine Sicherung von Hand:

```sh
sudo passreach-docker backup
sudo ls -l /srv/passreach/backups
```

Eine Sicherung auf derselben Festplatte hilft nicht, wenn die Festplatte
ausfällt. Kopiere die Dateien regelmäßig auf einen anderen Rechner oder einen
USB-Stick. Sie sind verschlüsselt, eine gewöhnliche Platte genügt also.

Mach auch **direkt nach** einer Änderung des Master-Passworts oder einer
Schlüsselrotation eine neue Sicherung **und kopiere sie vom Server weg**. Eine
ältere öffnet sich nur mit dem Master-Passwort und dem Kit, die damals galten.
Bis die neue Kopie vom Server weg ist, behalte das alte Kit und merk dir das alte
Passwort.

## 5. Das Zurückspielen üben

Mach das, bevor du dich auf PassReach verlässt. Die Probe nutzt ein eigenes
Verzeichnis und lässt den laufenden Server in Ruhe.

> Diese Befehle liefen am 30.12.2026 mit einem frisch gebauten Image, anderen
> Verzeichnissen und anderen Ports durch, mit einem Tresor aus 2000 erfundenen
> Einträgen: Danach war jeder Eintrag da. Nur der Tunnel wurde nicht ausprobiert.
> Schlägt bei dir ein Befehl fehl, ist dein Server nicht betroffen.

Nimm die neueste Datei in `/srv/passreach/backups`, also die, die du gerade
gemacht hast, und spiel sie in ein Probeverzeichnis zurück:

```sh
sudo install -d -m 0700 -o 10001 -g 10001 /srv/passreach/trial
sudo docker run --rm --network none --user 10001:10001 \
  -v /srv/passreach/backups:/backups:ro \
  -v /srv/passreach/trial:/trial \
  -v /etc/passreach/seed-key:/seed-key:ro \
  -v /etc/passreach/backup.key:/backup-key:ro \
  passreach/passreachd:local \
  restore --from /backups/<datei>.prbak --key /backup-key --seed-key /seed-key --data /trial
```

Am Ende müssen `restored` und eine `server_id` stehen. Es ist dieselbe
`server_id` wie die deines laufenden Servers. Sieh jetzt nach, ob dein Konto
darin ist:

```sh
sudo docker run --rm --network none --user 10001:10001 \
  -v /srv/passreach/trial:/trial \
  -v /etc/passreach/seed-key:/seed-key:ro \
  --entrypoint /usr/local/bin/passreach-admin \
  passreach/passreachd:local --data /trial --seed-key /seed-key accounts list
```

Die Liste muss deine Konto-ID zeigen (sie steht in deinem Notfallkit, und
`passreach status` zeigt sie). Ist die Liste leer, hast du eine Sicherung aus der
Zeit vor deinem Konto erwischt: Das Installationsskript macht gleich zu Beginn
eine. Lösche das Probeverzeichnis und nimm eine neuere Datei.

**Die volle Probe** öffnet auch deinen Tresor aus der Sicherung. Nach einem
Zurückspielen wartet ein Konto auf seine Geräte und nimmt kein neues auf. Die
Probekopie soll nicht warten, also gib sie frei. Achte auf `--data /trial`: Der
Befehl gilt nur für die Kopie.

```sh
sudo docker run --rm --network none --user 10001:10001 \
  -v /srv/passreach/trial:/trial \
  -v /etc/passreach/seed-key:/seed-key:ro \
  --entrypoint /usr/local/bin/passreach-admin \
  passreach/passreachd:local --data /trial --seed-key /seed-key accounts reopen all --yes
```

Starte dann auf dem Server-Rechner den Probeserver:

```sh
sudo docker run --rm --network host --user 10001:10001 \
  -v /srv/passreach/trial:/trial \
  -v /etc/passreach/seed-key:/seed-key:ro \
  passreach/passreachd:local --data /trial --seed-key /seed-key --listen 127.0.0.1:8788
```

Öffne auf deinem eigenen Rechner einen Tunnel und lass ihn laufen. (Läuft der
Server auf dem Rechner, an dem du sitzt, brauchst du keinen Tunnel.)

```sh
ssh -N -L 8788:127.0.0.1:8788 <server>
```

Melde dich in einem zweiten Terminal als neues Gerät am Probeserver an. Nimm
deinen Kit-Link und ersetze den Teil zwischen `u=` und `&f=` durch
`http%3A%2F%2F127.0.0.1%3A8788`:

```sh
passreach --data-dir ~/passreach-trial login    # den geänderten Kit-Link einfügen
passreach --data-dir ~/passreach-trial ls       # deine Einträge müssen erscheinen
```

Das zeigt zugleich, dass dein Kit und dein Master-Passwort stimmen. Räum danach
auf: Beende Probeserver und Tunnel mit Strg-C, dann

```sh
rm -r ~/passreach-trial                 # auf deinem Rechner
sudo rm -r /srv/passreach/trial         # auf dem Server; den Pfad zweimal prüfen
```

Wiederhole die Probe alle paar Monate, und einmal mit den **Papierkopien** der
Schlüssel statt mit den Dateien.

## 6. Deine Passwörter aus Bitwarden umziehen

1. Exportiere in Bitwarden deinen Tresor als **`.json (Encrypted)`** mit
   **Password protected** (passwortgeschützt). Die andere verschlüsselte
   Variante, die an dein Konto gebunden ist, kann PassReach nicht lesen.
2. Importiere die Datei. Machst du das ein zweites Mal, werden Einträge
   übersprungen, die mit gleichem Inhalt schon da sind.

   ```sh
   passreach import --bitwarden export.json
   ```

   Oder in der Erweiterung: **Einstellungen → Daten → Importieren**.
3. Lies den Bericht. Er nennt, was nicht übernommen wurde und was hier anders
   wirkt. So passt eine Adresse mit der Standardregel von Bitwarden in PassReach
   nur zu ihrem eigenen Host (mit oder ohne `www.`); auf einer anderen Subdomain
   fragt PassReach vor dem Ausfüllen nach.
4. Vergleiche die Zahl der Einträge mit Bitwarden, öffne etwa zehn davon und
   vergleiche ein paar Einmal-Codes mit Bitwarden.
5. Mach eine Sicherung: `sudo passreach-docker backup`.
6. Lösche die Exportdatei.

**Drei Dinge stehen nicht in der Datei, und der Bericht kann sie nicht nennen**,
weil Bitwarden sie ohne Hinweis weglässt:

- **Anhänge.** Such in Bitwarden die Einträge mit einer Büroklammer, lade die
  Dateien herunter und füg sie von Hand hinzu
  ([Kapitel 5](05-cli.md#attach-alias-attachment)).
- **Einträge, die einer Organisation gehören.** Exportiere in der Web-App von
  Bitwarden auch den Tresor der Organisation und importiere diese Datei ebenso.
- **Der Papierkorb.** Stell dort vorher wieder her, was du noch brauchst.

Alles andere wird übernommen, auch Passkeys, SSH-Schlüssel, der Passwortverlauf
und Sammlungen (als Tags). Probier jeden Passkey einmal aus: Eine Website, die
Anmeldungen mitzählt, kann einen kopierten Passkey ablehnen. Der Bericht nennt
die gefährdeten Passkeys. Leg dann auf der Website einen neuen für PassReach an
und behalte den alten, bis der neue funktioniert.

Andere Passwort-Manager: CSV-Dateien und KeePass-XML gehen auch
([Kapitel 5](05-cli.md#import)).

## 7. Deine Rechner einrichten

- Füge jeden weiteren Rechner mit dem Kit-Link oder per Pairing hinzu
  ([Kapitel 7](07-sync-and-devices.md#ein-zweites-gerät-hinzufügen)). Zwei Geräte
  sind besser als eins: Vom zweiten aus kannst du das erste aussperren.
- Probier jedes neue Gerät ohne Server aus: Trenne Tailscale, starte
  `passreach ls` (oder entsperre die Erweiterung) und verbinde Tailscale wieder.
- Lass nur eine Erweiterung Logins ausfüllen und zum Speichern anbieten. Schalte
  das in der Erweiterung des anderen Passwort-Managers ab, solange du PassReach
  benutzt.
- Stell eine Sperrzeit ein, die zu dir passt, und sperre von Hand, wenn du
  weggehst.

## 8. Wenn ein Gerät verloren geht

Erledige das sofort, von einem anderen Gerät deines Kontos aus:

1. **Widerrufe es.** CLI: `passreach devices`, dann
   `passreach devices revoke <gerät>`. Erweiterung: **Geräte → Gerät widerrufen**.
2. Du wirst gefragt, ob das Gerät sicher gesperrt war. **Bist du nicht ganz
   sicher, sag, dass es vielleicht entsperrt war.** PassReach ersetzt dann die
   Schlüssel des Kontos.
3. Wurden die Schlüssel ersetzt, **bewahre das neue Notfallkit** an allen Orten
   auf und leg einen neuen Wiederherstellungs-Code an; der alte ist ungültig.
   **Vernichte das alte Kit noch nicht**: Deine
   bisherigen Sicherungen öffnen sich nur damit. Schreib „alt, nur für
   Sicherungen vor dem“ und das heutige Datum darauf.
4. **Ändere die Passwörter** auf der Liste, die PassReach zeigt, und zwar auf den
   Websites selbst. Fang mit deinem E-Mail-Konto und deiner Bank an.
5. Entferne den verlorenen Rechner in der Verwaltung von Tailscale aus deinem
   Netz.
6. **Mach eine Sicherung und kopiere sie sofort vom Server weg**
   ([Abschnitt 4](#4-die-erste-sicherung-machen)); warte nicht auf die
   wöchentliche Kopie. Erst wenn diese Kopie an ihrem Platz ist, vernichte das
   alte Kit. Spiele von da an nur noch diese oder eine neuere Sicherung zurück.

War der verlorene Rechner aus oder gesperrt und seine Festplatte verschlüsselt?
Dann sind deine Passwörter gut geschützt. War die Festplatte nicht
verschlüsselt, schützt nur dein Master-Passwort die Kopie darauf; ändere dann
auch deine wichtigen Passwörter und wähle ein neues Master-Passwort. Mach das vor
Schritt 6, damit die Sicherung schon das neue kennt.

**Das einzige Gerät ist weg:** Melde dich auf einem neuen Rechner mit Kit-Link und
Master-Passwort an und widerrufe dann das verlorene.

**Das Handy ist weg:** PassReach ist nicht darauf. Folge der Anleitung deines
bisherigen Passwort-Managers und ändere die Passwörter, die er enthielt.

### Wenn der Server verloren ist

Solange du ein Gerät hast, sind deine Passwörter nicht weg: Es behält eine
verschlüsselte Kopie, die sich ohne Server öffnen lässt, und sendet nach dem
Zurückspielen von selbst zurück, was der Sicherung fehlt. Lösche auf keinem Gerät
etwas.

**Mach zuerst eine Sicherheitskopie.** Führe auf dem Gerät, das du zuletzt benutzt
hast, `passreach export --out rettung.prx` aus. In der Erweiterung:
**Einstellungen → Daten → Verschlüsselt exportieren**. Das geht ohne Server.

**Spiel dann den Server zurück.** Hast du keine Kopie einer Sicherung oder fehlt
einer der beiden Schlüssel des Servers, geh zu
[Ohne brauchbare Sicherung](#ohne-brauchbare-sicherung). Sonst bereite den neuen
Rechner vor:

1. Installiere Docker mit den Erweiterungen compose und buildx und hol PassReach
   mit `git clone` wie in [Abschnitt 2](#2-den-server-installieren). Starte das
   Installationsskript noch nicht.
2. Entferne in der Verwaltung von Tailscale den alten Knoten `passreach`, damit
   der neue denselben Namen bekommt. Leg einen **neuen** Auth-Key mit dem Tag
   `tag:passreach` an; der erste ist verbraucht.
3. Leg deine Kopien der beiden Schlüssel an ihren Platz, **bevor** das Skript
   läuft. Das Verzeichnis gibt es noch nicht:

   ```sh
   sudo install -d -m 0700 /etc/passreach
   sudo install -m 0600 <deine-kopie-des-seed-schlüssels> /etc/passreach/seed-key
   sudo install -m 0600 <deine-kopie-des-sicherungsschlüssels> /etc/passreach/backup.key
   ```

   Hast du die Schlüssel auf Papier, tippe jeden zuerst in eine eigene Datei und
   lösche diese Dateien danach.
4. Starte im Ordner `passreach` den Befehl
   `sudo deploy/docker/install.sh --no-invite` und füge den neuen Auth-Key ein,
   wenn das Skript danach fragt. Schlüssel, die schon da sind, behält es.

Lass Tailscale auf deinen Geräten getrennt, bis das Zurückspielen fertig ist.

**Spiel auf dem neuen Rechner nicht die neueste Datei aus
`/srv/passreach/backups` zurück.** Das Installationsskript hat dort gerade eine
Sicherung des neuen, **leeren** Servers angelegt, und die ist neuer als deine.
Nimm die neueste Datei, die du **vom alten Server** kopiert hast, und leg sie in
ein eigenes Verzeichnis:

```sh
sudo install -d -m 0700 -o 10001 -g 10001 /srv/passreach/old-backup
sudo install -m 0400 -o 10001 -g 10001 <deine-kopie>.prbak /srv/passreach/old-backup/restore.prbak
```

> Die Befehle ab hier liefen am 30.12.2026 mit einem frisch gebauten Image und
> anderen Verzeichnissen durch; das Installationsskript auf einem neuen Rechner
> war nicht Teil davon. Sie schieben das jetzige Datenverzeichnis nur beiseite
> und löschen nichts. Schlägt einer fehl, hör dort auf und behalte alle Dateien.

Spiel sie zurück:

```sh
sudo passreach-docker down
sudo mv /srv/passreach/data /srv/passreach/data.old
sudo install -d -m 0700 -o 10001 -g 10001 /srv/passreach/data
sudo docker run --rm --network none --user 10001:10001 \
  -v /srv/passreach/old-backup:/old-backup:ro \
  -v /srv/passreach/data:/data \
  -v /etc/passreach/seed-key:/seed-key:ro \
  -v /etc/passreach/backup.key:/backup-key:ro \
  passreach/passreachd:local \
  restore --from /old-backup/restore.prbak --key /backup-key --seed-key /seed-key --data /data
```

**Prüfe, ob dein Konto da ist, bevor du den Server startest:**

```sh
sudo docker run --rm --network none --user 10001:10001 \
  -v /srv/passreach/data:/data \
  -v /etc/passreach/seed-key:/seed-key:ro \
  --entrypoint /usr/local/bin/passreach-admin \
  passreach/passreachd:local --data /data --seed-key /seed-key accounts list
```

Die Liste muss die Konto-ID aus deinem Notfallkit zeigen. Ist sie leer, hast du
die falsche Datei zurückgespielt: Starte den Server nicht. Entferne die falschen
Daten mit `sudo rm -r /srv/passreach/data` (den Pfad zweimal prüfen; `data.old`
bleibt), leg die richtige Datei nach `old-backup` und mach ab
`sudo install -d … /srv/passreach/data` noch einmal weiter.

Ist dein Konto da, starte den Server und mach eine neue Sicherung, damit die
neueste Datei wieder eine gute ist:

```sh
sudo passreach-docker up
sudo passreach-docker backup
```

Behalte `/srv/passreach/data.old` und `/srv/passreach/old-backup`, bis alles
wieder funktioniert.

**Entsperre dann jedes Gerät einmal.** Verbinde Tailscale wieder und entsperre
jedes Gerät mit dem Master-Passwort, zuerst die, die du nach der Sicherung
hinzugefügt hast. Jedes sendet zurück, was es hat und dem Server fehlt: Einträge,
Änderungen der Geräteliste, Passwortänderungen. Neue Änderungen warten solange auf
den Geräten.

**Bestätige dann einmal, dass kein Gerät fehlt**: in der Erweiterung unter
**Verbindung prüfen**, oder

```sh
passreach after-restore                 # Zeit der Sicherung, Geräte, wer fehlt
passreach after-restore confirm
```

**Ein Gerät ist verloren oder nicht mehr in Gebrauch?** Bestätige, dass du ohne es
weitermachst (in der Erweiterung mit dem Häkchen neben seinem Namen, in der CLI mit
`confirm --lost <gerät>`), und entferne es danach aus der Geräteliste. Könnte es noch
einmal auftauchen, lass es dort: Ein entferntes Gerät kann seine Änderungen nur noch
exportieren, nicht mehr übernehmen.

**Ein vergessenes Gerät taucht später auf?** Es meldet, dass es zurückgeblieben ist.
Wähle dort **Änderungen übernehmen** oder gib `passreach after-restore bring-over`
ein.

**Du hast kein Gerät mehr, nur das Notfallkit?** Dann gib das Konto auf dem
Server frei: Vorher nimmt er kein neues Gerät auf.

```sh
sudo passreach-docker admin accounts reopen all          # zeigt, welche Geräte fehlen
sudo passreach-docker admin accounts reopen all --yes
```

Melde dich danach mit dem Kit und dem Passwort **aus der Zeit der Sicherung** an. Dass deine zu neu sind,
erkennst du daran, dass `login` ein Passwort ablehnt, das sicher stimmt: „Das
passt nicht. `[WrongPassword]`“. Hast du die alten nicht mehr, geh zu
[Ohne brauchbare Sicherung](#ohne-brauchbare-sicherung).

**Ein Gerät, das du nach der Sicherung widerrufen hast, hat wieder Zugang**, bis
sich ein Gerät verbunden hat, das davon weiß. Sieh danach mit `passreach devices`
nach und widerrufe es noch einmal, falls es noch da ist.

**Prüfe das Ergebnis:** Vergleiche die Zahl der Einträge mit deiner
Sicherheitskopie. Fehlt etwas, importiere die Kopie mit
`passreach import --passreach rettung.prx` oder in der Erweiterung unter
**Einstellungen → Daten → Importieren**: Einträge, die mit gleichem Inhalt schon da
sind, werden übersprungen; ein abweichender kommt neben den anderen, und der
Bericht nennt beide. Anhänge, die neuer sind als die Sicherung, und ein danach
erstellter Wiederherstellungs-Code kommen nicht zurück: Trag sie nach oder
erstell ihn neu. Mach zum Schluss eine Sicherung, kopiere sie vom Server weg und
lösche die Sicherheitskopie.

Meldet ein Gerät trotzdem „Server nicht vertrauenswürdig“, folge
[Kapitel 3](03-server.md#was-ein-zurückspielen-für-die-clients-bedeutet).

### Ohne brauchbare Sicherung

Keine Kopie einer Sicherung, ein Schlüssel des Servers verloren oder das passende
Kit weg: Dann führt dein Weg zurück über die Sicherheitskopie `rettung.prx` von
einem Gerät, das sich noch öffnen lässt. Du fängst mit einem neuen Konto an.

1. Läuft der Server noch nicht, installiere ihn wie in
   [Abschnitt 2](#2-den-server-installieren), mit einem neuen Auth-Key. Lösche
   keine alten Daten. Hast du keinen Einladungslink, gibt dir
   `sudo passreach-docker invite` einen.
2. Leg mit dem Link ein neues Konto an, in der CLI in einem **neuen**
   Datenverzeichnis, und importiere die Sicherheitskopie. PassReach
   fragt nach ihrem Export-Passwort:

   ```sh
   passreach --data-dir ~/.passreach-new init '<einladungslink>'
   passreach --data-dir ~/.passreach-new import --passreach rettung.prx
   passreach --data-dir ~/.passreach-new sync
   ```

   Setz `PASSREACH_DIR` auf das neue Verzeichnis. Auch die Erweiterung kann
   diese Datei importieren, unter **Einstellungen → Daten → Importieren**.
3. Vergleiche die Zahl der Einträge mit dem alten Gerät.
4. Bewahre das neue Kit auf, leg einen neuen Wiederherstellungs-Code an, kopiere
   beide Schlüssel des Servers, mach eine Sicherung und kopiere sie vom Server weg
   (Abschnitte 3 und 4). Alle alten Kits und Codes gehören zum alten Konto.
5. Füge deine anderen Geräte mit dem neuen Kit-Link neu hinzu: in der CLI mit
   einem neuen Datenverzeichnis, in der Erweiterung, indem du sie entfernst und
   neu lädst. Räum das letzte alte Gerät erst auf, wenn alles da ist.

Die Sicherheitskopie bringt den Inhalt von Anhängen **nicht** zurück; der Export
nennt sie. Solange sich ein altes Gerät noch öffnen lässt, speichere Anhänge von
dort von Hand. Einer Sicherheitskopie aus einer älteren Version fehlen
auch **Passkeys** und der Papierkorb: Mach eine neue, solange sich ein altes
Gerät öffnen lässt. Lässt sich kein Gerät mehr öffnen, bleibt nur dein bisheriger
Passwort-Manager.

> Konto, Import und Synchronisation liefen am 22.12.2026 mit der CLI und einem
> Server ohne Docker durch.

## 9. Die ersten vier Wochen

- Trag jedes neue oder geänderte Passwort in **beide** Passwort-Manager ein.
- Benutze auf dem Handy den bisherigen weiter. Ist das Bitwarden, kannst du
  Änderungen auch mit `passreach export --format bitwarden --out <datei>`
  hinüberbringen und die Datei in Bitwarden importieren. Ein Import fügt Einträge
  hinzu; er ersetzt die alten nicht.
- Einmal pro Woche: Prüfe, ob es eine neue Sicherung gibt, und kopiere sie vom
  Server weg (`sudo passreach-docker admin doctor` zeigt, wie alt die neueste
  ist).
- Schreib alles auf, was schiefgeht: was du getan hast, was passiert ist, auf
  welcher Seite. Schreib nie Passwörter oder Kit-Links auf.

Nach vier Wochen kann PassReach dein Haupt-Passwort-Manager werden, wenn **alles**
davon stimmt:

- kein Eintrag ging verloren oder war falsch;
- du hast eine Sicherung erfolgreich zurückgespielt, mit deinen eigenen Kopien der
  Schlüssel;
- du hast dich einmal mit dem Kit vom Papier angemeldet;
- mindestens zwei Geräte funktionieren.

Lösche den bisherigen Passwort-Manager auch dann nicht. Bewahre einen letzten
Export davon sicher auf, und behalte ihn für das Handy und für alles, was
PassReach nicht übernommen hat. Stimmt einer der Punkte nicht, mach mit beiden
weiter oder geh zurück: Dein bisheriger Passwort-Manager ist ja aktuell.
