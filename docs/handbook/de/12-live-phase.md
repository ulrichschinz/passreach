# 12. Mit echten Passwörtern starten

Dieses Kapitel führt dich vom leeren Server bis zum Alltag mit deinen eigenen
Passwörtern. Geh es von oben nach unten durch; jeder Schritt baut auf dem
vorigen auf. Nimm dir einen Nachmittag Zeit.

## 1. Bevor du anfängst

PassReach ist eine Alpha. Das solltest du vor deiner Entscheidung wissen:

- Niemand von außen hat PassReach geprüft, und der größte Teil des Codes hatte
  noch keine Sicherheitsprüfung.
- Die Tests mit einem angreifenden Server und der Dauertest über 24 Stunden
  fehlen noch.
- Eine Sicherung des Servers zurückzuspielen ist heute umständlich: Geräte, die
  neuere Änderungen kennen, lehnen den zurückgespielten Server ab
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

Nimm als Master-Passwort fünf bis sieben zufällige Wörter. **Verwende nur
einfache Buchstaben, Ziffern und ASCII-Zeichen, keine Umlaute und keine
Akzente**; sonst lehnt ein anderer Rechner es vielleicht ab.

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

Eine Sicherung fasst höchstens 64 MiB, Anhänge eingeschlossen. Lass große Dateien
vorerst aus PassReach heraus.

## 5. Das Zurückspielen üben

Mach das, bevor du dich auf PassReach verlässt. Die Probe nutzt ein eigenes
Verzeichnis und lässt den laufenden Server in Ruhe.

> Dieselben Schritte ohne Docker liefen am 22.12.2026 erfolgreich durch. Die
> Docker-Befehle hier sind aus den Dateien der Installation abgeleitet und
> wurden noch nicht ausgeführt. Schlägt einer fehl, ist dein Server nicht
> betroffen.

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

**Die volle Probe** öffnet auch deinen Tresor aus der Sicherung. Starte auf dem
Server-Rechner den Probeserver:

```sh
sudo docker run --rm --network host --user 10001:10001 \
  -v /srv/passreach/trial:/trial \
  -v /etc/passreach/seed-key:/seed-key:ro \
  passreach/passreachd:local --data /trial --seed-key /seed-key --listen 127.0.0.1:8788
```

Öffne auf deinem eigenen Rechner einen Tunnel und lass ihn laufen:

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
3. Lies den Bericht. Er nennt, was nicht übernommen wurde.
4. Vergleiche die Zahl der Einträge mit Bitwarden, öffne etwa zehn davon und
   vergleiche ein paar Einmal-Codes mit Bitwarden.
5. Mach eine Sicherung: `sudo passreach-docker backup`.
6. Lösche die Exportdatei.

**Anhänge** bleiben in Bitwarden, weil der JSON-Export sie nicht enthält. Trag
sie von Hand ein ([Kapitel 5](05-cli.md)). Alles andere wird übernommen, auch
Passkeys, SSH-Schlüssel, der Passwortverlauf und Sammlungen (als Tags). Probier
jeden Passkey einmal aus: Eine Website, die Anmeldungen mitzählt, kann einen
kopierten Passkey ablehnen. Der Bericht nennt die gefährdeten Passkeys. Leg dann
auf der Website einen neuen für PassReach an und behalte den alten, bis der neue
funktioniert.

Andere Passwort-Manager: CSV-Dateien und KeePass-XML gehen auch
([Kapitel 5](05-cli.md#import)).

## 7. Deine Rechner einrichten

- Füge jeden weiteren Rechner mit dem Kit-Link oder per Pairing hinzu
  ([Kapitel 7](07-sync-and-devices.md#ein-zweites-gerät-hinzufügen)). Zwei Geräte
  sind besser als eins: Vom zweiten aus kannst du das erste aussperren.
- **Synchronisiere jedes neue Gerät sofort einmal.** Vorher lässt es sich ohne
  Server nicht entsperren (bekannte Lücke). Das gilt für Geräte, die du mit dem
  Kit-Link, per Pairing oder mit dem Wiederherstellungs-Code hinzufügst. CLI:
  `passreach sync`. Erweiterung: **Jetzt synchronisieren**. Probier es danach
  aus: Trenne Tailscale, starte `passreach ls` (oder entsperre die Erweiterung)
  und verbinde Tailscale wieder. Meldet die CLI `no vault-keys item for the
  personal vault`, fehlt die Synchronisation noch.
- Lass nur eine Erweiterung Logins ausfüllen und zum Speichern anbieten. Schalte
  das in der Erweiterung des anderen Passwort-Managers ab, solange du PassReach
  benutzt.
- Sperrzeit und Zeit für die Zwischenablage springen beim Neustart des Browsers
  auf 15 Minuten und 30 Sekunden zurück. Sperre von Hand, wenn du weggehst.
- Ist der Server angehalten, während sein Tailscale-Knoten weiterläuft (etwa bei
  einer Aktualisierung), melden Geräte „Der Server antwortet, aber er ist nicht
  deiner.“ und lassen sich nicht entsperren. Warte, bis der Server wieder da ist,
  oder trenne Tailscale auf deinem Rechner; dann arbeitet PassReach offline.

## 8. Wenn ein Gerät verloren geht

Erledige das sofort, von einem anderen Gerät deines Kontos aus:

1. **Widerrufe es.** CLI: `passreach devices`, dann
   `passreach devices revoke <gerät>`. Erweiterung: **Geräte → Gerät widerrufen**.
2. Du wirst gefragt, ob das Gerät sicher gesperrt war. **Bist du nicht ganz
   sicher, sag, dass es vielleicht entsperrt war.** PassReach ersetzt dann die
   Schlüssel des Kontos.
3. Wurden die Schlüssel ersetzt, **bewahre das neue Notfallkit** an allen Orten
   auf und leg einen neuen Wiederherstellungs-Code an; der alte ist ungültig.
   **Vernichte das alte Kit noch nicht**, auch wenn PassReach das sagt: Deine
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
Master-Passwort an, synchronisiere einmal ([Abschnitt 7](#7-deine-rechner-einrichten))
und widerrufe dann das verlorene.

**Das Handy ist weg:** PassReach ist nicht darauf. Folge der Anleitung deines
bisherigen Passwort-Managers und ändere die Passwörter, die er enthielt.

### Wenn der Server verloren ist

Solange du ein Gerät hast, das mindestens einmal synchronisiert hat
([Abschnitt 7](#7-deine-rechner-einrichten)), sind deine Passwörter nicht weg: Es
behält eine verschlüsselte Kopie, die sich ohne Server öffnen lässt. Lösche auf
keinem Gerät etwas.

**Rette zuerst, was neuer ist als die Sicherung.** Nimm das Gerät, das du zuletzt
benutzt hast.

1. Trenne Tailscale darauf, damit es den Server nicht erreicht. Jetzt entsperrt
   es offline. Meldet es `no vault-keys item for the personal vault`, wurde es
   nach dem Hinzufügen nie synchronisiert und öffnet sich erst wieder, wenn der
   Server zurück ist: Nimm ein anderes Gerät und lösche auf diesem nichts.
2. Sieh nach, welche Einträge seit der Sicherung neu oder geändert sind, und
   schreib sie auf oder lass das Gerät offen neben dir stehen.
3. Mach eine Sicherheitskopie von allem: `passreach export --out rettung.prx`. In
   der Erweiterung: **Einstellungen → Daten → Verschlüsselt exportieren**.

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

> Dieselben Schritte ohne Docker liefen am 22.12.2026 erfolgreich durch. Die
> Docker-Befehle in diesem Abschnitt sind aus den Dateien der Installation
> abgeleitet und wurden noch nicht ausgeführt. Sie schieben das jetzige
> Datenverzeichnis nur beiseite und löschen nichts. Schlägt einer fehl, hör dort
> auf und behalte alle Dateien.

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

**Welches Kit und welches Passwort?** Der zurückgespielte Server kennt nur, was
galt, als die Sicherung entstand. Hast du danach das Master-Passwort geändert
oder die Schlüssel ersetzt, brauchst du zum Anmelden das **alte** Passwort oder
das **alte** Kit. Du erkennst es daran, dass `login` ein Passwort ablehnt, das
sicher stimmt: „Das passt nicht. `[WrongPassword]`“. Nimm dann das Kit und das
Passwort aus der Zeit der Sicherung. Hast du sie nicht mehr, geh zu
[Ohne brauchbare Sicherung](#ohne-brauchbare-sicherung).

**Ein Gerät, das du nach der Sicherung widerrufen hast, hat wieder Zugang.** Der
zurückgespielte Server weiß nichts von dem Widerruf. Sieh nach dem Anmelden mit
`passreach devices` nach, widerrufe das Gerät noch einmal und beantworte die Frage
wie beim ersten Mal. Werden die Schlüssel dabei wieder ersetzt, gilt nur noch das
Kit, das du jetzt bekommst: Mach [oben](#8-wenn-ein-gerät-verloren-geht) mit
Schritt 3 weiter.

**Hol dann die Geräte zurück.** Verbinde Tailscale wieder. Ein Gerät, das nichts
Neueres als die Sicherung gesehen hat, funktioniert einfach weiter. Ein Gerät,
das den Server ablehnt, musst du neu anmelden. Daran erkennst du es:

- Erweiterung: Der Status lautet „Server nicht vertrauenswürdig“.
- CLI: `passreach sync` endet mit dem Code `[ServerUntrusted]`. Davor steht „Eine
  Antwort des Servers ist nicht echt unterschrieben. …“ oder „cannot load the
  stored account: Der Server zeigt einen Stand deines Tresors, der nicht zu dem
  passt, …“. Verlass dich nicht auf `passreach status`: Dort kann trotzdem
  `Server trust: ok` stehen.

So meldest du es neu an:

- CLI: Nimm ein **neues** Datenverzeichnis und lass das alte in Ruhe, zum Beispiel
  `passreach --data-dir ~/.passreach-2 login` mit dem Kit-Link, danach
  `passreach --data-dir ~/.passreach-2 sync`. Setz `PASSREACH_DIR` auf das neue
  Verzeichnis.
- Erweiterung: Entferne sie, lade sie neu, melde dich mit dem Kit-Link an und
  klicke auf **Jetzt synchronisieren**. Das Entfernen löscht die Kopie im Browser,
  mach es also erst nach den Schritten oben.
  (Dieser Weg wurde mit der CLI getestet, mit der Erweiterung noch nicht.)

Hol dann zurück, was fehlt: Importiere die Sicherheitskopie mit
`passreach import --passreach rettung.prx` oder in der Erweiterung unter
**Einstellungen → Daten → Importieren**. Einträge, die mit gleichem Inhalt schon
da sind, werden übersprungen. Ein Eintrag, den du nach der Sicherung geändert
hast, kommt neben die alte Fassung; der Bericht nennt beide, damit du die alte
löschen kannst. Einträge, die du nach der Sicherung endgültig gelöscht hast,
kommen aus der Sicherung selbst zurück; lösche sie noch einmal. Anhänge trägst
du von Hand nach. Widerrufe zum Schluss die alten Geräteeinträge, mach eine
Sicherung, kopiere sie vom Server weg und lösche die Sicherheitskopie, sobald
alles da ist.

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
