# 4. Dein erstes Konto

Ein Konto entsteht auf einem Gerät mit einem **Einladungslink** des Servers.
Du wählst ein **Master-Passwort**, und PassReach erzeugt einen **Account
Secret Key** und zeigt dir dein **Notfallkit**.

> PassReach ist eine Alpha. Lies die [Warnung zur Alpha](index.md), bevor du
> echte Passwörter speicherst.

## Mit welchem Gerät legst du das Konto an?

Du kannst die CLI oder die Browser-Erweiterung nehmen. Beide zeigen den
vollständigen **Kit-Link** (`passreach:kit?…`), den ein weiteres Gerät zum
Anmelden braucht, und beide zeigen ihn später noch einmal. Dieses Kapitel nimmt
die CLI; wie du das Konto in der Erweiterung anlegst, steht in
[Kapitel 6](06-extension.md#ein-konto-in-der-erweiterung-anlegen). Weitere
Geräte kommen mit dem Kit-Link dazu oder per Pairing von einem schon
angemeldeten Gerät aus
([Kapitel 7](07-sync-and-devices.md#ein-zweites-gerät-hinzufügen)).

## Schritt 1: eine Einladung bekommen

Wer den Server betreibt, startet ihn mit `--new-invite` und gibt dir den
ausgegebenen Link ([Kapitel 3](03-server.md#einladungen)):

```
passreach:invite?u=http%3A%2F%2F127.0.0.1%3A8787&f=TA5Y6QON…MKMP7Q&t=UN7NWQTQ…DNGIVZQ
```

Den Fingerabdruck des Servers (den Wert `f`) sollte er dir zusätzlich auf
einem zweiten Weg mitteilen.

## Schritt 2: das Konto mit `passreach init` anlegen

Setze den Link in einfache Anführungszeichen, denn er enthält `&` und `?`:

```sh
passreach --data-dir ~/passreach-test/cli init 'passreach:invite?u=…&f=…&t=…' --device-name laptop
```

`--data-dir` legt fest, wo dieses Gerät seine Daten ablegt (Standard
`~/.passreach`). `--device-name` benennt dieses Gerät in deiner Geräteliste;
ohne die Option verwendet die CLI `PassReach CLI on <host name>` mit dem
Namen deines Rechners. Gerätenamen sind für den Server sichtbar (siehe
[Kapitel 8](08-security-guide.md#was-der-server-sieht-und-was-nicht)); ein
neutraler Name ist deshalb oft besser.

Was nacheinander passiert:

```
Server:       http://127.0.0.1:8787
Fingerprint:  TA5Y6QONHGE7TRLEIXXQJY5MXZXN6JCO43WMFZ4UPNNXZ6MKMP7Q
Compare the fingerprint with the one your server admin gave you.
Does it match? [y/N] y
New master password:
Repeat master password:
```

1. **Prüfe den Fingerabdruck** (`Fingerprint`). Vergleiche ihn mit dem Wert,
   den du von der Person bekommen hast, die den Server betreibt. Antworte nur
   mit `y`, wenn er übereinstimmt; jede andere Antwort bricht ab
   (`aborted: fingerprint not confirmed`). `--yes` überspringt diese Frage;
   verwende es nur in Skripten, in denen du den Fingerabdruck auf anderem Weg
   geprüft hast. Der Entwurf zeigt den Fingerabdruck als vier Wortgruppen;
   diese Version zeigt den rohen Wert mit 52 Zeichen.
2. **Wähle ein Master-Passwort** mit mindestens 8 Zeichen und gib es zweimal
   ein. Tipps dazu stehen in
   [Kapitel 8](08-security-guide.md#ein-gutes-master-passwort). Verwende
   keine Umlaute, Akzente oder andere Zeichen außerhalb von ASCII (das
   Passwort wird noch nicht normalisiert, ein anderes Gerät nimmt es sonst
   vielleicht nicht an).
3. Die CLI erzeugt deine Schlüssel, registriert das Konto und dieses Gerät und
   gibt das **Notfallkit** aus:

```
Account created. EMERGENCY KIT — store it offline (print it or write it down):
  Account ID:          de2025ec…3d4669
  Servers:             http://127.0.0.1:8787
  Server fingerprint:  TA5Y6QONHGE7TRLEIXXQJY5MXZXN6JCO43WMFZ4UPNNXZ6MKMP7Q
  Account Secret Key:  4EMM-3CA6-…-2GPZ
  Kit link:            passreach:kit?u=…&f=…&a=…&g=…&k=…

To sign in on a new device without another device at hand you need the whole
kit link and your master password. Nobody, not even the server, can recover them.
`passreach kit` shows the kit again later (it asks for the master password).
Type "saved" once the kit is stored:
```

4. **Bewahre das Kit auf** (siehe unten) und tippe dann `saved`. Die CLI
   antwortet `Done. Next: `passreach unlock` starts a session (15 min), `passreach add <name> --url <address>` adds a login.`

Beendest du die Eingabe, ohne `saved` zu tippen (Strg-D), besteht das Konto
trotzdem; die CLI sagt
`Kit not confirmed. The account works; `passreach kit` shows the kit again.`
`passreach kit` (Master-Passwort) zeigt das Kit jederzeit wieder an, und
`passreach kit --out DATEI` schreibt es als Textdatei zum Ausdrucken;
`passreach login --kit-file DATEI` liest auf einem neuen Gerät den Kit-Link
aus dieser Datei.

## Der Account Secret Key und das Notfallkit

### Was die Teile sind

| Teil | Was es ist |
|---|---|
| **Account ID** | die Kennung deines Kontos; nicht geheim |
| **Servers** | die Adresse(n) deines Servers |
| **Server fingerprint** | der Fingerabdruck des Servers, also die Server-Identität, die deine Geräte sich merken; ein neues Gerät prüft den Server dagegen |
| **Account Secret Key** (ASK) | 52 zufällige Zeichen in Vierergruppen. Zusammen mit deinem Master-Passwort ergibt er den Schlüssel, der deinen Tresor öffnet. Die Einrichtung der Erweiterung nennt ihn „Geheimer Schlüssel des Kontos“. |
| **Kit link** | alles oben in einer Zeile: Server, Fingerabdruck, Account ID, der Hash des ersten Eintrags deiner Kontokette (der „Genesis“) und der Account Secret Key |

### Warum es wichtig ist

- Dein Tresor öffnet sich mit einem Schlüssel, der aus **beidem** abgeleitet
  wird: deinem Master-Passwort **und** dem Account Secret Key. Eine gestohlene
  Kopie der Server-Datenbank nützt deshalb nichts, um dein Passwort zu
  erraten: Jeder Rateversuch braucht auch den ASK.
- Zum Anmelden auf einem **neuen Gerät** brauchst du den **Kit-Link** und dein
  Master-Passwort, oder du fügst es per Pairing von einem schon angemeldeten
  Gerät aus hinzu (`passreach pair start`, Kapitel 7).
- **Niemand kann ihn wiederherstellen.** Nicht der Server, nicht die Person,
  die ihn betreibt, nicht das PassReach-Projekt. Verlierst du das Kit und
  alle Geräte, die das Konto kennen, ist das Konto weg. Ein vergessenes
  Master-Passwort lässt sich nur mit einem
  [Wiederherstellungs-Code](08-security-guide.md#der-wiederherstellungs-code)
  ersetzen, den du vorher angelegt hast.

### Du brauchst den Kit-Link, nicht nur den Schlüssel

PassReach meldet sich nur mit dem **vollständigen Kit-Link** an. Der Account Secret Key allein reicht nicht, denn der Client braucht auch
den Server, die Account ID und den Genesis-Hash, die im Link stehen:

- CLI: `login` fragt nach dem Kit-Link; mit dem bloßen Schlüssel scheitert
  es und sagt, dass es den ganzen Kit-Link braucht (beginnt mit
  `passreach:kit?`).
- Erweiterung: „Dieser Server braucht den ganzen Kit-Link aus deinem
  Notfallkit (beginnt mit passreach:kit?).“

Bewahre den ganzen Kit-Link auf.

### Das Notfallkit aufbewahren

Der Kit-Link enthält deinen Account Secret Key. Geh mit ihm um wie mit einem
Hausschlüssel, der zusammen mit deinem Master-Passwort alles öffnet:

- **Schreib ihn auf oder drucke ihn aus** und bewahre das Papier an einem
  sicheren Ort zu Hause auf, zum Beispiel bei deinen anderen wichtigen
  Unterlagen. Papier lässt sich nicht hacken.
- Wenn du ihn als Datei aufbewahrst, dann **offline** (ein USB-Stick in einer
  Schublade) oder in einem verschlüsselten Container, nicht in deinen E-Mails,
  im Chat oder in einem unverschlüsselten Cloud-Ordner.
- **Bewahre ihn nie zusammen mit deinem Master-Passwort auf.** Wer beides
  findet, hat alles.
- Speichere ihn nicht in PassReach selbst; du brauchst ihn gerade dann, wenn
  PassReach nicht verfügbar ist.
- Für ein Testkonto genügt eine Datei in deinem Testverzeichnis. Lösche sie
  zusammen mit den Testdaten.

Die Einrichtung der Erweiterung druckt das Kit oder speichert es als Textdatei
(`passreach-emergency-kit.txt`); die CLI zeigt es im Terminal oder schreibt es
in eine Datei. Das Sicherheitsprotokoll des Geräts hält fest, wann das Kit
gezeigt wurde.

## Schritt 3: das Konto prüfen

```sh
passreach --data-dir ~/passreach-test/cli status
```

```
Vault:        locked
Account:      de2025ec…3d4669
This device:  aca3472e…7be093
Servers:      http://127.0.0.1:8787
Fingerprint:  TA5Y6QONHGE7TRLEIXXQJY5MXZXN6JCO43WMFZ4UPNNXZ6MKMP7Q
Server trust: ok
Connection:   online, connected to the server
```

Jeder neue CLI-Prozess startet gesperrt; Befehle, die den Tresor brauchen,
fragen nach dem Master-Passwort. Leg deinen ersten Eintrag an:

```sh
passreach --data-dir ~/passreach-test/cli add "Example Forum" --url https://community.forum.test --username alice
```

Die [CLI-Referenz](05-cli.md) beschreibt jeden Befehl.

## Wo das Konto auf diesem Gerät liegt

```
<data-dir>/
  client.sqlite3                     der lokale Speicher
  slots/passreach-ask-<account id>   Linux: der Account Secret Key (Rechte 0600)
```

`client.sqlite3` enthält die Metadaten des Kontos, die Kontokette, den
verschlüsselten Tresor samt noch nicht gesendeter Änderungen und die
Geräteschlüssel, versiegelt unter einem Schlüssel, den nur ein Entsperren
ableiten kann.

Auf macOS liegt der Account Secret Key statt in `slots/` im
Anmelde-Schlüsselbund (Dienst `passreach-cli`). Der Eintrag gehört zum Pfad des
Datenverzeichnisses: Verschiebst du das Verzeichnis, melde dich mit dem
Kit-Link neu an.

**Abweichung vom Entwurf:** Auf Linux ist der Account Secret Key eine einfache
Datei (Verzeichnisrechte 0700, Dateirechte 0600), nicht in einem Secret
Service. Wer die Dateien deines Benutzers lesen kann, kann ihn lesen.
Verschlüssele die Festplatte des Rechners.

## Nächste Schritte

- Den Tresor auf der Kommandozeile benutzen: [Kapitel 5](05-cli.md).
- Mit der Browser-Erweiterung anmelden: [Kapitel 6](06-extension.md#anmelden).
- Ein zweites Gerät hinzufügen:
  [Kapitel 7](07-sync-and-devices.md#ein-zweites-gerät-hinzufügen).
