# 6. Browser-Erweiterung

Die Erweiterung „PassReach (alpha)“ zeigt deinen Tresor im Browser und füllt
Logins in Webseiten. Sie führt denselben Client-Kern aus wie die CLI, zu
WebAssembly kompiliert, im Hintergrund der Erweiterung.

> PassReach ist eine Alpha. Lies die [Warnung zur Alpha](index.md), bevor du
> echte Passwörter speicherst. Baue und
> lade die Erweiterung wie in
> [Kapitel 2](02-installation.md#die-browser-erweiterung-bauen) beschrieben.
> Was hier steht, wurde in Chromium und mit dem echten Client auch in
> Firefox geprüft: Anmelden, das (gesperrt) über einen Neustart des Browsers
> erhaltene Konto, Entsperren, die Eintragsliste und das Ausfüllen einer
> Anmeldeseite laufen in beiden Browsern im selben automatischen Test
> (`apps/extension/tests/ext/real.spec.ts`).

Die Erweiterung zeigt ihre Oberfläche in der Sprache deines Browsers. Dieses
Kapitel nennt die deutschen Texte, wie die Erweiterung sie bei deutscher
Browsersprache zeigt. Der Name der Erweiterung und die Beschreibung ihres
Tastenkürzels im Browser bleiben in der Alpha Englisch.

## Wichtiges Verhalten der Alpha

- **Das Konto bleibt im Browser.** Nach einem Neustart des Browsers, einem
  Neuladen der Erweiterung oder einem Absturz ihres Hintergrunds ist der Tresor
  gesperrt; dein Master-Passwort entsperrt ihn. Den Kit-Link brauchst du erst
  wieder, wenn du die Erweiterung entfernst oder das Browserprofil löschst.
- **Der Tresor liegt verschlüsselt im Browser.** Du kannst ohne Server
  entsperren, lesen und ändern. Änderungen werden (signiert und verschlüsselt)
  in die Browser-Datenbank der Erweiterung geschrieben, bevor sie als
  gespeichert gelten (ADR 0680).
- **Dein Account Secret Key liegt ohne weiteren Schutz im Browserprofil.** Wer
  das Profil lesen kann, braucht dann nur noch dein Master-Passwort.
  Verschlüssele die Festplatte deines Rechners
  ([Kapitel 8](08-security-guide.md#wenn-ein-gerät-verloren-geht)).
- **Zwei Listen halten nicht.** Die Seiten, auf denen nie gefragt wird, und
  deine gleichwertigen Domains sind nach einem Neustart des Browsers weg; alle
  anderen Einstellungen bleiben ([Einstellungen](#einstellungen)).
- **Sie gleicht nur entsperrt ab.** Solange der Tresor offen ist, sendet und
  holt sie Änderungen von selbst; gesperrt wartet beides bis zum nächsten
  Entsperren.

## Anmelden

Nachdem du die Erweiterung geladen hast, öffnet sich ihre Einrichtungsseite
in einem neuen Tab. (Du öffnest sie jederzeit wieder über Popup →
**Einrichten** oder über die Seite `setup.html` der Erweiterung.)

Hast du schon ein Konto, zum Beispiel aus der CLI
([Kapitel 4](04-first-account.md)), meldest du dich hier damit an:

1. Wähle auf der Einrichtungsseite **Ich habe schon ein Konto**.
2. Fülle das Formular „Bei deinem Konto anmelden“ aus:
   - **Server-Adresse**: `http://127.0.0.1:8787` (oder der Port, mit dem du
     `passreachd` gestartet hast) oder `https://<maschine>.<tailnet>.ts.net`
     für einen Server hinter `tailscale serve`. Die Adresse wird für das
     nächste Mal gemerkt. Bei **Anmelden** fragt der Browser einmal nach
     Zugriff auf diesen Host (und auf die Server aus einem eingefügten
     Kit-Link); die Einrichtungsseite fragt beim Verbinden ebenso nach den
     Servern des Einladungslinks.
   - **Account Secret Key oder Kit-Link**: Füge den vollständigen
     **Kit-Link** (`passreach:kit?…`) aus deinem Notfallkit ein. Der bloße
     Account Secret Key reicht nicht.
   - **Master-Passwort**.
3. Klicke auf **Anmelden**. Wenn dein Build ohne `PR_DEV_HOSTS=1` gemacht
   wurde, fragt der Browser, ob PassReach auf den Server zugreifen darf;
   erlaube es.
4. Die Seite zeigt „Angemeldet. Dein Tresor ist entsperrt.“ und „Fertig. Dein
   Tresor ist bereit.“ mit der Schaltfläche **Tresor öffnen**.

Ab jetzt lässt sich dieser Browser auch ohne Server entsperren
([Kapitel 7](07-sync-and-devices.md#offline)).

Fehler beim Anmelden und ihre Abhilfe stehen in
[Kapitel 9](09-troubleshooting.md#erweiterung-anmeldung-und-einrichtung).

### Mit einem Pairing-Link beitreten

Statt des Kit-Links kannst du auf der Einrichtungsseite **Mit Code koppeln**
wählen. Füge den Link, den ein schon angemeldetes Gerät zeigt, in das Feld
**Kopplungslink** ein und klicke auf **Koppeln**
([Kapitel 7](07-sync-and-devices.md#pairing-mit-der-erweiterung)). Wie beim
Anmelden fragt der Browser, ob PassReach auf den Server zugreifen darf;
erlaube es.

### Ein Konto in der Erweiterung anlegen

Die erste Möglichkeit auf der Einrichtungsseite, **Server verbinden**, legt
mit einem Einladungslink in fünf Schritten ein neues Konto an: Server
verbinden (Einladungslink einfügen, Fingerabdruck vergleichen,
**Stimmt überein**), Master-Passwort (zweimal, mindestens 8 Zeichen),
Notfallkit, Heimsiegel, Schnell entsperren und Import.

Während du das Master-Passwort tippst, zeigt eine Anzeige unter dem Feld eine
geschätzte Stärke (schwach, mittel, stark, sehr stark). Sie ist nur ein
Anhaltspunkt und bewertet häufige Wörter, Wiederholungen und Folgen wie `abc`
als schwach; feste Regel ist nur die Mindestlänge. **Passphrase vorschlagen**
füllt beide Felder mit fünf zufälligen Wörtern und einer Zahl und zeigt sie
einmal (aufdecken mit dem Augen-Symbol); lerne die Passphrase, bevor du
**Weiter** wählst.

Der Schritt „Notfallkit“ bietet zwei Wege, das Kit aufzubewahren:

- **Notfallkit drucken** öffnet den Druckdialog des Browsers mit einem Blatt,
  das Konto, Geheimen Schlüssel des Kontos, Serveradressen und Fingerabdruck,
  den Beginn der Kontokette, den Zeitpunkt der Erstellung und den vollständigen
  **Kit-Link** enthält, nie das Master-Passwort. Das Blatt steht nur in der Seite,
  solange der Dialog offen ist.
- **Notfallkit als Datei speichern** legt `passreach-emergency-kit.txt` mit
  demselben Inhalt in deine Downloads. Lege die Datei an einen sicheren Ort; sie enthält den Geheimen
  Schlüssel des Kontos im Klartext.

Danach setzt du das Häkchen bei **Ich habe das Notfallkit sicher aufbewahrt**
und wählst **Weiter**.

Der letzte Schritt fragt, wie PassReach anbieten soll, neue Anmeldungen zu
speichern: **Nur nach einem Ausfüllen durch PassReach** (streng) oder **Ja:
Anmeldungen auf allen Websites bemerken** (Komfort; dafür fragt der Browser
nach dem Zugriff auf alle Websites). Du
kannst das später unter **Einstellungen** ändern. Die Schaltflächen für PIN,
Passkey und Import im letzten Schritt antworten „Das kann diese Vorabversion
noch nicht.“; importieren kannst du später unter **Einstellungen** > **Daten**.

## Die Schaltfläche in der Symbolleiste

Die PassReach-Schaltfläche in der Symbolleiste des Browsers öffnet das Popup.
Ihr Symbol zeigt den Zustand: ein Symbol, solange der Tresor gesperrt ist oder
kein Konto besteht, ein anderes, solange er entsperrt ist. Ein Abzeichen `+`
heißt: Ein Login, das du abgeschickt hast, wartet aufs Speichern (siehe
[Neue Logins speichern](#neue-logins-speichern)).

Tastatur: **Strg+Umschalt+L** (Windows, Linux) oder **⌘⇧L** (macOS) öffnet
das Popup. Belegt schon eine andere Erweiterung oder der Browser dieses
Kürzel, lehnt der Browser es eventuell ab; ändere es dann wie unter
[Tastenkürzel](#tastenkürzel) beschrieben.

## Sperren und Entsperren

Ist der Tresor gesperrt, zeigt das Popup den Sperrbildschirm: eine Begrüßung
(etwa „Guten Morgen.“), „Dein Tresor ist zu.“, das Feld **Master-Passwort**
und **Entsperren**.

- Tippe dein Master-Passwort und drücke die Eingabetaste.
- „Das passt nicht.“ mit „Bisher ein Versuch.“ (und einer wachsenden Zahl)
  heißt: falsches Passwort.
- „Gib zuerst dein Master-Passwort ein.“ erscheint bei leerem Feld.
- „Die Feststelltaste ist an.“ warnt dich, bevor du tippst.
- „Gesperrt nach einer Weile ohne Aktivität.“ oder „Mit dem Bildschirm
  gesperrt.“ oder „Gesperrt nach einem Neustart des Browsers oder von
  PassReach.“ sagt, warum sich der Tresor von selbst gesperrt hat
  (Zeitablauf, Bildschirmsperre des Betriebssystems oder Neustart).

Entsperren geht auch ohne Server: Die Erweiterung öffnet dann die im Browser
gespeicherte Kopie. Ist der Server erreichbar, holt sie Neues.

Zum Sperren: Popup-Menü → **Sperren**, oder tippe `> sperren` ins Popup.
Sperren wartet nie auf den Server; eine noch nicht gesendete Änderung bleibt
verschlüsselt auf diesem Gerät und geht nach dem nächsten Entsperren hinaus. Der
Tresor sperrt sich außerdem von selbst nach einer Zeit ohne Aktivität
([Einstellungen](#einstellungen), Standard 15 Minuten) und immer, wenn der
Hintergrund endet (Neustart des Browsers, Neuladen der Erweiterung). Das
Konto bleibt auf diesem Gerät.

Das **Heimsiegel** ist ein Bild, das für dein Konto auf diesem Gerät berechnet
wird. Der Entwurf zeigt es auf dem Sperrbildschirm, damit du den echten
Bildschirm von PassReach wiedererkennst; selbst schützt es nichts. Gib dein Master-Passwort nur in den eigenen
Seiten von PassReach ein, nie in einer Webseite.

Entsperren mit PIN und Passkey ist geplant.

### Master-Passwort vergessen?

Unter dem Formular des Sperrbildschirms öffnet **Master-Passwort vergessen?**
ein kurzes Formular: dein Wiederherstellungs-Code, ein neues Master-Passwort
und dasselbe noch einmal, dann **Neues Passwort setzen**. Das Gerät bleibt im
Konto und wird entsperrt; ab jetzt gilt das neue Passwort auf allen Geräten.
Die Anmeldeseite (noch kein Konto auf diesem Gerät) hat denselben Link: dort
fügst du zusätzlich den Kit-Link aus deinem Notfallkit ein, und der Browser
tritt dem Konto bei. „Dieser Wiederherstellungs-Code öffnet das Konto
nicht.“ heißt: falscher Code, oder einer, der ersetzt oder entfernt wurde.
Ohne eingerichteten Wiederherstellungs-Code (Einstellungen > Sicherheit) gibt
es diesen Weg zurück nicht.

## Das Popup

Du öffnest es mit der Schaltfläche in der Symbolleiste oder mit
Strg+Umschalt+L / ⌘⇧L.

**Kopf.** Der Hostname der aktuellen Seite mit ihrem Siegel (ein kleines
Bild, das aus dem Hostnamen berechnet wird; derselbe Host bekommt immer
dasselbe Bild), und das **Menü** mit **Sperren**, **Einstellungen**,
**Tresor öffnen** (ein ganzer Tab) und **In der Seitenleiste öffnen**
(Seitenleiste von Chromium bzw. Firefox). Auf einer Seite, die keine Website
ist (ein neuer Tab, eine Einstellungsseite), sagt der Kopf „Dieser Tab ist
keine Website.“

**Die Suchzeile** („Suchen oder > Befehl“). Tippe, um deine Einträge zu
durchsuchen. Besondere Anfänge:

| Du tippst | Wirkung |
|---|---|
| Wörter | Namen, Adressen, Benutzernamen und Notizen durchsuchen (ab fünf Buchstaben ein Tippfehler erlaubt) |
| `#tag` | Einträge mit diesem Tag |
| `type:card`, `is:fav`, `is:totp`, `is:passkey` | Filter wie beim CLI-Befehl `search` |
| `>` | Befehle: `generieren`, `sperren`, `neu login`, `sync`, `gerät hinzufügen` |
| `+` | Neu: `neu login` |

Bei englischer Browsersprache heißen die Befehle `generate`, `lock`,
`new login`, `sync` und `add device`. Alle fünf Befehle funktionieren:
`sperren`, `sync` (sagt, wie viele Änderungen empfangen und gesendet wurden
oder wie viele Einträge jetzt einen Konflikt haben), `neu login`,
`generieren` und `gerät hinzufügen` (öffnet den Tresor bei **Geräte**, wo
**Gerät hinzufügen** das Koppeln beginnt). `generieren` öffnet unter der Zeile den
**Generator**: Passwort (Länge, Zeichenklassen, „leicht tippbar“),
Passphrase (Wörter aus der großen EFF-Liste, Trenner, Großschreibung, eine
Zahl), mit Entropie-Schätzung, oder **Benutzername** (ein Zufallswort mit zwei
Ziffern; eine **Plus-Adresse** wie `dana+wort@example.org` aus deiner
E-Mail-Adresse; oder `wort42@deine-domain` für eine **Catch-all-Domain**).
**Kopieren** kopiert den Wert und schließt das Feld. `Esc` schließt es. Im
Eintragseditor der Tresorseite hat jedes Passwortfeld einen Knopf
**Generieren**, der denselben Generator öffnet, ebenso das
Benutzernamen-Feld (nur Benutzernamen); **Übernehmen** setzt den Wert ins
Feld.

**Ausfüllen und speichern** (Art Passwort, nur im Popup): Auf einer
Registrierungs- oder Passwort-ändern-Seite erzeugt PassReach ein Passwort mit
den gewählten Optionen, füllt es in die Felder für das neue Passwort (neu und
Wiederholung; nie ins Feld für das aktuelle Passwort, nie in ein
Anmeldeformular) und speichert es **sofort** als neuen Login für die Seite,
mit dem Benutzernamen, den du in diesem Formular schon eingegeben hast.
Scheitert die Registrierung, bearbeite oder lösche den Login im Tresor. Das
geht nur bei entsperrtem Tresor, auf https-Seiten (reines http nur auf
`localhost`), in der Seite selbst (nicht in einem Frame) und nie in ein
Formular, das das Passwort an eine andere Seite senden würde.

**In dieser Sitzung erzeugt** (Aufklapper unten im Generator): jedes Passwort
und jede Passphrase, die bei entsperrtem Tresor erzeugt wurden, das neueste
zuerst, mit **Kopieren** und (im Editor) **Übernehmen**. Die Liste liegt nur
im Speicher der Extension und ist nach dem Sperren weg; Benutzernamen werden
nicht behalten.

Auf einer Website speichert **Für diese Seite speichern und ausfüllen** den
erzeugten Wert sofort als neuen Login für die Seite (benannt nach ihrem Host)
und füllt ihn in die Seite.

**Chips** unter der Zeile: **Neu** (wie `+`), **Generator** (wie
`> generieren`), **Codes** (nur Einträge mit Einmal-Code). Ein
Eintrag mit Einmal-Code zeigt den aktuellen Code mit einer schrumpfenden Linie
für die verbleibenden Sekunden und einen Kopier-Knopf; TOTP-, HOTP- und
Steam-Guard-Codes funktionieren.

**Die Liste** hat bis zu drei Abschnitte:

| Abschnitt | Inhalt |
|---|---|
| **Hier** | Einträge, deren Adresse genau zu dieser Seite passt (ein Treffer); die Eingabetaste füllt sie |
| **Verwandte Seiten** | Einträge für eine andere Adresse derselben Domain; vor dem Füllen wird gefragt |
| **Zuletzt benutzt** | deine übrigen Einträge |

Eine Seite ohne Eintrag zeigt „Für diese Seite ist nichts gespeichert.“ und
die Schaltfläche **Login anlegen**, die den Tresor mit einem neuen Login für
diese Seite öffnet.

Die ausgewählte Zeile hat außerdem kleine Schaltflächen für die Maus:
Benutzername kopieren, Passwort kopieren, Code kopieren (bei Einträgen mit
Einmalcode) und Schnellansicht; sie tun dasselbe wie Alt+U, Alt+P, Alt+C und
Umschalt+Eingabe.

**Schnellansicht** (Umschalt+Eingabe): Benutzername und Passwort des
Eintrags mit **Kopieren**, **Zeigen**, **Großanzeige** (das Passwort in großen
Zeichen, in Vierergruppen), dem aktuellen Einmalcode (er wechselt von selbst
zum nächsten), **Ausfüllen**, **Im Tresor öffnen** (Alt+O) und **Bearbeiten**
(Alt+E); die beiden letzten öffnen den Eintrag in einem Tresor-Tab. Esc führt
zurück zur Liste.

**Einmalcode von der Seite einrichten.** Zeigt eine Website einen QR-Code, um
die Zwei-Faktor-Anmeldung einzuschalten, öffne das Popup, wähle den Login,
Umschalt+Eingabe und dann **Code von dieser Seite einrichten** (bei Logins
ohne Code). PassReach nimmt ein Bild des sichtbaren Teils des Tabs auf, liest
den QR-Code mit dem QR-Leser des Browsers, prüft die `otpauth://`-Adresse und
speichert sie im Eintrag; die Schnellansicht zeigt dann den aktuellen Code,
den du zum Abschluss auf der Website eingibst. Das Bild wird nicht
gespeichert. Chromium unter macOS und ChromeOS hat
den QR-Leser; wo der Browser keinen hat (Firefox, Chromium unter Linux und Windows),
sagt das Popup das: Füge den Einrichtungsschlüssel dann im Tresor beim Eintrag
ein.

**Kopieren.** Jedes Kopieren (Alt+P, Alt+U, Alt+C, die Kopier-Schaltflächen)
legt den Wert in die Zwischenablage und löscht ihn nach der Zeit aus
**Einstellungen → Zwischenablage leeren nach** (Standard 30 Sekunden); der
Hinweis unten zählt bis dahin herunter. Die Zwischenablage wird auch geleert,
wenn das Popup schon zu ist (Chromium: ein verborgenes Dokument der
Erweiterung hält die Zeit; Firefox: die Hintergrundseite der Erweiterung).
Sperren leert sie sofort. PassReach kann die Zwischenablage nicht lesen und
leert sie daher auch dann, wenn du inzwischen etwas anderes kopiert hast.

**Der Statusfaden** links unten zeigt ein Wort oder eine kurze Wendung (siehe
[Statuswörter](#was-die-statuswörter-bedeuten)); **?** zeigt die
Tastenkürzel.

## Logins füllen

1. Öffne die Anmeldeseite einer Website.
2. Öffne das Popup. Einträge, die zur Seite passen, stehen unter **Hier**,
   und der erste ist ausgewählt.
3. Drücke die **Eingabetaste** (oder klicke auf **Füllen**). PassReach füllt
   Benutzername und Passwort in die Seite und schließt das Popup („Forum Test
   wird gefüllt.“).

Passt ein Eintrag **nicht** genau zur Seite, fragt das Popup vorher:

- **Verwandte Seite** („Auf einer verwandten Seite füllen?“): Der Eintrag
  gehört zu einer anderen Adresse derselben Domain; prüf den markierten Teil
  der Adresse.
- **Fremde Seite**: „Füll nur, wenn du sicher bist, dass beide Adressen zum
  selben Dienst gehören. Sonst landet dein Passwort bei einer fremden Seite.“
- „Diese Seite ist nicht die, für die der Eintrag gespeichert wurde.
  Gespeichert für X, geöffnet ist Y.“ Wähle **Trotzdem füllen** nur, wenn du
  sicher bist.

### Die Füllregeln

Extension und CLI nutzen dieselbe Umsetzung der Zuordnungsregeln
(`pr-match`): Die Public Suffix List mit ihren privaten Einträgen ist
eingebaut, daher gelten `shop.co.uk`, `alice.github.io` und `tail1.ts.net`
jeweils als eigene Website.

- Ein **Treffer** („Hier“), wenn die Seite dasselbe Schema, denselben Port
  (oder beide den Standardport) und denselben Host wie die Adresse im
  Eintrag hat; ein führendes `www.` zählt nicht (Modus `host`, Standard).
  Weitere Modi je Adresse: `domain` (jeder Host derselben Website), `exact`
  (genau dieser Origin), `prefix` (die Seitenadresse beginnt mit der
  gespeicherten), `regex` (die ganze Seitenadresse passt auf den
  gespeicherten Ausdruck) und `never`. IP-Adressen und `localhost` passen nur
  genau.
- **Verwandt** ist ein anderer Host derselben Website mit gleichem Schema
  und Port (zum Beispiel `login.example.com` und `www.example.com`); Füllen
  verlangt eine Bestätigung, die beide Hosts nennt. Eine kleine eingebaute
  Liste gleichwertiger Domains (zum Beispiel `amazon.com` und `amazon.de`,
  `microsoft.com` und `live.com`) gilt ebenfalls als verwandt, nie als
  Treffer.
- Derselbe Host auf **einem anderen Port** und jede **einfache
  `http://`-Seite** für einen `https://`-Eintrag gelten als fremd und
  brauchen deine Bestätigung. Auf einer unverschlüsselten `http://`-Seite
  fragt PassReach immer, auch wenn der Eintrag für sie gespeichert ist.
- Eine Bestätigung gilt nur für die Seite, die sie nennt. Zeigt der Tab
  inzwischen eine andere, geschieht nichts, und das Popup lädt neu.
- Anmeldeformulare im **Shadow DOM** (Web-Komponenten; geschlossene Shadow
  Roots über die Erweiterungs-Schnittstelle des Browsers) und in einem
  sichtbaren **iframe derselben Herkunft** (auch `srcdoc`-Rahmen) werden wie
  jedes andere Formular gefüllt. iframes mit `sandbox` werden nie betreten.
- Ein Anmeldeformular in einem **Rahmen einer anderen Seite** (etwa ein
  Anmelde-Widget von `id.example.net` auf `example.com`) wird nie still
  gefüllt: Das Popup zeigt „Anmeldeformular einer anderen Seite“, nennt
  diesen Host und den des Eintrags und füllt erst, wenn du **In
  id.example.net ausfüllen** wählst. Gehört der Eintrag nicht zu diesem Host,
  warnt es, und der Knopf heißt **Trotzdem füllen**.
  Escape bricht ab.
- **Tastatur:** Alt+Umschalt+L (auf dem Mac Control+Umschalt+L) füllt den
  ersten Treffer der Seite, ohne das Popup zu öffnen; verwandte und fremde
  Einträge brauchen immer das Popup. Die Taste lässt sich in den
  Tastenkürzel-Einstellungen des Browsers ändern. PassReach füllt nie von
  selbst beim Laden einer Seite.
- **Anmeldung in mehreren Schritten** (erst E-Mail, das Passwort auf der
  nächsten Seite oder nach „Weiter“): Nach dem ersten Schritt merkt sich
  PassReach den Eintrag für diesen Tab und diese Seite zwei Minuten lang.
  Drückst du im nächsten Schritt das Füll-Tastenkürzel, wird derselbe
  Eintrag gefüllt, mit der schon gegebenen Bestätigung; gemerkt wird nur der
  Eintrag, nie ein Wert.
- **Ein Formular, das deine Anmeldung woandershin schicken würde, wird nicht
  gefüllt.** Sendet das Login-Formular (sein `action` oder das `formaction`
  eines Absende-Knopfs) an eine andere Website oder an einfaches `http://`,
  füllt PassReach nichts, und das Popup meldet, dass das Ausfüllen abgelehnt
  wurde. Erlaubt ist eine andere `https://`-Adresse derselben Website (etwa
  `accounts.example.com` von `login.example.com` aus). Eine Bestätigung, die
  den Empfänger nennt, kommt später (ADR 0692, ADR 0716). Das gilt auch für
  Einmal-Codes und das Füllen einzelner Felder.
- **Unklare Formulare:** Kann ein Formular eine Anmeldung, aber auch eine
  Registrierung oder ein neues Passwort sein, fragt das Popup „Ist das eine
  Anmeldung?“. Klare Registrierungen bekommen kein gespeichertes Passwort.
  Formulare, die ein Konto löschen, füllt PassReach nur, wenn du vorher in ihr
  Passwortfeld geklickt hast.
- **„Passwort anzeigen“ auf der Seite:** Dein Klick darauf lässt das Formular,
  wie es ist. Zeigt eine Seite das gefüllte Passwort binnen zehn Sekunden von
  selbst an, nimmt PassReach wieder heraus, was es gefüllt hat; was du selbst
  getippt hast, bleibt stehen.

Wurde nichts gefüllt, sagt das Popup „Auf dieser Seite wurde kein
Anmeldefeld gefunden. Nichts wurde ausgefüllt.“ oder „Nicht ausgefüllt: Diese
Seite passt nicht sicher zum Eintrag oder ist unverschlüsselt (http).“

**Einmal-Codes.** Hat der Eintrag einen Einmal-Code, setzt Füllen auf dem
Code-Schritt nach der Anmeldung (der Seite, die die 6 Ziffern verlangt) den
aktuellen Code ins Code-Feld: ein als Einmal-Code markiertes Feld, ein Feld,
das so heißt („Code“, „OTP“, „2FA“, „TAN“), oder eine Reihe einzelner
Ziffernfelder. Eine Seite, die noch ein Passwortfeld zeigt, bekommt keinen
Code. Kopieren geht immer (Alt+C).

**Füllen und für diese Seite merken** (in der Rückfrage zu einer verwandten
Seite): fügt die Adresse der aktuellen Seite (Schema, Host und Port, Abgleich
„Host“) dem Eintrag hinzu und füllt. Danach ist der Eintrag auf dieser Seite
ein Treffer und füllt ohne Rückfrage. Das gibt es nur für verwandte Seiten;
für eine fremde Seite trägst du die Adresse im Editor des Tresors selbst ein.

## Neue Logins speichern

Meldest du dich auf einer Seite mit Benutzername und Passwort an, die
PassReach noch nicht kennt, oder mit einem geänderten Passwort, bekommt die
Schaltfläche in der Symbolleiste ein Abzeichen `+`. Nichts öffnet sich von
selbst und nichts erscheint in der Seite; so erfährt eine Seite nicht, was
dein Tresor enthält. Öffne das Popup, um zu antworten:

- „Speichern?“ mit **Speichern**: ein neues Login für diese Seite. Der Benutzername ist
  vorausgefüllt; du kannst ihn vor dem Speichern korrigieren.
- „Passwort für X aktualisieren?“ mit **Aktualisieren**: derselbe Benutzername mit anderem Passwort zu
  einem Eintrag dieser Seite (auch ein Formular zum Passwortwechsel, erkannt
  am aktuellen Passwort).
- „Dieses Login ist schon gespeichert.“: Die Werte gleichen denen eines Eintrags dieser Seite.
- „Dieses Passwort gehört zu einer anderen Seite.“: Das Passwort steckt schon in
  einem Eintrag für eine andere Adresse. Die geöffnete Seite kann eine
  Nachahmung sein; vergleiche die Adressen, bevor du speicherst.
- **Nicht jetzt** verwirft das Angebot; **Nie für diese Seite** trägt die
  Seite in „Nie zum Speichern fragen auf“ ein.

Die Karte nennt die Website, auf der du das Login eingegeben hast
(„Eingegeben auf“), und nur für sie wird es gespeichert. Antworten kannst du auf
jeder Seite, etwa wenn dich die Anmeldung zu einer anderen Adresse geführt hat.
Warten mehrere Logins, kommt das der offenen Seite zuerst, die anderen folgen
mit je einer eigenen Karte.

Ist der Tresor gesperrt, bittet das Popup zuerst ums Entsperren. Ein Login,
das PassReach gefüllt hat und das du unverändert abschickst, setzt kein
Abzeichen. Ein Angebot wartet höchstens fünf Minuten und verschwindet beim
Sperren; es liegt nur im Arbeitsspeicher. Es warten höchstens 20 Angebote, 5 je
Website; danach verschwindet ein älteres.

Getippte Logins bemerkt PassReach nur, wenn du **Einstellungen → Füllen →
Neue Logins zum Speichern anbieten → Ja** wählst und den Zugriff auf alle
Websites erlaubst. Sonst bemerkt es ein Abschicken nur auf einer Seite, die
es gefüllt hat (das Füllen bringt das Skript mit).

Ein Login gilt als abgeschickt, wenn das Formular gesendet wird, wenn du darin
Enter drückst oder wenn du auf seine Schaltfläche klickst. Das kann auch eine
Schaltfläche sein, die ein Skript bedient, ein Link oder ein einfaches Kästchen
mit „Anmelden“ oder Ähnlichem; ein solcher Klick zählt nur, wenn du das Passwort
selbst getippt oder von PassReach hast erzeugen lassen. Auch ein sichtbar
gemachtes Passwort und ein Formular in einem offenen Shadow Root (einem Teil
der Seite mit eigenem Aufbau) werden gelesen.

Nicht bemerkt werden, speichere diese Logins also von Hand:

- Passwörter, die in ein Kästchen pro Zeichen eingegeben werden,
- Logins in Frames und in geschlossenen Shadow Roots,
- eine Seite, die das Passwortfeld zum Anzeigen gegen ein anderes austauscht,
  wenn das neue Feld nicht sagt, dass es ein Passwort enthält,
- Links und Kästchen als Schaltfläche, die nur ein Symbol oder einen
  ungewöhnlichen Text tragen oder vor dem Passwortfeld stehen,
- eine Seite, die dein Passwort bei der Eingabe verändert, etwa nur die Ziffern
  übrig lässt, und es mit einer Schaltfläche abschickt, die ein Skript bedient.
  Entfernt die Seite nur Leerzeichen am Rand oder kürzt sie das Passwort bei der
  Eingabe auf ihre Höchstlänge, bietet PassReach das gekürzte an.

Bei manchen Registrierungsformularen gilt die E-Mail-Adresse als Benutzername,
obwohl das Formular auch nach einem Benutzernamen fragt; korrigiere ihn auf der
Karte. Fragt eine Website statt nach einem Benutzernamen nach einer Mitgliedsnummer
und du drückst Enter, kann die Nummer fehlen; trage sie auf der Karte nach.

## Passkeys

PassReach hat einen eigenen Passkey-Authenticator (Arbeitspaket C-11). Ein
Passkey wird in einem Login-Eintrag gespeichert (in der Tresor-Ansicht zeigt
der Eintrag ihn mit der Domain der Seite und dem Kontonamen) und wird wie jedes andere Feld verschlüsselt und
abgeglichen; sein privater Schlüssel wird nie angezeigt.

- Verfahren: ES256 und Ed25519 (EdDSA), je nachdem, was die Seite zuerst
  bevorzugt.
- Passkeys sind synchronisierte Passkeys: Der Signaturzähler ist immer 0, und
  die Kennzeichen „gesichert“ sind gesetzt, damit Seiten wissen, dass der
  Passkey nicht an ein Gerät gebunden ist.
- Eine Seite erfährt „Nutzer bestätigt“ nur, wenn du die Anfrage mit deinem
  Master-Passwort bestätigt hast. Ohne das bekommt die Seite nur „Nutzer
  anwesend“; Seiten, die eine Bestätigung verlangen, lehnen das ab. Einträge
  mit „Master-Passwort abfragen“ verlangen es immer. Einträge im Papierkorb
  werden nie verwendet.
- Nur HTTPS-Seiten können einen Passkey benutzen, und nur für ihre eigene
  Domain oder eine übergeordnete Domain.

### Passkeys auf Webseiten

Fragt eine Webseite nach einem Passkey (zum Einrichten oder zum Anmelden),
springt PassReach ein (Arbeitspaket E-09):

1. Schalte es ein unter **Einstellungen → Füllen → Passkeys auf Websites →
   PassReach anbieten**; dabei fragt PassReach nach Zugriff auf alle Websites
   (**Neue Logins zum Speichern anbieten → Ja** erteilt ihn auch, dann ist das
   Passkey-Angebot an, solange du nicht **Passkeys dem Browser überlassen**
   wählst). Ohne die Berechtigung bekommen Webseiten wie bisher den
   Passkey-Dialog des Browsers.
2. Starte auf der Webseite „Passkey erstellen“ oder „Mit Passkey anmelden“.
   Ein kleines PassReach-Fenster öffnet sich und zeigt die Domain der Seite.
3. Wähle:
   - **In PassReach speichern** (Einrichten): PassReach erstellt den Passkey.
     Hast du schon Logins für die Seite, wählst du unter **Ablegen in**, welches
     den Passkey bekommt (das Login mit demselben Kontonamen ist vorgewählt),
     oder **Einem neuen Login**. Ein Login behält je Konto einer Website einen
     Passkey: Hat es schon einen, warnt das Fenster und nennt Login und Konto.
     Ersetzt wird der alte Passkey nur mit **Alten Passkey ersetzen**; **Als
     neues Login speichern** und **Abbrechen** behalten ihn.
   - **Mit PassReach anmelden** (Anmelden): wähle einen der Passkeys, die
     PassReach für die Seite hat.
   - **Browser oder Gerät**: der Dialog des Browsers übernimmt
     (Sicherheitsschlüssel, Handy, Passkeys des Systems).
   - **Abbrechen**: die Webseite erfährt, dass die Anfrage nicht erlaubt war.
   Ist der Tresor gesperrt, bittet das Fenster zuerst ums Entsperren. Verlangt
   die Seite eine Bestätigung des Nutzers, fragt das Fenster nach deinem
   Master-Passwort. Bricht die Website die Anfrage ab (Zeitablauf, oder du
   verlässt ihren Dialog), schließt sich das Fenster von selbst. Meldest du
   dich an und PassReach hat keinen Passkey für die Seite, öffnet sich kein
   Fenster: der Dialog des Browsers erscheint direkt.

Ruft eine Seite ihre Passkey-Abfrage ohne Klick oder Tastendruck auf, bekommt
sie immer den Dialog des Browsers. So erfährt sie nicht, ob dein Tresor einen
Passkey für sie hat.

Regeln der Brücke: nur HTTPS-Seiten und nur der oberste Frame (eine Seite in
einem Frame bekommt den Dialog des Browsers); der Origin kommt immer vom
Browser, nie von der Seite; die angefragte Domain muss die eigene Domain der
Seite oder eine übergeordnete sein und darf keine öffentliche Endung wie
`co.uk` oder `github.io` sein. Noch nicht abgedeckt: Passkey-Vorschläge im
Benutzernamenfeld („Conditional Mediation“; solche Anfragen gehen an den
Browser) und Seiten, die ES256 ablehnen.

## Tastenkürzel

Im Popup:

| Tasten | Aktion |
|---|---|
| ↑ / ↓ | Auswahl bewegen |
| Bild auf / Bild ab | Auswahl um fünf Zeilen bewegen |
| Strg+Pos1 / Strg+Ende | erste / letzte Zeile |
| Eingabe | den ausgewählten Eintrag füllen (oder den ausgewählten Befehl ausführen) |
| Umschalt+Eingabe | Schnellansicht des ausgewählten Eintrags |
| Alt+P | das Passwort kopieren |
| Alt+U | den Benutzernamen kopieren |
| Alt+C | den Code kopieren |
| Alt+G | das Passwort in Großanzeige zeigen |
| Alt+O | den ausgewählten Eintrag im Tresor öffnen |
| Alt+E | den ausgewählten Eintrag im Tresor bearbeiten |
| Esc | zurück; in der Liste: die Suche leeren; bei leerer Suche: das Popup schließen |

Befehle im ganzen Browser:

| Befehl | Standardtaste |
|---|---|
| Popup öffnen | Strg+Umschalt+L, unter macOS ⌘⇧L |
| „Fill the login for this page“ (füllt den ersten Treffer der aktuellen Seite, nur https) | Alt+Umschalt+L, unter macOS Control+Umschalt+L |
| „Fill the username into the focused field“ | keine; leg selbst eine fest |
| „Fill the password into the focused field“ | keine; leg selbst eine fest |
| „Fill the one-time code into the focused field“ | keine; leg selbst eine fest |
| „Generate a password into the focused field“ | keine; leg selbst eine fest |

Die letzten vier tun dasselbe wie die Einträge im Kontextmenü (siehe
[Kontextmenü und Adressleiste](#kontextmenü-und-adressleiste)).

Ändern oder festlegen kannst du sie in Chrome unter
`chrome://extensions/shortcuts`, in Firefox unter `about:addons` →
Zahnradmenü → **Tastenkombinationen für Erweiterungen verwalten** (Manage
Extension Shortcuts).

## Kontextmenü und Adressleiste

Ein Rechtsklick in ein Feld einer Webseite zeigt die Einträge von
**PassReach**:

- **Anmeldung ausfüllen**: füllt Benutzername und Passwort des ersten
  Treffers der Seite, wie Alt+Umschalt+L.
- **Benutzername ausfüllen**, **Passwort ausfüllen**, **Einmal-Code
  ausfüllen**: setzt nur diesen Wert des ersten Treffers in das Feld, in das
  du geklickt hast. Ein Passwort kommt nur in ein Passwortfeld, nie in ein
  Feld, das seinen Text zeigt; schreibgeschützte und gesperrte Felder bleiben
  unberührt.
- **Passwort erzeugen und einsetzen**: erzeugt ein neues Passwort
  (20 Zeichen, Buchstaben, Ziffern und Sonderzeichen) und setzt es in das
  Passwortfeld und in ein leeres Feld „Passwort wiederholen“ desselben
  Formulars. Gespeichert ist es damit noch nicht: Sendest du das Formular
  ab, übernimmt das Speicherangebot (Plakette **+** am Knopf) es in deinen
  Tresor.

Es gelten dieselben Regeln wie beim Füll-Tastenkürzel: nur https-Seiten,
der Tresor muss entsperrt sein, und nur ein Treffer wird verwendet.
Verwandte und fremde Einträge sowie alles in einem Frame der Seite brauchen
das Popup. Ist der Tresor gesperrt oder hat die Seite keinen Treffer,
schreibt PassReach nichts und öffnet, wo der Browser es erlaubt, das Popup,
damit du entsperren oder wählen kannst.

In der **Adressleiste** tippst du `pr`, ein Leerzeichen und ein paar
Buchstaben aus dem Namen oder der Seite eines Eintrags: bis zu fünf
passende Einträge erscheinen (nur bei entsperrtem Tresor; nur Namen und
Seiten, nie ein Geheimnis). Wählst du einen, öffnet er sich in der
Tresor-Ansicht; Eingabe ohne Auswahl öffnet die Liste der Einträge.

## Die Tresor-Ansicht

Du öffnest sie im Popup-Menü (**Tresor öffnen**) oder auf der
Einrichtungsseite (**Tresor öffnen**). Sie läuft auch in der Seitenleiste von
Chromium bzw. Firefox. In Firefox öffnest du die Seitenleiste auch über
**Ansicht > Sidebar > PassReach**; ein Tastenkürzel dafür legst du unter
`about:addons` > Zahnrad-Menü > **Tastenkombinationen für Erweiterungen
verwalten** fest („Open the PassReach sidebar“). Das Symbol der Seitenleiste
zeigt wie der Knopf in der Symbolleiste, ob der Tresor gesperrt ist.

- **Ansichten** links: Alle, Favoriten, Codes, Passkeys, Karten, Notizen,
  Archiv, Papierkorb, danach deine meistbenutzten Tags (**Alle Tags** zeigt
  den Rest). Jede leere Ansicht sagt, was dort hingehört.
- **Neu** (über der Liste) legt einen Eintrag beliebiger Art an.
- **Sortieren nach**: Name, Zuletzt benutzt, Zuletzt geändert.
- Wähle einen Eintrag aus, um ihn zu sehen: Name und Host, seine Tags,
  **Bearbeiten**, **Zu den Favoriten**, **Archivieren**, **Duplizieren**,
  **Adressen** und **Zugang** mit Benutzername und Passwort (**Kopieren**,
  **Zeigen**, **Großanzeige**). Ein Eintrag mit Code zeigt den aktuellen
  Code mit der Restzeit; nach Ablauf erscheint der nächste. **Frühere
  Passwörter** listet die Passwörter, die der Eintrag vorher hatte, jedes
  verborgen, bis du **Zeigen** oder **Kopieren** wählst.
- Jede Web-Adresse eines Eintrags hat **Öffnen** (neuer Tab).
- **Archivieren** räumt einen Eintrag beiseite: Er bleibt auffindbar und in
  der Ansicht **Archiv**, wird aber nie zum Ausfüllen angeboten. **Aus dem
  Archiv holen** holt ihn zurück. **Duplizieren** legt eine Kopie mit
  „(copy)“ im Namen an und öffnet sie.
- **Tags**: Im Bearbeiten-Formular trennst du Tags mit Kommas. Ein
  Schrägstrich bildet Ordner: `arbeit/kunden` ist der Tag `kunden` im Ordner
  `arbeit`. `#arbeit` in der Suchzeile listet den Ordner mit allen
  Unter-Tags.
- **Auswählen** (über der Liste) startet die Sammelauswahl: Klicke Einträge
  an oder wähle **Alle auswählen**. Dann **Archivieren** (in der Ansicht
  Archiv **Aus dem Archiv holen**), **Tag hinzufügen**, **Tag entfernen**
  (ein Ordner nimmt seine Unter-Tags mit) oder **In den Papierkorb**; in der
  Ansicht Papierkorb **Wiederherstellen**. **Fertig** oder `Esc` beendet die
  Auswahl.
- **Papierkorb leeren** (in der Ansicht Papierkorb) löscht nach einer
  Rückfrage alle Einträge im Papierkorb endgültig auf allen Geräten.
- **Neues Login** (über **Login anlegen** im Popup, `+` oder `> neu login`):
  Name, Adressen (**Adresse hinzufügen**), Felder (Benutzername, Passwort,
  **Feld hinzufügen** der Art Text, Geheim, Adresse, E-Mail oder Einmal-Code),
  Notizen, **Speichern** oder **Abbrechen**.
- Ein neuer Eintrag beginnt mit **Art**: Login, Karte, Notiz, Identität,
  Bankkonto, Ausweis, API-Zugang, SSH-Schlüssel, WLAN, Softwarelizenz oder
  Eigene Vorlage. Das Formular zeigt dann die Felder dieser Art (Adressen nur
  bei Arten, die welche haben; verborgene wie Kartennummer oder PIN bleiben
  verborgen). Jedes Formular hat außerdem **Tags** und den Schalter **Vor dem
  Zeigen oder Ausfüllen nachfragen, ob ich es bin**. Ein solcher Eintrag fragt
  nach dem Master-Passwort, bevor er einen geheimen Wert, einen Code oder einen
  Anhang hergibt, und auch, wenn du den Schalter wieder ausschaltest. Die
  Bestätigung gilt fünf Minuten oder bis zum Sperren.
- **Bearbeiten** öffnet dasselbe Formular für einen vorhandenen Eintrag.
  Jede Adresse hat eine Wahl **Abgleich**: Gleicher Host (Standard), Gleiche
  Domain, Genaue Adresse, Beginnt mit, Muster, Nie ausfüllen. Ein
  Passwortfeld hat **Generieren** (der Generator oben, mit **Übernehmen**). Verborgene Felder
  bleiben unverändert, wenn du sie leer lässt. Der **Verlauf** des Eintrags
  listet frühere Fassungen mit Datum, Gerät und was sich geändert hat (nie
  Werte); das Gerät behält die letzten 10. **Wiederherstellen** holt eine
  zurück: der alte Inhalt wird eine neue Fassung, Anhänge, Passkeys und
  Papierkorb- oder Archivzustand bleiben, und ein ersetztes Passwort kommt in
  den Passwortverlauf.
- **In den Papierkorb** (nach einer Rückfrage) legt den Eintrag in den
  **Papierkorb**. Dort hat er **Wiederherstellen** und **Endgültig löschen**;
  Letzteres fragt vorher und lässt sich auf keinem Gerät rückgängig machen.

**Anhänge** in der Eintragsansicht: **Datei anhängen** verschlüsselt eine
Datei (in der Erweiterung bis 40 MiB; für bis zu 100 MiB `passreach attach
add`) und lädt sie hoch; jeder Anhang zeigt Namen und Größe mit
**Herunterladen** (entschlüsselt in deinen Download-Ordner) und **Entfernen**.
Anhängen braucht den Server; ein beschädigter Download wird abgelehnt.

Weitere Seiten der Tresor-Ansicht, erreichbar über ihr **Menü**:

| Seite | In der Alpha |
|---|---|
| **Einstellungen** | siehe unten |
| **Generator** | der Generator (Passwort, Passphrase, Benutzername) mit der Liste der in dieser Sitzung erzeugten Werte; siehe „Das Popup“. |
| **Geräte** | listet die Geräte des Kontos (Name und Plattform; „Dieses Gerät“ markiert das aktuelle). **Gerät hinzufügen** koppelt ein neues, **Gerät umbenennen** gibt diesem Gerät auf allen deinen Geräten einen neuen Namen, **Gerät widerrufen** entfernt eines und zeigt vor jeder Änderung, welche Geräte bleiben; siehe [Kapitel 7](07-sync-and-devices.md#deine-geräteliste). |
| **Zustand** | der Bericht zur Passwort-Gesundheit, siehe unten. |
| **Verbindung prüfen** (Diagnose) | prüft den Server des Kontos Schritt für Schritt: erreichbar, sichere Verbindung, Server-Identität gegen den festgehaltenen Fingerabdruck, Anmeldung und die lokale Tresorkopie, jeweils mit Haken oder dem, was zu tun ist. Die ausführliche Diagnose ist `passreach doctor` im Terminal. |

### Zustand

**Menü → Zustand** prüft die Logins deines Tresors auf diesem Gerät. Nichts
wird gesendet: Es gibt keine Online-Abfrage, und die Liste der Seiten, die
Einmalcodes anbieten, ist in PassReach eingebaut. Die Seite zeigt eine
Punktzahl von 0 bis 100 (der Anteil der Logins ohne schwaches,
wiederverwendetes oder altes Passwort) und eine Karte je Befund:

| Karte | Welche Logins |
|---|---|
| **Schwach** | das Passwort ist leicht zu erraten: ein häufiges Passwort oder Wort, eine Tastaturreihe, eine Folge oder zu kurz für seine Zeichen (geschätzt unter 50 Bit) |
| **Wiederverwendet** | dasselbe Passwort nutzen mehrere Logins |
| **Alt** | das Passwort wurde seit über einem Jahr nicht geändert |
| **Ohne zweiten Faktor** | der Login hat eine Adresse, aber weder Einmalcode noch Passkey |
| **Codes möglich** | davon die, deren Seite bekanntermaßen Einmalcodes anbietet |
| **Ohne Adresse** | der Login hat keine Adresse, das Ausfüllen kann ihn nicht anbieten |

Jede Karte listet bis zu fünf Logins (ein Klick öffnet den Eintrag) und
einen Knopf für den nächsten sinnvollen Schritt, der den ersten Login im
Editor öffnet: Passwort ändern (mit dem Generator), Code einrichten oder
Adresse ergänzen. **Erneut prüfen** berechnet den Bericht nach deinen
Änderungen neu. Denselben Bericht zeigt im Terminal `passreach health`.

### Änderungen speichern

Einträge, die du in der Erweiterung anlegst oder bearbeitest, werden zuerst
verschlüsselt im Browser gespeichert und gehen dann sofort von selbst an den
Server. Ist er nicht erreichbar, zeigt der Statusfaden „offline“ mit der Zahl
der wartenden Änderungen, und die Erweiterung versucht es erneut, erst nach
einer Sekunde, dann in größeren Abständen bis zu einer Minute.

Mit dem Knopf **Jetzt synchronisieren** (die zwei Pfeile neben dem Status
unten im Popup und im Tresor) oder mit `> sync` im Popup gleichst du sofort
ab.

## Einstellungen

Du öffnest sie im Popup-Menü oder im Menü des Tresors (**Einstellungen**). In
der Alpha bleiben die Einstellungen auf diesem Gerät über Neustarts erhalten,
mit zwei Ausnahmen: **Nie zum Speichern fragen auf** und **Gleichwertige
Domains** nennen Websites und liegen nur im Arbeitsspeicher der Erweiterung,
bis sie verschlüsselt gespeichert werden können.

| Einstellung | Auswahl | In der Alpha |
|---|---|---|
| **Wiederherstellungs-Code** (Sicherheit) | **Wiederherstellungs-Code erstellen** / **… ersetzen**, **… entfernen** | Zeigt, ob ein Code eingerichtet ist. Jede Aktion fragt nach dem Master-Passwort; ein neuer Code (`RC-` und 13 Gruppen zu 4) wird nur einmal angezeigt, schreib ihn auf. Ersetzen macht den alten Code ungültig. |
| **Master-Passwort** (Sicherheit) | **Master-Passwort ändern** | Fragt nach dem aktuellen Master-Passwort und zweimal nach dem neuen (mindestens 8 Zeichen). Andere Geräte entsperren nach ihrer nächsten Synchronisierung mit dem neuen; Notfallkit und Wiederherstellungs-Code bleiben gültig. Du wirst gefragt, ob jemand anders das alte kennen könnte: Mit **Ja, oder ich weiß es nicht** folgt direkt die [Erneuerung der Schlüssel](07-sync-and-devices.md#jemand-kennt-das-alte-master-passwort). Kommt keine Antwort vom Server, kann die Änderung trotzdem gelten: Versuche beim Entsperren zuerst das neue, dann das alte. |
| **Notfallkit** (Sicherheit) | **Notfallkit anzeigen**, dann **Notfallkit drucken**, **Notfallkit als Datei speichern**, **Ausblenden** | Fragt nach dem Master-Passwort und zeigt das Kit. Drucken öffnet ein Blatt mit allen Teilen des Kits und den Druckdialog des Browsers (der auch „Als PDF speichern“ anbietet); Speichern lädt eine Textdatei herunter. Lösche gespeicherte Dateien nach dem Drucken: Sie enthalten deinen Account Secret Key. Dieselben beiden Knöpfe gibt es beim Anlegen eines Kontos. |
| **Schlüsselrotation** (Sicherheit) | **Schlüssel rotieren**, dann **Notfallkit drucken**, **Notfallkit als Datei speichern**, **Neues Kit gedruckt oder gespeichert** | Fragt nach dem Master-Passwort, ersetzt die Kontoschlüssel und verschlüsselt jeden Eintrag neu, dann zeigt sie das neue Notfallkit. Vernichte das alte Kit, sobald eine neue Sicherung des Servers außerhalb des Servers liegt; ältere Sicherungen öffnen sich nur damit. Die Rotation bleibt offen, bis du das neue Kit bestätigst; bis dahin zeigt jede Tresorseite eine Erinnerung, die hierher führt. Siehe [Kapitel 7](07-sync-and-devices.md#schlüsselrotation). |
| **Sicherheitsprotokoll** (Sicherheit) | **N weitere Ereignisse zeigen** | Die Sicherheitsereignisse des Kontos, neueste zuerst, mit Zeit und Gerätename: Geräte hinzugefügt und widerrufen, Master-Passwort geändert, Wiederherstellungs-Code erstellt, benutzt oder entfernt, Schlüssel erneuert (aus der geprüften Kontokette, auf jedem Gerät gleich) und auf diesem Gerät: Notfallkit angezeigt, geheime Werte angezeigt, Anhänge geöffnet, fehlerhafte Kontodaten gefunden (mit dem Gerät, das sie geschrieben hat). Zuerst erscheinen die neuesten 50. |
| **Sperren nach Inaktivität** | 1, 5, 15, 30, 60 Minuten (Standard 15) | Gilt sofort. Aktivität sind Tasten, Klicks und Scrollen in den eigenen Seiten von PassReach, seine Tastenkürzel und sein Kontextmenü; eine nur offene Seite zählt nicht. Der Tresor sperrt auch, nachdem der Rechner geschlafen hat. Sperrt das Betriebssystem den Bildschirm, sperrt sich der Tresor sofort mit. |
| **Wenn die Zeit um ist** | „Sperren, schnelles Entsperren bleibt möglich“ / „Sperren, danach entsperrt nur das Master-Passwort“ | Schnelles Entsperren gibt es noch nicht; der Tresor sperrt einfach. |
| **Zwischenablage leeren nach** | 10, 30, 60, 120 Sekunden | Gilt für jedes Kopieren in Popup und Tresor. |
| **Neue Logins zum Speichern anbieten** | „Ja: Anmeldungen auf allen Websites bemerken“ / „Nur nach einem Ausfüllen durch PassReach“ | „Ja“ erfragt den Zugriff auf alle Websites und achtet dann auf jeder Seite auf abgeschickte Logins. |
| **Nie zum Speichern fragen auf** | Liste von Websites | Wird von **Nie für diese Seite** in einem Speicherangebot gefüllt. Geht beim Neustart des Browsers verloren. |
| **Gleichwertige Domains** | Gruppen von Domains | Deine eigenen Gruppen nutzen die Füllregeln noch nicht; die eingebaute Liste schon. Geht beim Neustart des Browsers verloren. |
| **Thema** | Wie das System, Nacht, Papier | Bleibt über Neustarts erhalten. |
| **Sprache** | Wie im Browser, Deutsch, English | Bleibt über Neustarts erhalten; die Seite lädt neu und zeigt die neue Sprache. Offene Popups übernehmen sie beim nächsten Öffnen. |
| **Konto-ID**, **ID dieses Geräts** | angezeigt, mit Kopieren | Hilfreich für Support und für die CLI (`passreach status` zeigt dieselben IDs). |
| **Server-Adressen** | die Adresse des Servers, mit **Speichern** | Speichert die Adresse, mit der das Anmeldeformular startet. |
| **Fingerabdruck des Servers** | wird angezeigt | Der Fingerabdruck, den sich dieses Konto gemerkt hat. |
| **Daten** | Import und Export | **Importieren**: Bitwarden (JSON, auch passwortgeschützt), CSV (Bitwarden, Chrome/Edge, Firefox) oder PassReach (verschlüsselter Export `.prx`) wählen, Datei auswählen, das Exportpasswort der Datei angeben, falls sie eins hat, dann **Importieren**. Der Bericht zeigt, wie viele Einträge angelegt wurden und wie viele schon im Tresor waren (sie werden nicht noch einmal importiert), und listet, was nicht übernommen oder geändert wurde (nur Titel und Namen, nie ein Geheimnis; diese Zeilen sind vorerst englisch). Ein falsches Passwort oder eine veränderte Datei legt nichts an. **Verschlüsselt exportieren**: dein Master-Passwort und zweimal ein Exportpasswort eingeben (mindestens 8 Zeichen); die Erweiterung speichert eine Datei `passreach-export-<Datum>.prx` mit allen Einträgen samt Passwortverlauf, Passkeys und Papierkorb und nennt, was nicht darin ist, etwa die Inhalte von Anhängen. Sie liest die Datei wieder ein, ebenso `passreach import --passreach <Datei>`. Dateien über 32 MB, KeePass-XML und die freie CSV-Spaltenzuordnung gibt es vorerst nur in der CLI. |

## Was die Statuswörter bedeuten

Der Statusfaden unten im Popup und in der Tresor-Ansicht:

| Status | Bedeutung | Was tun |
|---|---|---|
| **verbunden** | der Server antwortet, und seine Identität ist die gemerkte | nichts |
| **N ausstehend** | N Änderungen auf diesem Gerät sind noch nicht beim Server | sie gehen von selbst hinaus; bleibt die Zahl stehen, **Jetzt synchronisieren** drücken |
| **offline — N Änderungen warten auf den Server** | der Server ist nicht erreichbar, N Änderungen sind auf diesem Gerät gespeichert | den Server starten; sie gehen von selbst hinaus, sobald er wieder da ist |
| **N Konflikte zu prüfen** | ein Eintrag wurde auf zwei Geräten zugleich geändert | den über der Liste genannten Eintrag öffnen und **Jetzigen Wert behalten** oder **Anderen Wert nehmen** wählen |
| **Server bittet um eine Pause — Änderungen werden nachgereicht** / **— N Änderungen warten** | der Server ist da, hat aber in kurzer Zeit zu viele Anfragen bekommen, zum Beispiel weil du oft hintereinander entsperrt hast | nichts; PassReach versucht es von selbst wieder, meist klappt es nach einer oder wenigen Minuten; was du änderst, wartet auf diesem Gerät |
| **offline — Änderungen werden nachgereicht** | der Server ist nicht erreichbar | den Server starten; ausstehende Änderungen bleiben gespeichert und gehen von selbst hinaus, sobald er wieder da ist. Ein neu gestarteter Browser zeigt das Konto gesperrt und entsperrt offline aus den gespeicherten Daten |
| **Server wiederhergestellt, wartet auf deine Bestätigung** | der Server wurde aus einer Sicherung wiederhergestellt und nimmt Änderungen erst an, wenn du bestätigt hast, dass kein Gerät fehlt; was du änderst, wartet auf diesem Gerät | PassReach auf jedem deiner Geräte einmal entsperren, dann auf einem davon unter **Verbindung prüfen** bestätigen |
| **Sendet dem wiederhergestellten Server, was ihm fehlt** | dem wiederhergestellten Server fehlen Daten, die dieses Gerät hat; sie werden erneut gesendet | nichts |
| **Server nicht vertrauenswürdig** / „Server-Antworten werden abgelehnt“ | Daten vom Server haben eine Prüfung nicht bestanden; PassReach übernimmt nichts davon | siehe [Kapitel 9](09-troubleshooting.md#vertrauenszustände-des-servers); nichts ändern, der Person Bescheid sagen, die den Server betreibt |
| **aus dem Konto entfernt** | ein anderes Gerät hat dieses entfernt; es bleibt lesbar und synchronisiert nicht mehr | exportieren, das Gerät neu hinzufügen, importieren |
| **neue Schlüssel fehlen** | die Schlüssel des Kontos wurden gewechselt, und dieses Gerät hat die neuen nicht | exportieren, mit dem neuesten Notfallkit neu anmelden, importieren |
| **gesperrt** | der Tresor ist gesperrt | im Popup entsperren |
| **noch kein Konto auf diesem Gerät** | die Erweiterung ist nicht eingerichtet | auf der Einrichtungsseite anmelden |

Während der Einrichtung kann der Statusfaden „gesperrt“ sagen, obwohl der
Tresor entsperrt ist; das ist ein kosmetischer Fehler der Alpha.

## Berechtigungen, die die Erweiterung verlangt

| Berechtigung | Wozu |
|---|---|
| `storage` | Thema, Sprache, Server-Adresse und der **Account Secret Key** dieses Kontos (nicht verschlüsselt; der Tresor selbst liegt verschlüsselt in der Datenbank der Erweiterung) |
| `contextMenus` | die Einträge im Kontextmenü |
| `activeTab`, `scripting` | um den aktuellen Tab zu füllen, nachdem du auf die Schaltfläche geklickt oder das Kürzel benutzt hast; das Füll-Skript wird nur dann eingefügt, nie in alle Seiten |
| `idle` | um zu bemerken, wenn das Betriebssystem den Bildschirm sperrt, damit der Tresor mitsperrt; sonst wird nichts gelesen |
| `sidePanel` (Chromium) | die Seitenleiste |
| `clipboardWrite` | um einen kopierten Wert nach der eingestellten Zeit aus der Zwischenablage zu löschen, auch bei geschlossenem Popup |
| `offscreen` (Chromium) | das verborgene Dokument der Erweiterung, das die Zeit für die Zwischenablage hält (es schließt sich nach dem Leeren selbst) |
| optionaler Zugriff auf Hosts (`https://*/*`, `http://*/*`) | wird beim Anmelden, Koppeln, Anlegen eines Kontos und Wiederherstellen erfragt, nur für die Adresse deines Servers (fehlt er später, bietet **Verbindung prüfen** **Zugriff erlauben** an); für alle Websites nur, wenn du „Neue Logins zum Speichern anbieten“ einschaltest |
| `http://127.0.0.1/*` und `https://*/*` bei der Installation | nur in Builds mit `PR_DEV_HOSTS=1` |

Die Erweiterung meldet keine Content-Skripte für alle Seiten an und keine
Ressourcen, die Webseiten laden können. Mit „Neue Logins zum Speichern
anbieten“ registriert sie ihr Erfassungs-Skript zur Laufzeit für alle Seiten;
es meldet nur ein abgeschicktes Login an die Erweiterung und fügt der Seite
nichts hinzu.

Die Schlüssel, die deinen Tresor öffnen, gibt es nur im Arbeitsspeicher ihres
Hintergrunds, solange der Tresor entsperrt ist. Auf der Platte liegen der
verschlüsselte Tresor, die Schlüssel dieses Geräts (versiegelt; zum Öffnen
braucht es Master-Passwort und Account Secret Key) und der Account Secret Key
selbst im Klartext.
