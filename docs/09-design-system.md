# 09 — Design-System „Messing & Tinte“

Verbindliche Gestaltungsvorgabe für alle Oberflächen: Extension, CLI, Terminal-Oberfläche des Admin-Werkzeugs, Notfallkit, Dokumentationsseite und später Android. Maschinenlesbare Quelle wird `design/tokens.json` (Arbeitspaket D-01); dieses Dokument ist ihre Spezifikation.

---

## 1. Leitidee

Ein Passwortmanager, den man selbst zu Hause betreibt, ist kein Firmen-Dashboard. Er ist ein **Schlüsselbrett im eigenen Haus**: warm, handwerklich, ruhig, mit Dingen aus Messing, Papier und Tinte. Daraus folgen drei Gestaltungsentscheidungen, die PassReach von allen Blau-mit-Schild-Passwortmanagern unterscheiden:

1. **Siegel statt Favicons.** Jede Website und jeder Eintrag bekommt ein berechnetes Zeichen auf einem kleinen Gitter. Das löst ein echtes Problem (wir laden nie Icons von Dritten) und gibt jedem Eintrag ein Gesicht, an dem man ihn in einer Liste sofort wiederfindet. Das Gitter ist zugleich eine stille Anspielung auf die Gitter-Kryptografie darunter. Siegel sind **Wiedererkennung, kein Echtheitsbeweis**: Ein Angreifer kann eine Domain mit gleichem Siegel suchen. Sicherheitsaussagen trägt immer der ausgeschriebene Hostname.
2. **Eine Zeile statt vier Reiter.** Die Oberfläche ist um eine einzige Eingabezeile gebaut („Reichweite“), die sucht, filtert und Befehle ausführt. Keine Reiterleiste Tresor/Generator/Send/Einstellungen.
3. **Das Heimsiegel.** Jeder Entsperr-Dialog zeigt ein persönliches Muster, das es nur auf diesem Gerät gibt. Es macht das Entsperren zu etwas Eigenem und ist ein beiläufiges Vertrautheitsmerkmal. Es ist **kein** Sicherheitsversprechen (Menschen bemerken fehlende Merkmale schlecht, und das Muster ist auf Bildschirmfotos sichtbar); der Schutz gegen nachgeahmte Dialoge liegt darin, dass Entsperren nur in der Oberfläche der Extension stattfindet, nie in einer Webseite.

Gestaltungsgrundsätze: Ruhe vor Dichte · Tastatur zuerst, Maus gleichwertig · Zustand immer sichtbar (gesperrt, verbunden, ausstehend) · Geheimnisse sind verdeckt, bis man sie will · jede Warnung nennt, was zu tun ist.

**Ausdrücklich nicht:** kein Blau als Primärfarbe, kein Schild-Logo, keine untere Reiterleiste, keine grauen Standardlisten mit Favicon-Kacheln, keine Material- oder Bootstrap-Standardoptik, keine Schlagschatten-Karten auf weißem Grund, keine Emojis als Icons.

## 2. Farben

Zwei gleichwertige Themen. Standard folgt dem System. Alle Text-Paare sind auf WCAG-AA geprüft (Kontrastwert in Klammern).

### 2.1 Thema „Nacht“ (dunkel)
| Token | Wert | Verwendung |
|---|---|---|
| `bg.canvas` | `#12100E` | Grundfläche (warmes Fast-Schwarz, nie reines Schwarz) |
| `bg.surface` | `#1B1815` | Karten, Popup-Körper |
| `bg.raised` | `#26221D` | Hover, ausgewählte Zeile, Eingabefelder |
| `line.soft` | `#3A342C` | Trennlinien (dekorativ) |
| `line.control` | `#7A6F60` | Ränder von Bedienelementen (≥ 3:1) |
| `text.primary` | `#F4EDE1` | Haupttext (16,3 auf canvas) |
| `text.secondary` | `#B9AE9D` | Nebentext (8,1) |
| `text.muted` | `#9A8F80` | Hinweise, Platzhalter (5,6) |
| `brass` | `#F2B03D` | **Primärfarbe**: Hauptaktion, Fokus, aktive Zustände, Ziffern in Passwörtern (10,0) |
| `brass.on` | `#1A1206` | Text auf Messingflächen (9,8) |
| `patina` | `#5FD4B3` | Verbindung/Sync in Ordnung, Erfolg, Sonderzeichen in Passwörtern (9,7) |
| `vermilion` | `#FF6B57` | Gefahr, Fehler, „Server nicht vertrauenswürdig“ (6,3) |
| `dusk` | `#9DBBFF` | Links, Information (9,3) |

### 2.2 Thema „Papier“ (hell)
| Token | Wert | Verwendung |
|---|---|---|
| `bg.canvas` | `#F7F2E8` | Grundfläche (warmes Papier, nie reines Weiß) |
| `bg.surface` | `#FFFDF8` | Karten |
| `bg.raised` | `#EFE8DA` | Hover, Auswahl, Eingabefelder |
| `line.soft` | `#D9CFBD` | Trennlinien |
| `line.control` | `#8F8472` | Ränder von Bedienelementen (3,6) |
| `text.primary` | `#1D1915` | (15,7) |
| `text.secondary` | `#5A5147` | (7,0) |
| `text.muted` | `#6E6458` | (5,2) |
| `brass` (Fläche) | `#F2B03D` mit `brass.on #1A1206` | Hauptaktion als gefüllte Fläche |
| `brass.ink` | `#8A5000` | Messing als Textfarbe, Ziffern in Passwörtern (5,8) |
| `patina` | `#0A6B57` | (5,8) |
| `vermilion` | `#B42A18` | (5,7) |
| `dusk` | `#2F4FB8` | (6,4) |

Regeln:
- Messing ist kostbar: höchstens **eine** gefüllte Messingfläche pro Ansicht (die Hauptaktion). Sonst nur als Linie, Fokusring oder Ziffernfarbe.
- Zustände nie nur über Farbe: immer zusätzlich Symbol oder Text.
- Keine Farbverläufe außer im Heimsiegel und auf dem Sperrbildschirm (§6.1).

### 2.3 Siegelfarben (12 Kacheltöne, in beiden Themen gleich)
`#E07A5F` `#D9A441` `#8FB339` `#3FA796` `#3D8BD9` `#6C6AE0` `#A45DD6` `#D65D9E` `#B5654A` `#5E8C61` `#4C7A9E` `#8A7F6E`
Strichfarbe auf der Kachel: `#15110D`, nur bei `#4C7A9E` `#FFF9EE` (jeweils ≥ 4,2:1; Siegel sind Grafik, Mindestwert 3:1).

## 3. Schrift

Alle Schriften werden mitgeliefert (OFL-Lizenz, als Teilmengen), nie von einem Netzwerk geladen. D-01 prüft vor dem Erzeugen der Teilmengen, ob eine Schrift einen reservierten Namen führt; wenn ja, wird die Teilmenge unter eigenem Namen eingebunden.

| Rolle | Schrift | Einsatz |
|---|---|---|
| Oberfläche | **Atkinson Hyperlegible Next** | gesamter UI-Text; gewählt, weil sie ähnliche Zeichen maximal unterscheidbar macht |
| Geheimnisse und Codes | **Atkinson Hyperlegible Mono** | Passwörter, TOTP, Schlüssel, Fingerprints, Pairing-Codes; `0/O`, `1/l/I` eindeutig |
| Auftritt | **Fraunces** (variabel, optische Größe an, „Soft“ 50, Gewicht 500) | nur: Wortmarke, Sperrbildschirm-Begrüßung, Überschriften im Notfallkit und in der Dokumentation, große Zahlen im Zustandsbericht |

Größenleiter (px): 12 · 13 · 14 (Standard im Popup) · 16 (Standard in Seitenleiste/Tab) · 20 · 28 · 40. Zeilenhöhe 1,45 für Text, 1,2 für Überschriften. Ziffern tabellarisch (`font-variant-numeric: tabular-nums`) in Codes und Tabellen.

**Passwortdarstellung:** Buchstaben `text.primary`, Ziffern `brass` (hell: `brass.ink`), Sonderzeichen `patina`. In der **Großanzeige** (`Alt+G` oder Symbol) steht jedes Zeichen in einer eigenen Zelle mit kleiner Positionsnummer darunter, in Vierergruppen; gedacht zum Abtippen und Vorlesen.

## 4. Form, Raum, Bewegung

- **Raster:** 4-px-Grundmaß; Abstände 4 · 8 · 12 · 16 · 24 · 32.
- **Radien:** Siegel-Kachel 28 % der Kantenlänge (Squircle-Anmutung) · Karten 14 · Eingaben und Schaltflächen 10 · Chips voll gerundet.
- **Tiefe:** keine Schlagschatten. Ebenen entstehen durch Flächenton (`canvas` → `surface` → `raised`) und 1-px-Linien. Einzige Ausnahme: schwebende Menüs mit `0 8px 24px rgba(0,0,0,.35)`.
- **Fokus:** 2 px Messing-Ring mit 2 px Abstand, immer sichtbar, auch bei Mausbedienung in Listen (ausgewählte Zeile hat links einen 3-px-Messingstrich).
- **Symbole:** Phosphor Icons (MIT), Stil „regular“ in 20 px, wie geliefert; eingebettet als SVG-Sprite, nur die verwendeten.
- **Bewegung:** 120 ms für Zustandswechsel, 200 ms für Ebenenwechsel, Kurve `cubic-bezier(.2,.8,.2,1)`. Zwei Signaturbewegungen:
  - *Entfalten:* Beim Entsperren zeichnen sich die Striche des Heimsiegels in 320 ms nach und die Liste erscheint darunter; beim Sperren falten sie sich zusammen.
    Abweichung: Beim Sperren falten sich die Striche nicht zusammen (ADR 0445).
  - *Docht:* TOTP-Restzeit als 2 px hohe Messinglinie unter dem Code, die gleichmäßig kürzer wird und in den letzten 5 Sekunden zu `vermilion` wechselt; beim Wechsel blättert der Code zeichenweise um.
  Bei `prefers-reduced-motion` entfallen alle Bewegungen; der Docht wird zur Zahl.
- Kein Ton.

## 5. Siegel (berechnete Zeichen)

Implementiert im Rust-Kern als Crate `pr-sigil`, damit alle Clients identische Zeichen zeigen. Ausgabe: abstrakte Beschreibung (Kachelfarbe, Linien, Punkte) und fertiges SVG.

**Eingabe:** `kind ‖ key`. Für Websites ist `key` der registrierbare Domainname in A-Label-Form (z. B. `example.com`), für Apps der Paketname, für Einträge ohne Adresse die `item_id`. `digest = SHA-512("passreach/v1/sigil" ‖ 0x00 ‖ kind ‖ 0x00 ‖ key)`.

**Aufbau:** quadratische Kachel, darin ein 3×3-Punktgitter (Randabstand 22 %).
1. Kachelfarbe = `digest[0] mod 12` aus §2.3.
2. Senkrechte Spiegelachse durch die mittlere Spalte. Unabhängige Kanten: 3 waagerechte (linke Hälfte, je Zeile; die rechte Hälfte spiegelt), 2 senkrechte links (rechts gespiegelt), 2 senkrechte in der Mitte → 7 Bits aus `digest[1]`.
3. Diagonalen in den zwei linken Zellen (rechts gespiegelt): je `digest[2]`-Zweibitwert → keine, `/`, `\`, Viertelkreis.
4. Punktstil aus `digest[3] mod 3`: keine Punkte · gefüllte Punkte an Linienenden · Ring um den Mittelpunkt.
5. Sind weniger als 3 Kanten gesetzt, wird mit angehängtem Zähler neu gehasht.
6. Strich: 9 % der Kantenlänge, runde Enden und Ecken.

**Regeln:**
- Der Nutzer kann je Eintrag ein eigenes Zeichen setzen: ein bis zwei Buchstaben oder ein Symbol aus dem Symbolsatz auf frei gewählter Kachelfarbe (`sigil_override`). Hochgeladene Bilder gibt es nicht.
- **Seite und Eintrag im Popup:** Die Kopfzeile zeigt das Siegel der *aktuellen Seite* (aus dem Browser-Origin berechnet) und ihren Hostnamen. Bei echten Treffern trägt der Eintrag dasselbe Siegel; eine feine Messinglinie verbindet beide. Bei „Verwandte Seiten“ und „Kein Bezug“ werden **keine Siegel verglichen**: Dort stehen beide Hostnamen in voller Länge untereinander, der abweichende Teil hervorgehoben, mit Warnsymbol.
- Größen: 20 px (Listen kompakt), 32 px (Popup-Zeile), 56 px (Detailkopf), 96 px (Sperrbildschirm, Notfallkit).
- Terminal: Darstellung über Braille-Zeichen (2×4 Punkte je Zeichen) in 4×2 Zeichen, eingefärbt in der Kachelfarbe.

**Heimsiegel:** 5×5-Gitter nach gleicher Grammatik aus 32 Byte lokalem Zufall (Label `home-seal`), zweifarbig (Messing und Patina) auf `bg.surface`, mit sanftem radialem Verlauf dahinter. Es wird bei der Einrichtung erzeugt, verlässt das Gerät nie und wird beim Pairing **nicht** übertragen (jedes Gerät hat sein eigenes). Es erscheint in jedem Dialog, der Master-Passwort, PIN oder eine Bestätigung verlangt, und liegt unverschlüsselt im lokalen Speicher der Extension (es muss im gesperrten Zustand sichtbar sein).

**Wortmarke und Logo:** Das Logo ist das Siegel des Wortes `passreach` (kind `brand`) auf Messing-Kachel mit Tintenstrich; daneben die Wortmarke `passreach` in Kleinbuchstaben, Fraunces 500. Symbol der Extension in der Leiste: das Logo; gesperrt entsättigt mit geschlossenem Mittelpunkt, entsperrt in Messing; Badge für Treffer als Zahl auf Tinte.

## 6. Oberflächen der Extension

Gemeinsame Bausteine (eine Komponentenbibliothek `apps/extension/src/ui/`): Reichweite-Zeile, Eintragszeile, Siegel, Chip, Schaltfläche (gefüllt/umrandet/still), Feld (mit Verdecken/Zeigen/Kopieren), Docht-Code, Statusfaden, Dialog, Toast, Tastenhinweis.

### 6.1 Sperrbildschirm
Mittig das Heimsiegel (96 px) mit Entfalten-Bewegung; darüber in Fraunces eine Begrüßung nach Tageszeit („Guten Abend.“); darunter ein einziges Feld für das Master-Passwort mit Messing-Fokus. Unter dem Feld still: „PIN“ · „Passkey“ (falls eingerichtet). Unten der **Statusfaden** (siehe 6.6). Falsche Eingabe: Feld schüttelt nicht; Text in `vermilion`: „Das passt nicht.“ und Zähler der Versuche.

### 6.2 Popup (380 × 560 px)
```
┌──────────────────────────────────────────────┐
│ [Siegel der Seite] login.example.com     ⋯   │  Kopf: aktuelle Seite, Menü (Sperren, Einstellungen, Tresor öffnen)
│ ┌──────────────────────────────────────────┐ │
│ │ ⌕  Suchen oder > Befehl                  │ │  Reichweite-Zeile, immer fokussiert
│ └──────────────────────────────────────────┘ │
│  Hier                                        │
│ ━[Siegel]  Example — Privat         ↵ Füllen │  ausgewählte Zeile: Messingstrich links, Tastenhinweis rechts
│  [Siegel]  Example — Arbeit                  │
│  Verwandte Seiten                            │
│  [Siegel≠] shop.example.com                  │
│  Zuletzt benutzt                             │
│  …                                           │
│ ──────────────────────────────────────────── │
│ ● verbunden        Alt+P Passwort  Alt+C Code │  Statusfaden + kontextuelle Tastenhinweise
└──────────────────────────────────────────────┘
```
- Die Reichweite-Zeile versteht: freien Text (Suche), `#tag`, `>` Befehle (`> generieren`, `> sperren`, `> neu login`, `> sync`, `> gerät hinzufügen`), `+` als Kürzel für „neu“. Unter der Zeile stehen bei leerer Eingabe drei stille Chips für Entdeckbarkeit: „Neu“ · „Generator“ · „Codes“.
- Die Suchzeile behält immer den Fokus; alle Listenbefehle sind Tastenkombinationen, die beim Tippen nicht stören: Pfeiltasten bewegen die Auswahl · `Enter` füllt · `Umschalt+Enter` öffnet die Schnellansicht · `Alt+P` Passwort kopieren · `Alt+U` Benutzername · `Alt+C` Code · `Alt+G` Großanzeige · `Esc` zurück. Dieselben Kürzel gelten im Tresor.
- Ohne Treffer: „Für diese Seite ist nichts gespeichert.“ mit Hauptaktion „Login anlegen“ (füllt Adresse und, falls im Formular, Benutzername vor).
- **Von der Feldmarke geöffnet** (Vorgabe aus SCR-04 Regel 1–2; Entscheidung des Eigentümers ausstehend, SCR-08): 500 ms Eingabesperre ab dem ersten Zeichnen; keine Zeile ist ausgewählt (kein Messingstrich, kein „↵ Füllen“, bis der Nutzer mit Pfeiltaste oder Klick wählt); „Login anlegen“, „Speichern“ und „Aktualisieren“ brauchen einen Klick oder `Tab` und `Leertaste`. Genaue Regeln: `07` §4.2.
- Speichern-Abfrage (`07` §4.3, Regel in `08` §6, SCR-03 Korrekturrunde 3): Sie öffnet sich **nie von selbst**; nach einem Login-Absenden zeigt nur das Symbol-Badge, dass etwas offen ist. Öffnet der Nutzer das Popup, ersetzt eine Karte den Bereich „Hier“; welche, entscheidet erst jetzt der Vergleich mit gespeicherten Passwörtern:
  - **Speichern:** Siegel, Benutzername (leer und eintragbar, wenn das Formular keinen hatte), verdecktes Passwort, Hauptaktion „Speichern“ (Messing), still „Nicht jetzt“ · „Nie für diese Seite“.
  - **Aktualisieren:** nur für einen Eintrag, der für diese Seite ein Treffer ist: Siegel und Name des Eintrags, Benutzername, verdecktes neues Passwort, Hauptaktion „Aktualisieren“ (Messing), still „Nicht jetzt“ · „Nie für diese Seite“.
  - **Wiederverwendung:** steht über der Speichern- oder Aktualisieren-Karte, wenn das Passwort dem eines Eintrags gleicht, der für diese Seite kein Treffer ist: Warnung in `vermilion`, die den Eintrag und seinen Host nennt und sagt, dass diese Seite nicht diese Site ist und eine Kopie sein kann. Die Karte hat dann **keine Standard-Aktion**: keine Messing-Hauptaktion, `Enter` speichert nicht, „Speichern“ bzw. „Aktualisieren“ ist umrandet und verlangt eine ausdrückliche Wahl.
  - **Schon gespeichert:** stille Karte „Diese Anmeldung ist schon gespeichert.“ mit Siegel und Name des Treffer-Eintrags; kein Speichern, kein Aktualisieren, nur „Schließen“.
  - **Erst entsperren:** bei gesperrtem Tresor zuerst der Sperrbildschirm (6.1) mit dem Satz „Entsperre, um die Anmeldung zu speichern.“; danach die Karte, die zutrifft.

### 6.3 Seitenleiste und Vollbild-Tab („Tresor“)
Zwei Spalten ab 720 px, sonst eine.
- **Links:** Reichweite-Zeile, darunter die Liste. Über der Liste eine Chipzeile mit Ansichten: Alle · Favoriten · Codes · Karten · Notizen · Papierkorb, danach die Tags des Nutzers. Sortierung als stiller Umschalter (Name · zuletzt benutzt · zuletzt geändert). Gruppierung nach Anfangsbuchstaben mit klebenden Buchstaben.
- **Rechts:** Detail des Eintrags. Kopf mit Siegel (56 px), Name in Fraunces 28, Adresse(n). Darunter Felder als ruhige Zeilen: Bezeichnung klein und gedämpft, Wert groß; rechts erscheinen bei Hover/Fokus die Aktionen Kopieren · Zeigen · Großanzeige. Abschnitte: Zugang · Code (mit Docht) · Passkeys · Weitere Felder · Notizen · Anhänge · Verlauf (Zeitleiste der Revisionen mit „Wiederherstellen“).
- **Bearbeiten** geschieht an Ort und Stelle: Die Detailansicht wird zum Formular (keine eigene Seite); Felder lassen sich per Ziehen umsortieren; „Feld hinzufügen“ öffnet eine Auswahl der Feldarten. Speichern mit `⌘S`, Abbrechen mit `Esc` und Rückfrage bei Änderungen.
- **Zustand** (Passwort-Gesundheit): ein großer Ring in Messing mit Zahl in Fraunces, darunter vier Karten (schwach · wiederverwendet · alt · ohne zweiten Faktor) mit je einer Liste und der nächsten sinnvollen Aktion.
- **Geräte:** Karten je Gerät mit Plattformsymbol, zuletzt gesehen, „dieses Gerät“; Widerrufen in `vermilion` mit Bestätigung durch Eintippen des Gerätenamens.
- **Einstellungen:** eine lange, durchsuchbare Seite mit Abschnitten (Sicherheit · Ausfüllen · Darstellung · Server · Daten), keine verschachtelten Unterseiten.

### 6.4 Feldmarke und Hinweise in der Seite
- Feldmarke: 18 px, das Logo-Siegel einfarbig in `line.control`, **immer gleich, ob mit oder ohne Treffer** (SCR-04 Regel 4: Platz, Größe, Aussehen, Hinweistext und Zeitverhalten hängen nie vom Tresor ab); rechts im Eingabefeld; in geschlossenem Shadow-DOM. Sie enthält und zeigt **keine** Daten. Nicht in der Tab-Reihenfolge (`tabindex=-1`), für Hilfstechnik verborgen, nimmt nie den Fokus (SCR-04 Regel 5). Tresorabhängige Hinweise gibt es nur in der Extension-Oberfläche: Trefferzahl am Symbol und Popup.
- **Kein Hinweis „Speichern?“ in der Seite** (SCR-04 Regel 6) (Vorgabe aus SCR-04 Regel 6; Entscheidung des Eigentümers ausstehend, SCR-08): Die Speichern-Abfrage zeigt sich nur in der Extension-Oberfläche (Symbol-Badge, Popup).

### 6.5 Einrichtung
Ganzseitiger Ablauf im Tab, fünf ruhige Schritte mit Fortschritt als Gitterpunkten (die sich nach und nach zum Logo verbinden): Server verbinden (Fingerprint als vier Wortgruppen und als Siegel) → Master-Passwort → Notfallkit → Heimsiegel → Schnell entsperren und Import. Jeder Schritt hat genau eine Hauptaktion.

### 6.6 Statusfaden
Eine 2-px-Linie am unteren Rand jeder Ansicht plus Punkt und Wort links:
| Zustand | Darstellung |
|---|---|
| verbunden, alles gesichert | Linie und Punkt `patina`, „verbunden“ |
| Änderungen ausstehend | Linie gestrichelt `brass`, „3 ausstehend“ |
| offline | Linie `text.muted`, „offline — Änderungen werden nachgereicht“ |
| Server nicht vertrauenswürdig / Identität falsch | Linie und Banner `vermilion`, „Server-Antworten werden abgelehnt“ mit „Was tun?“ |
Klick öffnet die Diagnose. Daneben steht im entsperrten Zustand der Knopf „Jetzt synchronisieren“ (zwei Pfeile, ADR 0700). In der Extension sind das die Schritte, die ein Browser beobachten kann: Server erreichbar → sichere Verbindung → Server-Identität → Anmeldung → Stand des Tresors, je mit Haken oder Erklärung und dem Hinweis, was zu tun ist. Die ausführliche Diagnose (DNS, TCP, TLS-Details, Post-Quanten-Status) liefert `passreach doctor` in der CLI.

### 6.7 Sprache der Oberfläche
Du-Form, kurze ganze Sätze, keine Fachwörter ohne Erklärung, keine Ausrufezeichen, kein Schuldton. Feste Begriffe: Tresor, Eintrag, Siegel, Heimsiegel, Code (für TOTP), Notfallkit, Gerät, Sicherheitsnummer. Beispiele: „Dein Tresor ist zu.“ · „Kopiert. In 30 Sekunden wieder weg.“ · „Diese Seite ist nicht die, für die der Eintrag gespeichert wurde.“ · „Der Server antwortet, aber er ist nicht deiner.“

## 7. Terminal: `passreach` und `passreach-admin`

- Farben wie die Themen (Echtfarben; Rückfall auf 256 und 16 Farben; `NO_COLOR` und `--plain` werden beachtet; Ausgabe in Pipes immer schlicht).
- CLI-Ausgaben: ruhig, linksbündig, Messing nur für die eine wichtige Zeile; Tabellen ohne Gitterlinien, nur mit Abstand; Siegel in Listen als Braille-Block.
- Geheimnisse werden nie ungefragt gedruckt; `get --reveal` oder Kopieren in die Zwischenablage mit Ablauf.
- Einladung und Pairing: QR-Code aus Halbblöcken, darunter der Code in Vierergruppen in der Mono-Schrift des Terminals.
- **Admin-Oberfläche (`passreach-admin tui`)** als „Hausanzeige“: links eine schmale Leiste (Übersicht · Konten · Geräte · Sicherungen · Verbindungen · Protokoll · Diagnose), rechts der Inhalt. Die Übersicht zeigt große Kennzahlen (Konten, Einträge gesamt als Zahl ohne Inhalte, Speicher, Alter der letzten Sicherung, Rolle) und darunter eine Zeile je Tailnet-Gerät mit Post-Quanten-Status. Rahmen aus feinen Linien, runde Ecken (`╭╮╰╯`), Tastenhinweise unten. Jede Aktion der Oberfläche gibt es auch als Befehl.

## 8. Notfallkit (Druckseite A4)

Papier-Thema, Rand 20 mm. Kopf: Logo, „Notfallkit“ in Fraunces 40, Kontoname und Datum. Links der QR-Code (60 mm) mit dem Account Secret Key und den Verbindungsdaten, rechts dieselben Angaben in Mono-Schrift in Vierergruppen. Darunter drei handschriftliche Linien „Master-Passwort“ mit dem Hinweis, es erst nach dem Druck von Hand einzutragen. Unten in drei Sätzen, was im Notfall zu tun ist, und ein 96-px-Siegel des Kontos (aus der Account-ID) als Wiedererkennungszeichen. Falzmarken für Drittelung, damit die Geheimnisse innen liegen. Reines Schwarz auf Weiß druckbar (keine Information nur in Farbe).

## 9. Dokumentationsseite und Repository

Gleiche Themen und Schriften; Startseite mit einem großen animierten Siegel, das sich aus dem Gitter aufbaut; Code-Blöcke auf `bg.raised`. Im README des Repositories: Logo, ein Satz, drei Bildschirmfotos (Popup mit Siegelvergleich, Tresor, Hausanzeige).

## 10. Android (Welle B, Vorgabe)

Dieselben Tokens als eigenes Material-3-Farbschema (dynamische Systemfarben nur auf Wunsch). Startseite ist die Reichweite-Zeile oben mit „Hier“-Vorschlägen; untere Leiste entfällt zugunsten einer einzigen Messing-Schaltfläche „Neu“ und der Chipzeile. Autofill-Vorschläge in der Tastaturleiste zeigen Siegel + Name. Entsperren mit Heimsiegel.

## 11. Prüfliste für den Design-Kritiker

Eine Ansicht gilt als abgenommen, wenn:
1. Sie in beiden Themen und bei 200 % Schrift ohne abgeschnittenen Text funktioniert.
2. Jede Funktion mit der Tastatur erreichbar ist und der Fokus immer sichtbar ist.
3. Höchstens eine gefüllte Messingfläche zu sehen ist.
4. Kein Text unter 4,5:1 und kein Bedienelement-Rand unter 3:1 liegt (automatisch geprüft mit axe).
5. Alle Farben, Abstände und Radien aus den Tokens stammen (Lint-Regel: keine Hex-Werte in Komponenten).
6. Geheimnisse standardmäßig verdeckt sind und Kopieren eine sichtbare Rückmeldung gibt.
7. Der Statusfaden vorhanden ist und den wahren Zustand zeigt.
8. Die Messwerte aus `07` §3 eingehalten sind.
9. Ein Außenstehender die Ansicht nicht mit Bitwarden, 1Password oder einer Standard-Komponentenbibliothek verwechselt.
10. Texte der Sprachregel in §6.7 folgen, auf Deutsch und Englisch.
