# 07 — Produktumfang, Bitwarden-Parität und Erweiterbarkeit

Ziel: Am Ende steht ein Produkt, das im Alltag **mindestens so gut wie Bitwarden** ist und das wir beliebig erweitern können. Dieses Dokument macht „mindestens so gut“ messbar (§1–§3), beschreibt die Abläufe, an denen sich die UX entscheidet (§4), und legt die Erweiterungspunkte fest (§5).

Reihenfolge der Umsetzung: **Welle A** = Kern, Server, Admin-Werkzeug, CLI, Browser-Extension, Betrieb. **Welle B** = Android-App. Geteilte Tresore und Release 1.0 folgen danach (siehe `05`).

> **Änderungen durch SCR-02** (2026-12-12, `docs/scr/SCR-02-matching-and-fill-rules.md`): §4.2 Standard-Füllziel und zerstörende Formulare (ADR 0204); §4.3 Erkennung nur für Logins (ADR 0203) und kein Aktualisieren über fremde Hosts; durch SCR-03 ergänzt: Aktualisieren nur bei Treffer (Korrekturrunde 1), kein Orakel für gespeicherte Passwörter (Korrekturrunde 2); §4.5 Snapshot nur nach `SnapshotRequired`, mit Kopf-Prüfung und Merge-Basis (Korrekturrunde 2); Korrekturrunde 3: §4.3 nur Badge, die Abfrage öffnet sich nie von selbst (Option B, Wahl des Eigentümers steht aus), Login-Absenden auch ohne Benutzernamen; §4.5 unerwartetes `SnapshotRequired`. Zuordnungsstufen: `08` §6 (ADR 0202, 0206); Füllregeln: `04` §6.2 (ADR 0205, 0207).

**Folge für den Alltag:** Bis Welle B fertig ist, gibt es PassReach nicht auf dem Handy. In der Alltagsphase von Welle A bleibt Bitwarden dort in Benutzung; der Export aus PassReach nach Bitwarden (CSV/JSON) gehört deshalb zum Umfang von Welle A.

---

## 1. Paritätsmatrix

Legende: ✅ Welle A · 📱 Welle B · 👪 Phase Teilen · 🔜 nach 1.0 · ♻️ anders gelöst (gleichwertig oder besser) · ⛔ bewusst nicht

### 1.1 Tresor und Items
| Bitwarden-Funktion | PassReach | Anmerkung |
|---|---|---|
| Login, Karte, Identität, Sichere Notiz, SSH-Schlüssel | ✅ | als Vorlagen über ein Feldmodell; zusätzlich WLAN, Lizenz, Bankkonto, Ausweis, API-Zugang |
| Eigene Felder (Text, verborgen, Ja/Nein, verknüpft) | ✅ | plus Abschnitte, Datum, IBAN, PIN |
| Mehrere URIs mit Match-Regel | ✅ | Standard strenger, dafür „Verwandte Seiten“ mit Bestätigung (`08` §6) |
| Gleichwertige Domains | ✅ | benutzerdefiniert, dazu eine kleine mitgelieferte Liste bekannter Gruppen (rund 30, selbst gepflegt, abschaltbar) |
| Ordner | ♻️ | Tags mit `/`-Hierarchie; ein Item kann mehrere tragen; Import bildet Ordner auf Tags ab |
| Favoriten, Papierkorb (30 Tage), Archiv | ✅ | |
| Passwort-Historie | ✅ | |
| Item-Verlauf mit Wiederherstellen | ✅ | **gibt es bei Bitwarden nicht** |
| Item klonen | ✅ | |
| Anhänge | ✅ | bis 100 MiB, auch im Self-Host ohne Bezahlschranke |
| Master-Passwort-Abfrage pro Item | ✅ | „Erneut bestätigen“ mit Passwort, PIN oder Passkey |
| TOTP speichern und anzeigen | ✅ | eigener Bereich „Codes“; Einrichten per QR-Code direkt aus der sichtbaren Seite (Bildschirmausschnitt wird lokal dekodiert) oder per Schlüssel |
| Adresse öffnen und anmelden | ✅ | „Öffnen“ am Eintrag lädt die Seite; das Füllen bleibt ein eigener Schritt |
| Passkeys speichern und nutzen | ✅ | Authenticator im Rust-Kern, echte Nutzerverifikation |
| Suche | ✅ | Volltext über alle Felder, mehrere Begriffe, Tag-Filter, Tippfehlertoleranz |
| Sortieren und Filtern | ✅ | |
| Mehrere Konten gleichzeitig | 🔜 | Speicher ist vorbereitet (`08` §1) |

### 1.2 Browser-Extension
| Bitwarden-Funktion | PassReach | Anmerkung |
|---|---|---|
| Popup mit Treffern der aktuellen Seite | ✅ | |
| Ausfüllen per Klick, Tastenkürzel, Kontextmenü | ✅ | |
| Inline-Menü im Eingabefeld | ♻️ | **Feldmarke**: ein Zeichen im Feld ohne Geheimnisse; Klick öffnet das vertrauenswürdige Popup. Kein Clickjacking-Ziel (§4.2). Braucht die Berechtigung „auf allen Seiten“ (Modus „Komfort“, bei der Einrichtung empfohlen) |
| Automatisch ausfüllen beim Laden | ⛔ | bei Bitwarden selbst mit Warnung versehen; Hauptquelle veröffentlichter Angriffe |
| Speichern und Aktualisieren anbieten | ✅ | §4.3 |
| Karten und Identitäten ausfüllen | ✅ | |
| TOTP nach dem Ausfüllen in die Zwischenablage / ins Feld | ✅ | Code-Feld wird direkt gefüllt, wenn erkannt |
| Passwortgenerator (Passwort, Passphrase), Benutzernamen-Generator, Verlauf der erzeugten Werte | ✅ | Alias-Dienste (SimpleLogin usw.) 🔜 |
| Tresor in eigenem Fenster/Tab | ✅ | Seitenleiste **und** Vollbild-Tab |
| Entsperren mit PIN | ✅ | sicherer: PIN-Umschlag nur im Arbeitsspeicher (`08` §10.1) |
| Entsperren mit Biometrie | ♻️ | über Passkey-PRF (Touch ID, Windows Hello, Sicherheitsschlüssel), ohne Desktop-App |
| Tresor-Timeout, Aktion bei Timeout | ✅ | |
| Zwischenablage automatisch leeren | ✅ | |
| Import/Export | ✅ | Bitwarden (JSON, verschlüsseltes JSON, CSV), KeePass KDBX, Chrome/Firefox/Safari-CSV, 1Password 1PUX, LastPass-CSV, CXF |
| Berichte (schwach, wiederverwendet, alt, kompromittiert; Hinweis „ohne Code oder Passkey“) | ✅ | lokal berechnet; „kompromittiert“ per HIBP-Bereichsabfrage nur nach ausdrücklichem Einschalten (Paket E-10) |
| Phishing-Schutz | ♻️ | strenge Zuordnung nach Host; bei jeder Abweichung stehen beide Hostnamen im Klartext nebeneinander und das Füllen verlangt eine Bestätigung |
| Firefox, Chrome, Edge, Brave, Vivaldi, Opera | ✅ | Safari und Firefox Android 🔜 |

### 1.3 Server, Konto, Verwaltung
| Bitwarden-Funktion | PassReach | Anmerkung |
|---|---|---|
| Self-Hosting | ✅ | ein Binary statt fünf Dienste |
| Web-Tresor | ♻️ | Vollbild-Tab der Extension und CLI; kein vom Server gelieferter Client (`06` D-09) |
| Admin-Portal | ♻️ | `passreach-admin` als CLI und Terminal-Oberfläche, nur lokal |
| Zwei-Faktor-Anmeldung | ♻️ | Geräteschlüssel + Account Secret Key + Passwort; keine serverlesbaren 2FA-Geheimnisse |
| Anmelden mit Gerät | ♻️ | Pairing ist der Standardweg |
| Live-Sync | ✅ | SSE, ohne Cloud-Relay |
| Offline lesen | ✅ | |
| **Offline schreiben** | ✅ | **gibt es bei Bitwarden nicht** |
| Geräteliste und Abmelden anderer Geräte | ✅ | Widerruf steht signiert in der Kontokette; mit der Schlüsselrotation (Standard im Assistenten) auch für künftige Daten wirksam |
| Sicherheitsprotokoll für den Nutzer | ✅ | bei Bitwarden nur für Organisationen |
| Kontowiederherstellung | ✅ | Notfallkit, optional Recovery-Code |
| Schlüsselrotation | ✅ | als geführter Assistent |
| Organisationen, Sammlungen | 👪 | geteilte Tresore mit Rollen; keine Firmenfunktionen |
| Notfallzugriff | 🔜 | Entwurf in `03` §9 |
| Send (Teilen per Link) | 🔜 | nur innerhalb des Tailnets sinnvoll |
| SSO, SCIM, Richtlinien, Ereignisprotokoll für Firmen, Abrechnung | ⛔ | nicht Ziel |

### 1.4 Weitere Clients
| Bitwarden | PassReach |
|---|---|
| CLI | ✅ vollwertig, zusätzlich `run --env` und SSH-Agent (Phase 3) |
| Android | 📱 |
| Desktop-App | 🔜 (Tauri); bis dahin Vollbild-Tab |
| iOS | 🔜 |

## 2. Wo PassReach besser sein muss (Abnahmekriterien)

1. Kein bekannter Angriff eines bösartigen Servers funktioniert (Angriffs-Server T-01 grün).
2. Post-quantensicher ab dem ersten Tag.
3. Offline vollständig nutzbar, ohne Datenverlust bei Konflikten.
4. Ein Befehl installiert den Server; Wiederherstellung aus der Sicherung ist getestet.
5. Kein Dritter erfährt, welche Seiten im Tresor liegen: keine Icon-Abfragen, keine Telemetrie. Einzige Ausnahme ist der Leck-Abgleich, und der nur nach ausdrücklichem Einschalten.
6. Verständliche Fehlermeldungen bei Verbindungsproblemen (VPN, DNS, TLS, Server-Identität).

## 3. UX-Messlatte (wird am Ende jeder Phase gemessen)

| Aufgabe | Ziel | Bitwarden heute |
|---|---|---|
| Login auf bekannter Seite füllen | 1 Tastenkürzel **oder** 2 Klicks (Feldmarke → Eintrag) | 2 Klicks |
| Popup öffnen bis bedienbar (entsperrt; Referenzgerät = Entwicklungsrechner, 2 000 Einträge) | < 150 ms bei wachem Hintergrund, < 600 ms nach dessen Neustart | spürbar länger (eigene Angular-App mit eigener WASM-Instanz) |
| Entsperren mit PIN/Passkey | < 1 s | vergleichbar |
| Entsperren mit Master-Passwort | < 2 s auf Referenz-Laptop | vergleichbar |
| Suche tippen bis Ergebnis (10 000 Items) | < 50 ms je Tastendruck | — |
| Neues Login nach Registrierung speichern | 1 Bestätigung | 1 Klick |
| Geändertes Passwort aktualisieren | 1 Bestätigung, altes Passwort in Historie | 1 Klick |
| Passwort generieren und einsetzen | ≤ 3 Interaktionen | 3–4 |
| TOTP-Code einsetzen | automatisch nach dem Login-Füllen | Zwischenablage |
| Zweites Gerät hinzufügen | < 2 min ohne Dokumentation | — |
| Server von null aufsetzen | < 30 min nach Anleitung | deutlich länger |
| Bitwarden-Export importieren (2 000 Items) | < 30 s, Bericht über nicht Zuordenbares | — |

Barrierefreiheit: WCAG 2.2 AA; vollständige Tastaturbedienung; Screenreader-Beschriftungen; `prefers-reduced-motion`; Schriftgrößen bis 200 %. Sprachen ab dem ersten Tag: Deutsch und Englisch (Fluent-Dateien `.ftl`, eine Quelle für alle Clients).

## 4. Schlüsselabläufe

### 4.1 Ersteinrichtung
1. Server: `passreach-admin init` → Einladungslink.
2. Erstes Gerät (Extension oder CLI): Link einfügen → Server-Fingerprint wird angezeigt und gepinnt → Master-Passwort wählen (Stärkeanzeige, Passphrasen-Vorschlag) → Notfallkit drucken oder speichern und bestätigen → **Heimsiegel** wird gezeigt und erklärt (`09`) → optional PIN/Passkey → Import anbieten.
3. Weiteres Gerät: auf einem vorhandenen Gerät „Gerät hinzufügen“ → Pairing-Link oder QR auf dem neuen Gerät einfügen → Sicherheitsnummer auf beiden bestätigen → fertig (`08` §7.1).
4. Bei der Einrichtung der Extension wird der Modus gewählt: **Komfort** (Berechtigung für alle Seiten: Feldmarke, Trefferzahl, Speichern-Abfrage) oder **Streng** (nur Tastenkürzel und Popup). Empfohlen und vorausgewählt ist Komfort; die Seite erklärt den Unterschied in zwei Sätzen. Sie nennt das Tastenkürzel und behandelt ein nicht belegtes (Chromium kann für `_execute_action` keines melden): Sie sagt das und verlinkt die Kürzel-Einstellungen des Browsers (SCR-04 Regel 5).

### 4.2 Ausfüllen
- **Tastenkürzel** (Standard `⌘⇧L` / `Ctrl+Shift+L`): Bei genau einem Treffer füllen; bei mehreren Popup mit Auswahl; erneut drücken wechselt zum nächsten Treffer.
- **Füllziel ohne fokussiertes Feld** (Tastenkürzel oder Popup, SCR-02, ADR 0204): das erste sichtbare Formular in Dokumentreihenfolge mit einem Feld für das aktuelle Passwort, sonst das erste sichtbare login-artige Formular. Formulare, die eine zerstörende Aktion bestätigen (Konto löschen oder schließen, Widerrufen), werden nur gefüllt, wenn der Nutzer das Füllen aus einem ihrer Felder gestartet hat.
- **Feldmarke** (nur im Modus Komfort): Das Content-Script setzt in erkannte Login-Felder ein kleines Zeichen (reines Bild, keine Daten). Klick → Nachricht an den Hintergrund → Popup öffnet sich mit den Treffern für genau diesen Frame-Origin. Wird die Marke von der Seite manipuliert oder überdeckt, öffnet sich höchstens das Popup. Beide Browser öffnen das Popup aus einer solchen Nachricht (Vorab-Test F-03h, ADR 0311). Rückfall, wenn `openPopup()` scheitert: Die Marke blendet den Tastenkürzel-Hinweis ein, **mit und ohne Treffer derselbe**; die Trefferzahl steht nur am Symbol. Die Marke ist **blind für den Tresor**: Das Content-Script erfährt weder Trefferzahl noch Sperrzustand, die Antwort auf einen Markenklick ist immer dieselbe und wartet nicht auf das Popup (SCR-04 Regel 4). Die Marke ist nur mit dem Zeiger bedienbar (nicht in der Tab-Reihenfolge, nimmt nie den Fokus); Tastatur- und Screenreader-Nutzer nehmen Tastenkürzel oder Symbol, die das Frame mit dem fokussierten Login-Feld bedienen, ein fremd-originäres Frame erst nach der Bestätigung mit seinem Host (SCR-04 Regel 5). Eine Seite kann die Feldmarke abschalten; dann bleiben Tastenkürzel, Symbol und Kontextmenü (SCR-04 Regel 8).
- **Popup:** Abschnitt „Hier“ (Treffer), „Verwandte Seiten“, darunter Suche über alles. `Enter` füllt · `Umschalt+Enter` öffnet die Schnellansicht · `Alt+P` Passwort kopieren · `Alt+U` Benutzername · `Alt+C` Code · `Alt+G` Großanzeige · `Esc` zurück. Die Suchzeile behält dabei den Fokus.
- **Popup, von der Feldmarke geöffnet** (Vorgabe aus SCR-04 Regel 1–3; Entscheidung des Eigentümers ausstehend, SCR-08): Ein solches Popup ignoriert **500 ms** ab dem ersten Zeichnen seines Inhalts jede Eingabe; eine Eingabe zählt nur, wenn sie nach dieser Sperre begann (ein in der Sperre begonnener Klick, eine in der Sperre gedrückte Taste und jede Tastenwiederholung zählen nicht). **Nichts ist vorausgewählt**; `Enter` und jede Zeilenaktion (`Umschalt+Enter`, `Alt+P/U/C/G`) brauchen eine ausdrückliche Auswahl (Pfeiltaste oder Klick auf eine Zeile, begonnen nach der Sperre); Tippen filtert, wählt aber nie aus. „Login anlegen“, „Speichern“ und „Aktualisieren“ brauchen eine eigene Aktivierung nach der Sperre (Klick, oder `Leertaste`/`Enter` auf der fokussierten Schaltfläche); `Enter` in der Suchzeile löst sie nie aus. Ein Doppelklick zählt nie als zwei Wahlen, und keine Zeilenaktion läuft innerhalb von 500 ms nach dem Klick, der die Auswahl traf. Ob ein Popup so gesperrt ist, entscheidet nur der Hintergrund (Vermerk je Fenster, `04` §6.2 Regel 2), nie die Seite. Kosten: Wer über die Marke kommt, drückt ↓ `Enter` statt `Enter`. Tastenkürzel, Symbol und Kontextmenü sind nicht betroffen. Restrisiko: eine Folge frischer, getrennter Klicks im Abstand von mindestens 500 ms, die die Seite auf eine Zeile und dann auf ihre Füllen-Schaltfläche lockt.
- **Kontextmenü:** Rechtsklick in ein Feld → „PassReach: Eintrag wählen“ öffnet das Popup; ein Untermenü mit Daten gibt es nicht.
- Mehrstufige Logins: Erst Benutzername, auf der Folgeseite Passwort; der Hintergrund merkt sich je Tab den gewählten Eintrag für 2 Minuten.
- Nach dem Füllen: Wenn ein Code-Feld erkannt wird, wird der TOTP-Code gefüllt, sonst kopiert (30 s) mit Hinweis im Symbol.
- Fremd-Origin-iframe: Bestätigung, die den Frame-Host nennt; Berechtigung für diese Domain wird einmalig angefragt.

### 4.3 Speichern und Aktualisieren
- Erkennung: Formular-Absenden, Klick auf Absende-Schaltfläche, Navigation nach Passwortfeld-Eingabe (auch SPA über History-API und `fetch`-nahe Heuristik: Passwortfeld verschwindet).
- **Nur Logins** (SCR-02, ADR 0203): Eine Abfrage entsteht nur, wenn ein Passwort- oder Neues-Passwort-Feld zusammen mit einem Benutzernamen abgeschickt wird (der Benutzername darf aus dem vorigen Schritt stammen), oder, mit oder ohne Benutzernamen, ein Formular mit genau einem als aktuelles Passwort klassifizierten Feld (beliebig viele Neues-Passwort-Felder; nie ein als `card-cvv` oder als Einmalcode klassifiziertes Feld), mit einem Wert darin (erneute Anmeldung „sudo“, Profilformular mit aktuellem Passwort, Passwort ändern; SCR-03 Korrekturrunde 3, genaue Regel in `08` §6). Karten-, Adress- und Identitätsformulare lösen in v1 keine Abfrage aus; eine Kartenprüfnummer in einem Passwortfeld ist keine Zugangsangabe; Einmalcodes werden nie zum Speichern angeboten.
- **Aktualisieren nur bei Treffer** (SCR-02 Regel 7, ergänzt durch SCR-03): Ein Aktualisieren gibt es nur für ein Item, das für den absendenden Origin ein Treffer ist (`08` §6). Auf „Verwandt“- und „Kein Bezug“-Origins (Lookalike, anderer Host, gleicher Host mit anderem Port, `http`-Seite eines `https`-Items) ergibt ein Absenden höchstens ein Speichern für diesen Origin, auch bei gleichem Benutzernamen und anderem Passwort.
- **Nur Badge, kein Orakel für gespeicherte Passwörter** (SCR-02 Regel 8, SCR-03 Korrekturrunde 3, Option B; die Wahl des Eigentümers zwischen A und B steht aus; Ziel Z7; genaue Regel in `08` §6): Eine Speichern- oder Aktualisieren-Abfrage öffnet sich nie automatisch, in keinem Browser, auf keiner Seite. Nach einem Login-Absenden setzt die Extension nur ihr Symbol-Badge — außer wenn das abgeschickte Passwort unverändert das von PassReach im selben Login-Ablauf für ein Item gefüllte ist (und der Benutzername von PassReach gefüllt wurde oder dem des Items gleicht) oder der Origin auf „Nie für diese Seite“ steht; beides gilt auch bei gesperrtem Tresor. Mit gespeicherten Passwörtern verglichen wird erst, wenn der Nutzer das Popup öffnet; nichts, was die Seite beobachten kann, und kein Schreiben, kein Sync, kein Audit und kein Zähler hängt davon ab.
- **Im Popup** (`09` §6.2): bei gesperrtem Tresor zuerst „Entsperren“; dann „schon gespeichert“, wenn die Werte denen eines Treffer-Items gleichen; ein Aktualisieren nur für ein Treffer-Item; sonst Speichern. **Wiederverwendetes gespeichertes Passwort:** Gleicht das abgeschickte Passwort dem eines gespeicherten Items, dessen URIs für diesen Origin kein Treffer sind, warnt das Popup, nennt das Item und seinen Host, sagt, dass die Seite nicht zu ihm gehört, bevor etwas geschrieben werden kann, und das Angebot hat keine Standard-Aktion: Speichern verlangt eine ausdrückliche Wahl.
- Der Hintergrund hält die erfassten Werte höchstens 5 Minuten im Speicher; danach verschwindet das Badge.
- Anzeige: nur das Symbol-Badge; **kein Hinweis in der Seite** (SCR-04 Regel 6) (Vorgabe aus SCR-04 Regel 6; Entscheidung des Eigentümers ausstehend, SCR-08).
- „Nie für diese Seite“ wird im Kontotresor gespeichert; eine gehashte Kopie nur im Speicher (`storage.session`) lässt die Ausnahme auch bei gesperrtem Tresor gelten (`08` §6).
- Voraussetzung ist die optionale Berechtigung „auf allen Seiten erkennen“; ohne sie bietet das Popup „Aktuelle Anmeldung speichern“ manuell an.

### 4.4 Generator
Im Popup und in jedem Passwortfeld des Editors. Arten: Passwort (Länge, Zeichenklassen, „leicht tippbar“), Passphrase (englische EFF-Wortliste; eine deutsche Liste nur, wenn in C-10 eine frei lizenzierte Quelle gefunden und geprüft ist; Trenner, Zahl), Benutzername (Zufallswort, Plus-Adresse, Catch-all-Domain). Erkennt die Seite ein „Neues Passwort“-Feld, bietet die Feldmarke direkt „Generieren und speichern“ an: Wert wird gefüllt **und** sofort als Entwurf gesichert, damit nichts verloren geht, wenn die Registrierung scheitert.

### 4.5 Konflikte und Offline
Statusanzeige jederzeit sichtbar: verbunden · ausstehend (n) · offline · Server nicht vertrauenswürdig. Konflikte erscheinen als Marker am Item; ein Dialog zeigt beide Werte nebeneinander.
Ein Gerät, das lange offline war, holt Commits wie immer; nur wenn der Server `SnapshotRequired` meldet (er hält ersetzte Records nur 90 Tage, Commits 400 Tage), lädt es den Tresor als Snapshot neu. Ein ehrlicher Server braucht das innerhalb von 90 Tagen nie: Hat das Gerät den Server-Kopf vor weniger als 89 Tagen (eigene Uhr) erreicht, gilt `SnapshotRequired` als „nicht vertrauenswürdig“; das wird bei jedem Sync neu geprüft und erlischt von selbst, sobald dieser Pull mindestens 89 Tage her ist (ohne aufgezeichnete Zeit gilt er als so alt; eine falsch gehende Uhr verzögert einen ehrlichen Snapshot oder, wenn sie vorgeht, lässt eine Abspaltung entsprechend früher durch). Sonst muss der Kopf des Snapshots über dem bekannten Kopf des Geräts liegen (ein gleicher Kopf ist ein Verstoß; ein kleinerer: „Server im Rückstand“ bzw. „nicht vertrauenswürdig“); ob er vom bekannten Kopf abstammt, lässt sich nicht prüfen, das Gerät übernimmt ihn auf Vertrauen (Restrisiko). Bewegt sich der Kopf beim Laden, höchstens 5 neue Versuche, dann „später erneut“. Offene Änderungen werden drei-Wege gegen die lokal gehaltene Basis-Revision zusammengeführt, ohne sie ohne Basis; ein inzwischen endgültig gelöschtes Item kommt als neues Item mit neuer ID zurück (`spec/protocol.md` §6.1, §6.7; SCR-03).

### 4.6 Gerät verloren
Geräteliste → „Widerrufen“ → Assistent fragt „War das Gerät entsperrt oder ist das unklar?“ → falls ja: Schlüsselrotation mit Fortschrittsanzeige und einer Liste der Passwörter, die geändert werden sollten (sortiert nach Wichtigkeit).

## 5. Erweiterbarkeit (verbindliche Architekturregeln)

| Erweiterungspunkt | Regel | Beispiel einer späteren Erweiterung |
|---|---|---|
| **Item-Typen** | Typen sind Vorlagen über `fields[]`; Vorlagen liegen als Datendateien in `crates/pr-vault/templates/*.toml` | Typ „Reisepass“, „Server-Zugang“ ohne Protokolländerung |
| **Feldarten** | Unbekannte `kind`-Werte werden angezeigt (als Text bzw. verborgen, wenn `sensitive`) und unverändert erhalten | neue Art „Wiederherstellungscodes“ |
| **Importer/Exporter** | Trait `Importer { detect(bytes) -> Confidence; parse(bytes, opts) -> ImportPlan }`; ein Modul je Format; Registrierung in einer Tabelle | Proton Pass, Dashlane |
| **Krypto-Suite** | `suite_id` in jeder Struktur; `pr-crypto` hinter Traits; Migration = Re-Wrap + Ketteneintrag `security_state` | PR2 mit HQC-Anteil |
| **Protokoll** | `/v1/`-Präfix; `capabilities[]` vom Server; neue Endpunkte additiv; brechende Änderungen nur als `/v2/` mit Übergangszeit | Sends, Notfallzugriff |
| **Client-API** | `pr-client` ist die einzige Schnittstelle der Apps; semantische Versionierung; UniFFI- und WASM-Bindings werden daraus erzeugt | iOS, Desktop |
| **Formularerkennung** | Regeln als Daten (`crates/pr-match/rules/*.toml`) mit Testseiten; seitenbezogene Sonderregeln in einer Datei `site-quirks.toml` | Sonderfall-Regeln ohne Codeänderung |
| **Oberfläche** | Design-Tokens als eine Quelle (`design/tokens.json`) → CSS-Variablen, Terminal-Farben, später Compose-Theme | neues Thema, Android |
| **Sprachen** | Fluent-Dateien; fehlende Schlüssel fallen auf Englisch zurück; CI prüft Vollständigkeit für de/en | Französisch |
| **Server-Speicher** | Trait `Storage` (SQLite in v1) und `BlobStore` (Dateisystem in v1) | PostgreSQL, S3 |
| **Automatisierung** | CLI mit `--json` und stabilen Exit-Codes; Agent-Socket mit dokumentiertem Protokoll | MCP-Server für KI-Agenten mit Freigabe pro Zugriff, Browser-Integration für andere Werkzeuge |

Jede Erweiterung, die ein Geheimnis berührt, geht durch `pr-client`. Keine App implementiert Krypto oder Tresorlogik selbst.
