# 05 — Umsetzungsplan

Stand 2026-12-11, nach kritischer Durchsicht überarbeitet (Protokoll der Änderungen in §13).
Grundlagen, die jedes Arbeitspaket voraussetzt: `02` Bedrohungsmodell · `03` Sicherheitsarchitektur · `04` Systemarchitektur · `07` Produkt und Parität · **`08` Protokoll-Präzisierung (hat Vorrang)** · `09` Design-System.

Größen: **S** ≤ 2 Tage · **M** 3–5 Tage · **L** 1–2 Wochen (eine fokussierte Entwicklerin oder ein Agent mit Kritik-Schleifen). 🔐 = Sicherheits-Kritik Pflicht. 🎨 = Design-Kritik Pflicht.

---

## 0. Priorität ab 2026-12-14: PassReach als Hauptsystem

Entscheidung des Projektinhabers am 2026-12-14: Nach dem Alpha-Sprint haben die Arbeiten Vorrang, die PassReach zum täglich genutzten Hauptsystem machen (selbst gehostet, nur im eigenen Tailnet). Sie stehen vor den übrigen Schüben aus §10. Bis sie erledigt sind, bleibt der bisherige Passwortmanager in Gebrauch und wird verschlüsselt exportiert gesichert. Die Reihenfolge folgt der Rangfolge aus §2.4: Datenerhalt und Sicherheit zuerst.

| Rang | Paket | Inhalt | Warum für den Hauptbetrieb nötig |
|---|---|---|---|
| H-1 🔐 | Lokale Speicherung | Replikat, ausstehende Änderungen (Outbox) und Sync-Stand in `pr-store` (SQLite nativ, IndexedDB in der Extension), verschlüsselt nach `08` §10; Tresor öffnet offline; nichts geht beim Neustart verloren | Heute vergisst die Extension das Konto beim Neustart, ungesyncte Änderungen gehen verloren |
| H-2 🔐 | Import und Export | Bitwarden-JSON-Import (unverschlüsselt und passwortgeschützt) in `pr-import` mit Abbildung aller Item-Typen und Bericht über Nichtübernommenes; verschlüsselter Vollexport aus PassReach (`age` oder eigenes Format nach `08`) und Wiedereinspielen; CLI `passreach import/export` | Umzug ohne Abtippen; eigene Sicherung unabhängig vom Server |
| H-3 | Server-Sicherung und Betrieb | `passreachd backup`/`restore` (konsistenter SQLite-Snapshot, verschlüsselt), Sicherungsplan, systemd-Unit, Betrieb hinter `tailscale serve`; Prüfung, dass eine Sicherung sich wieder einspielen lässt | Ein einzelner Server ohne Sicherung ist ein Datenverlust-Risiko |
| H-4 🔐 | Extension-Sicherheit | Sicherheitskritik und Korrektur von Ausfüllen (Ursprung, Frames, Weiterleitungen), Server-Signaturprüfung im Client, KDF in eigener verworfener Instanz (ADR 0304/0544), Account Secret Key im Schlüsselbund, Serverschlüssel verpackt | Lecks entstehen am Gerät; das ist ungeprüfter Sprint-Code |
| H-5 | CLI-Sitzung | Kurzlebige Sitzung, damit `passreachd` mit Standard-Ratenlimits läuft | Bedienbarkeit, keine Aussperrung |
| H-6 | Formatstabilität | G0 (Einfrieren von Spezifikation und Verträgen) und eine Migrationsregel: jede spätere Formatänderung bringt eine getestete Migration mit | Ein heute angelegter Tresor muss lesbar bleiben |

**Testphase ab 2026-12-16 (Entscheidung des Projektinhabers):** Der Projektinhaber testet PassReach zuerst im Alltag (Anleitung `docs/TESTING.md`). Offene Entscheidungen behalten bis dahin ihre Standardwerte; die Härtungsrunde (Kritiken der Sprint-Pakete, T-01, T-02, Fuzzing, offene Majors aus H-1 bis H-6) und G0 folgen nach den ersten Testergebnissen. Fehler und Befunde aus dem Test werden gesammelt und zusammen mit der Härtung behoben.

Nicht in dieser Liste und weiterhin offen: Mobil-App (Welle B), Pairing über Postfach, Anhänge auf dem Server. Bis dahin bleibt für das Telefon der bisherige Passwortmanager nötig.

---

## 1. Wellen, Phasen, Prüfpunkte

| Welle | Phase | Ziel | Prüfpunkt |
|---|---|---|---|
| **A** (alles außer Android) | 0 Fundament | Werkzeuge, Repo, Spezifikation, Vorab-Tests, Verträge mit Attrappen, Design-Grundlage | **G0:** Spec + CDDL + Vektor-Gerüst eingefroren; Attrappen-Client läuft als WASM; Attrappen-Server läuft; Musterbuch der Oberfläche abgenommen |
| A | 1 Durchstich | Echte Krypto, Server, CLI Ende-zu-Ende; Oberflächen-Schalen | **G1:** Zwei CLI-Geräte: Konto, Pairing, Offline-Konflikt, Snapshot; Angriffs-Server T-01 vollständig erkannt; 24-h-Dauerlauf ohne Abweichung |
| A | 2A Extension | Extension für Chromium und Firefox alltagstauglich, CLI vollständig | **G2A:** Paritätsmatrix `07` §1 (✅-Zeilen) erfüllt; UX-Messlatte `07` §3 erfüllt; Bitwarden-Import; 4 Wochen Alltag ohne Datenverlust |
| A | 3 Betrieb & Härtung (läuft ab G1 parallel) | Installationspaket, Sicherung, Zwei-Knoten, Rotation, Recovery, Fuzzing, reproduzierbare Builds, Signaturen | **G3:** Wiederherstellung und Umschaltung automatisiert getestet; Sicherheitsnachweise in CI |
| **B** | 2B Android | Android-App | **G2B:** Kriterien `04` §7.3 |
| — | 4 Teilen | Geteilte Tresore, Kontakte | **G4:** Familientest mit drei Konten |
| — | 5 Release 1.0 | Externes Audit, Veröffentlichung | **G5** |

Welle B beginnt frühestens nach G1. Sie braucht nur `pr-client` und die Design-Tokens. Vor ihrem Start werden die Android-Pakete (§9) auf dieselbe Detailtiefe gebracht wie die Pakete der Welle A.

## 2. Arbeitsweise

### 2.1 Parallelität
- Ein Arbeitspaket = ein Branch in eigenem Git-Worktree = ein Agent (oder eine Person). Jedes Paket nennt seinen **Besitz** (Verzeichnisse). Gleichzeitig laufende Pakete haben disjunkten Besitz.
- **Eingefrorene Verträge** ab G0: `spec/`, die öffentliche API von `crates/pr-client`, `spec/api.md`, `design/tokens.json`. Änderungen nur über ein eigenes **Änderungspaket (SCR-nn)**: Begründung, betroffene Pakete, angepasste Vektoren; es wird vor allen anderen Paketen eingemischt.
- **Gespeicherte Formate** (ADR 0699): Jede lokal oder auf dem Server gespeicherte Struktur trägt eine Formatversion. Jede Änderung an einem gespeicherten Format bringt eine **getestete Migration** mit (neuer Schritt in der geordneten Liste `MIGRATIONS`, Test gegen eine Fixture der Vorversion); Migrationen laufen beim Öffnen in einer Transaktion, eine neuere oder fremde Datei wird unverändert abgelehnt. Was ab G0 eingefroren ist und wie `just g0-freeze` das prüft, steht in `docs/G0-freeze.md`.
- Attrappen zuerst: `FakeClient` (Beispieltresor mit 200 Einträgen aller Typen, Konflikt, ausstehende Änderungen, alle Statuszustände) und Attrappen-Server. Oberflächen und Sync-Engine hängen so nie am langsamsten Strang.
- Integration: jedes Paket wird nach bestandener Kritik sofort auf `main` eingemischt (Rebase, linear). Die Gate-Szenarien laufen in CI bei jedem Merge.

### 2.2 Bau → Kritik → Korrektur (für jedes Paket verpflichtend)
1. **Bau.** Der Bau-Agent erhält: Paketkarte, die genannten Abschnitte aus `03`/`08`/`09`, den Besitz. Er schreibt Code **und** Tests und erfüllt die Fertig-Kriterien (2.3).
2. **Kritik.** Ein frischer Kritik-Agent ohne Kenntnis der Bau-Überlegungen erhält Paketkarte, Spezifikationsabschnitte und den Diff. Er **führt alles selbst aus** (Build, Tests, bei Oberflächen die App) und versucht aktiv, das Ergebnis zu brechen. Befunde mit Stufe: *Blocker* (Ziel verfehlt, Sicherheitsproblem, Datenverlust), *Wesentlich* (Abweichung von Spec/Design, fehlender Test, schlechte Bedienbarkeit), *Klein*.
   - 🔐-Pakete: zusätzlich **Sicherheits-Kritik** gegen `02` (welche Z-Ziele betroffen; neue Angriffsfläche; Fehlerpfade schließen zu; keine Geheimnisse in Logs; Konstantzeit; Erweiterung von T-01 um passende Angriffe).
   - 🎨-Pakete: zusätzlich **Design-Kritik** anhand von Bildschirmfotos beider Themen (automatisch per Playwright erzeugt) gegen die Prüfliste `09` §11 und **Bedien-Kritik**: Der Agent spielt die Abläufe aus `07` §4 durch und misst gegen `07` §3.
3. **Korrektur.** Der Bau-Agent behebt alle Blocker und Wesentlichen. Zurück zu 2.
4. **Ende** der Schleife, wenn eine Kritik-Runde keine Blocker und keine Wesentlichen mehr findet. Nach vier Runden ohne Ende entscheidet der Koordinator: Paket teilen, Spec ändern (SCR) oder Ziel als bewusste Abweichung in `docs/adr/` festhalten.
5. **Phasen-Kritik** an jedem Prüfpunkt: ein Paritäts-Kritiker geht die Matrix `07` §1 Zeile für Zeile durch und vergleicht das Verhalten auf den Testseiten (T-03) mit dem dokumentierten Verhalten von Bitwarden; ein Stabilitäts-Kritiker wertet Dauerlauf und Absturzberichte aus.

### 2.3 Fertig-Kriterien (jedes Paket)
- Build und alle Tests grün (`just ci`); betroffene Testvektoren grün auf nativ **und** WASM.
- `cargo clippy -D warnings`, `cargo fmt --check`, `cargo deny check`, keine neue Abhängigkeit ohne Eintrag in `supply-chain/` (cargo-vet) bzw. Begründung; für die Extension: `npm ci --ignore-scripts`, Lockfile unverändert außer begründet.
- Kern-Crates: `#![forbid(unsafe_code)]`, kein `unwrap`/`expect`/`panic!` außerhalb von Tests (Clippy-Lints), Zeilenabdeckung ≥ 85 % (`pr-crypto`, `pr-format`, `pr-vault`, `pr-account`: ≥ 90 %).
- Öffentliche Funktionen dokumentiert; Nutzertexte in Deutsch und Englisch.
- Der Merge-Request nennt betroffene Ziele aus `02` und Abweichungen von der Spezifikation (keine ohne SCR).

### 2.4 Entscheidungen ohne Rückfrage
Agenten entscheiden Unklarheiten selbst nach dieser Rangfolge: Sicherheit (Ziele aus `02`) vor Datenerhalt vor Einfachheit der Bedienung vor Einfachheit des Codes vor Funktionsumfang. Jede solche Entscheidung wird als kurzer Eintrag in `docs/adr/NNNN-titel.md` festgehalten. Rückfrage an den Projektinhaber **nur** bei: Abweichung von einer getroffenen Entscheidung in `06` Teil A, Handlungen nach außen (veröffentlichen, registrieren, Geld ausgeben, Konten anlegen), oder wenn ein Sicherheitsziel aus `02` nicht erreichbar scheint.

### 2.5 Was „sicher und stabil“ heißt (Bedingung für jeden Prüfpunkt)
- **Lange Läufe** (24-h-Dauerlauf, Fuzzing über Stunden) laufen als Nachtlauf auf dem Entwicklungsrechner oder einem eigenen Runner (`just soak`, `just fuzz-long`); ihr Bericht wird ins Repo geschrieben. In der gehosteten CI läuft je Merge eine Kurzfassung (10 Minuten Dauerlauf, 5 Minuten je Fuzz-Ziel); die langen `pr-crypto`-Läufe nur, wenn sich `pr-crypto` oder seine Abhängigkeiten ändern, und jede Nacht (ADR 0701).
- **Dauerlauf (T-02):** 3 Clients, zufällige Operationen (anlegen, ändern, löschen, offline gehen, Prozess töten, Server neu starten), 24 Stunden: am Ende gleicher `state_root` auf allen Geräten, kein verlorener Feldwert, kein Absturz.
- **Angriffs-Server (T-01):** alle Szenarien werden erkannt und führen zum Zustand „Server nicht vertrauenswürdig“, nie zu Datenübernahme.
- **Absturzfreiheit:** Fuzzer laufen ohne Fund (Dauer je Prüfpunkt in den Paketen); keine Panik im Kern unter Fehleingaben.
- **Wiederanlauf:** Prozess-Abbruch an jeder Stelle eines Schreibvorgangs hinterlässt einen konsistenten lokalen Speicher (Kill-Tests).

## 3. Voraussetzungen auf dem Entwicklungsrechner (F-00)

Stand der Prüfung am 2026-12-11: vorhanden sind Node 26, npm, bun, Docker, sqlite3, Python 3, Google Chrome. **Es fehlen:** Rust (rustup, cargo), `wasm32-unknown-unknown`, `wasm-bindgen-cli`, `binaryen` (wasm-opt), `just`, `cargo-nextest`, `cargo-deny`, `cargo-audit`, `cargo-vet`, `cargo-fuzz` (braucht nightly), `cargo-llvm-cov`, Firefox, Playwright-Browser, `web-ext`, Tailscale-Client.
F-00 installiert diese Werkzeuge (Homebrew bzw. `cargo install --locked`) und schreibt `docs/dev-setup.md` sowie ein `justfile` mit den Befehlen `setup`, `ci`, `test`, `vectors`, `ext-dev`, `ext-test`, `soak`. Die Installation von Rust wurde am 2026-12-11 vom Projektinhaber einmal abgelehnt; F-00 braucht daher seine Freigabe.

## 4. Phase 0 — Fundament

**F-01 · Repo und CI** (M · Besitz: Repo-Wurzel, `.github/`)
- Liefert: Monorepo nach `04` §2 (zusätzlich `design/`, `crates/pr-sigil`, `tools/`, `tests/sites`), Cargo-Workspace mit leeren Crates, `rust-toolchain.toml` (feste stabile Version), Lizenzdateien nach D-01 mit SPDX-Köpfen und `reuse lint`, `SECURITY.md`, `CONTRIBUTING.md` (DCO), `CODE_OF_CONDUCT.md`, README mit Platzhalter für Logo.
- CI (GitHub Actions, alle Actions per Commit-SHA gepinnt, minimale Rechte, keine Geheimnisse in Build-Jobs): fmt, clippy, nextest, deny, audit, Abdeckung, WASM-Build, Extension-Build und -Lint, Vektoren nativ+WASM.
- Abnahme: `just ci` lokal und in CI grün auf dem leeren Workspace; Branch-Schutz auf `main`.

**F-02 🔐 · Spezifikation v1-Entwurf** (L · Besitz: `spec/`)
- Zwei Schritte: **Entwurf** sofort (parallel zu den Vorab-Tests, damit F-04/F-05 beginnen können), **Einfrieren** erst an G0, nachdem die Ergebnisse von F-03b, c, e, f eingearbeitet sind. Bis dahin tragen die betroffenen Strukturen den Vermerk „vorläufig“.
- Liefert `spec/protocol.md` (aus `03` + `08`), `spec/api.md` (aus `08` §8 mit vollständigen Feldlisten), `spec/cddl/*.cddl` für jede Struktur, `spec/labels.md`, `spec/errors.md`, `spec/threat-model.md`.
- Abnahme: Jede in `08` genannte Struktur hat CDDL und mindestens ein gültiges und drei ungültige Beispiele in `spec/vectors/`; ein Skript validiert alle Beispiele gegen die CDDL; Sicherheits-Kritik bestätigt die Tabelle `02` §6 Zeile für Zeile.

**Vorab-Tests** (je S–M · Besitz: `spikes/<id>/` · Ergebnis jeweils eine Entscheidungsnotiz in `docs/adr/` und Messwerte)
| ID | Frage | Entscheidungsregel |
|---|---|---|
| F-03a 🔐 K-01 | `ml-kem` (RustCrypto) oder `libcrux-ml-kem` als Primärimplementierung | Beide müssen für nativ und wasm32 bauen und ACVP/Wycheproof bestehen. Primär wird die mit besserem Ergebnis im Timing-Test (dudect-artig, 10⁶ Messungen); die andere wird Test-Orakel |
| F-03b 🔐 K-02 | Composite-Signatur RFC 10073 (ML-DSA-87 + ECDSA-P-384) als eigener Klebe-Code | Muss die RFC-Testvektoren bestehen; ML-DSA im „hedged“-Modus; Signaturgröße und Zeiten in WASM messen (Ziel Prüfen < 30 ms) |
| F-03c 🔐 K-03 | `seal_to`: HPKE mit MLKEM1024-P384 oder Rückfall-Konstruktion | Regel aus `08` §2 |
| F-03d K-04 | Argon2id: Zeiten für m = 64/128/256 MiB, t = 3, p = 1 in WASM (Chrome, Firefox) und nativ | Standardwert = größter m, der auf dem langsamsten Ziel (Extension-Worker auf Referenz-Laptop) ≤ 1,5 s bleibt; nie unter 64 MiB |
| F-03e 🔐 K-05 | AEAD mit Schlüsselbindung nach `08` §2 | Konstruktion gegen bekannte Partitioning-Oracle-Angriffe begründen; wenn Zweifel bleiben: AES-256-GCM-SIV |
| F-03f K-06 | Deterministisches CBOR: `minicbor` oder `ciborium` + eigene Kanonisierung | Kriterien: `no_std`-fähig, strikter Decoder, kleine WASM-Größe; Fuzz-Ziel 1 h ohne Fund |
| F-03g 🔐 BX-1 | Schlüsselhaltung in der Extension über Worker-Neustarts | Messen: Lebensdauer Worker/Event-Page; `storage.session`-Verhalten; Offscreen-Dokument (Chrome). Gewählt wird die Variante, bei der kein einzelner Speicherort den URK im Klartext hält und ein Neustart des Workers nicht sperrt; Firefox: URK nur im Speicher der Event-Page, Keepalive solange entsperrt; Neustart der Event-Page sperrt, PIN entsperrt neu (ADR 0310, SCR-06) |
| F-03h BX-2 | Feldmarke → Popup: `action.openPopup()` aus Nachricht eines Content-Scripts in Chrome und Firefox; Verhalten der Marke in Shadow-DOM, iframes, bei Überdeckung | Wenn nicht möglich: Marke zeigt Tastenkürzel-Hinweis und setzt Badge am Symbol |
| F-03i BX-3 | Passkey-PRF-Entsperren mit Server-Hostname als RP-ID | Wenn in einem Browser nicht möglich: dort nur PIN |

**F-04 · Client-API-Vertrag und Attrappe** (M · Besitz: `crates/pr-client`, `crates/pr-wasm`)
- Liefert die vollständige öffentliche API nach `04` §3.1 als Rust-Traits und Typen, ergänzt um: `sigil(kind, key)`, `home_seal()`, `autofill.classify(origin, item)` (Treffer/Verwandt/Kein Bezug), `pending_save.*`, `health.report()`, `history(item_id)`, `conflicts.*`, `templates.list()`, Ereignis-Strom `events()` (Zustandswechsel, Sync-Fortschritt).
- `FakeClient` mit dem Beispieltresor aus 2.1; WASM-Bindings (wasm-bindgen, TypeScript-Typen werden erzeugt).
- Abnahme: Eine API-Testsuite (`pr-client/tests/contract/`) läuft gegen den Fake; dieselbe Suite muss später die echte Implementierung bestehen. Beispielseite lädt das WASM und listet den Fake-Tresor.

**F-05 · Server-API-Vertrag und Attrappe** (M · Besitz: `tools/mock-server`)
- Liefert einen In-Memory-Server, der alle Endpunkte aus `spec/api.md` bedient, ohne Signaturen zu prüfen, mit Schaltern für Fehler (Latenz, Abbruch, `HeadMoved`, `SnapshotRequired`).
- Abnahme: Vertragstests (`tests/api-contract/`) grün gegen die Attrappe; dieselben Tests später gegen `passreachd`.

**F-06 · Vektor-Gerüst** (S · Besitz: `spec/vectors`, `tools/vectors`) — JSON-Format, Läufer für nativ, Node-WASM und Browser-WASM (Playwright). Abnahme: Beispielvektor läuft auf allen dreien in CI.

**D-01 🎨 · Design-Tokens und Musterbuch** (M · Besitz: `design/`, `apps/extension/src/ui/`)
- Liefert `design/tokens.json` nach `09` §2–§4, Generator für CSS-Variablen und Terminal-Farben; Schrift-Teilmengen (Latin + Latin-Extended) als WOFF2; Symbol-Sprite; die Bausteine aus `09` §6 als Preact-Komponenten; ein **Musterbuch** (statische Seite) mit jedem Baustein in jedem Zustand, in beiden Themen.
- Abnahme: axe ohne Verstöße; Lint verbietet Hex-Farben und Pixelwerte außerhalb der Tokens; Design-Kritik gegen `09` §11.

**D-02 · `pr-sigil`** (S · Besitz: `crates/pr-sigil`) — Algorithmus `09` §5 mit SVG- und Braille-Ausgabe, Heimsiegel. Abnahme: 20 feste Vektoren (Eingabe → SVG-Hash); Verteilungstest über 100 000 Domainnamen (Kollisionsrate und Gleichverteilung der Kachelfarben dokumentiert). Siegel sind Wiedererkennung, kein Sicherheitsmerkmal.

**I-01 · Sprachen** (S · Besitz: `i18n/`) — Fluent-Dateien de/en, Lader für Rust und TypeScript, CI-Prüfung auf fehlende Schlüssel und auf Regeln aus `09` §6.7 (keine Ausrufezeichen, Begriffsliste).

**F-07, F-08** — Bedrohungsmodell im Repo (in F-02 enthalten); Android-Signaturschlüssel und Entwicklerregistrierung (Aufgabe des Projektinhabers, nötig erst für Welle B).

## 5. Phase 1 — Durchstich

### 5.1 Strang Kern
**C-01 🔐 · `pr-crypto`** (L · nach F-03a–e)
- Liefert die Funktionen aus `08` §2 hinter Traits; Schlüsseltypen ohne `Clone`/`Debug`-Ausgabe, mit `zeroize`; Argon2id; HKDF; Zufall über `getrandom`.
- Tests: ACVP/Wycheproof für jedes Primitive; eigene Vektoren für `aead_seal`, `seal_to`, `sign`; Differentialtests gegen die Orakel-Implementierung (10 000 Zufallsfälle); Negativtests (jedes veränderte Byte führt zu `Error::Decrypt` bzw. `BadSignature`); Timing-Test in CI.
- Abnahme: Vektoren identisch auf nativ, Node-WASM, Browser-WASM.

**C-02 🔐 · `pr-format`** (M · nach F-02, F-03f) — Typen und (De-)Kodierung für alle Strukturen; strikte Decoder für äußere, erhaltende Decoder für innere Strukturen. Tests: Round-Trip; Ablehnungsvektoren; Property-Test „dekodieren∘kodieren = Identität“; Fuzzer je Struktur. Abnahme: 1 h Fuzzing ohne Fund; unbekannte innere Schlüssel überleben einen Round-Trip byteidentisch.

**C-03 🔐 · `pr-account`** (L · nach C-01, C-02) — Passwort-Umschlag mit Untergrenzen und Verankerung über `pw_envelope_hash` in der Kontokette (kein „höchster gesehener Wert“, SCR-01); Account Secret Key (Erzeugung, Base32 mit Prüfsumme, QR-Nutzlast); Schlüssel-Umschlag (`08` §3.2); Kontokette mit Gerätesignaturen und den Ausnahmen nach `08` §3.3 (anlegen, anhängen, vollständig und inkrementell prüfen, Fork-Erkennung); Geräte hinzufügen/widerrufen mit festgehaltenen Köpfen; Notfallkit-Daten; Bausteine der Rotation. Tests: Vektoren für jede Kettenmanipulation (Signatur, Reihenfolge, Lücke, Fork, fremdes Gerät, Downgrade der KDF-Parameter). Abnahme: alle Manipulationen ergeben typisierte Fehler. **Übergabe aus C-02 (ADR 0521):** `pr-account` prüft die Regelteile, die `tools/vectors/handed-off-rules.json` C-03 zuweist — Regeln `chain-current-ik`, `chain-signer-valid`, `chain-device-unique`, `chain-revoke-target`, `chain-signature`, `chain-page-linked` (`prev_hash`), `chain-head-hash` (Kopf-Hash), `chain-rotation-order` (Verlaufsteil), `create-account-genesis`, `envelope-update-entry`, `recovery-update-entry`, `rekey-entry` (Umschlag-Hashes), `rekey-atomic` (`prev_hash`), `restore-envelope` (Hash) — und weist die Vektoren `BootstrapResponse/old-ik-after-rotation`, `ChainListResponse/{old-ik-after-rotation, second-rotation-old-genesis-ik, revoked-device-signs, revoked-id-readded, revoke-unknown-device, wrong-device-key, signature-in-hash-link, head-hash-over-signed}`, `SignedChainEntry/{genesis-wrong-ik-signature, rotate-new-ik-not-signing}`, `EnvelopeUpdateRequest/hash-mismatch`, `RecoveryUpdateRequest/hash-mismatch`, `RestoreUploadRequest/key-envelope-mismatch` ab; Teile ohne Vektor bekommen eigene Tests. Nachweis: `crates/pr-account/handed-off-coverage.json` (Format: `tools/vectors/README.md`), sonst schlägt `just vectors` fehl, sobald die Kiste von `pr-format` abhängt.

**C-04 🔐 · `pr-vault`** (L · nach C-01, C-02) — Item-Modell und Vorlagen (`templates/*.toml`); Records; Commits bauen und prüfen nach `08` §4; `state_root`; Merge nach der Tabelle in `08` §5; Tombstones und Bereinigung; beschädigte Items (Autorenfehler) getrennt von Serverfehlern; gemischte Epochen. Tests: Property-Tests für die vier Merge-Eigenschaften; Vektoren für jede Commit-Manipulation (falscher Vorgänger, Lücke, falscher `state_root`, Record vertauscht, widerrufenes Gerät, nicht berechtigter Autor). **Übergabe aus C-02 (ADR 0521):** `pr-vault` prüft die Regelteile, die `tools/vectors/handed-off-rules.json` C-04 zuweist — Regeln `commits-consecutive` (`parent_hash`), `commits-head-hash` (Kopf-Hash), `commits-records-match` (`record_hash`), `push-records-match-ops` (`record_hash`, auch in `VaultGenesis`, `CreateVaultRequest`, `CreateAccountRequest`) — und weist die Vektoren `CommitsResponse/parent-hash-over-signed`, `CommitsResponse/head-hash-over-signed`, `CommitPushRequest/record-hash-mismatch` ab; Teile ohne Vektor bekommen eigene Tests. Nachweis: `crates/pr-vault/handed-off-coverage.json`, sonst schlägt `just vectors` fehl, sobald die Kiste von `pr-format` abhängt.

**C-05 · `pr-store`** (M · nach C-02) — Trait `Store` und zwei Implementierungen: SQLite (nativ) und IndexedDB (WASM). Tabellen nach `08` §10. Tests: gemeinsame Testsuite für beide; Kill-Tests (Abbruch nach jedem Schreibschritt, danach konsistent); 50 000 Records laden < 1 s nativ.

**C-06 · `pr-sync`** (L · nach C-03–C-05, F-05) — Trait `Transport` mit `reqwest`/`rustls` (nativ) und `fetch` (WASM); Server-Signaturprüfung; Pull/Push mit Compare-and-Swap und Wiederholung; Outbox; Snapshot (seitenweise); Basis nachladen; „Server im Rückstand“ mit Nachreichen und bewusstem Neu-Ankern (`08` §4.7); Endpunkt-Liste mit Umschaltung; Ereignisstrom. Tests gegen die Attrappe: jede Fehlerschaltung; Simulation mit 3 Geräten und 10 000 Zufallsschritten (deterministischer Seed) → Konvergenz und kein Verlust.

**C-07 🔐 · `pr-client`** (L · nach C-06) — Echte Implementierung hinter dem Vertrag aus F-04: Zustandsmaschine (kein Konto → gesperrt → entsperrt → „Server nicht vertrauenswürdig“), Einrichtung, Pairing nach `08` §7.1, Notfallkit-Login nach `08` §7.2, Entsperrwege, Suche (einfacher Speicherindex; Ausbau in C-13), Ereignisse. Abnahme: Vertrags-Testsuite aus F-04 grün; Speicherrückstands-Test (nach `lock()` kein URK und kein Item-Klartext im Prozessabbild, nativ). Pflichten aus ADR 0304/0544 (Argon2id, C-01-Kritik Runde 1): (a) native Clients rufen `pr_crypto::argon2id` auf; im Browser läuft Argon2id nie über `pr-crypto` im Kern, sondern nur über das Modul `kdf-wasm` (auf wasm32 ist `argon2id` hinter dem Cargo-Feature `wasm-kdf`, das nur `kdf-wasm` einschaltet; `just crypto-feature-gate` prüft das); (b) Entsperr-Budget nach `07` §3: Master-Passwort-Entsperren unter 2 s, gemessen von der Eingabe bis zum angezeigten Tresor auf dem Referenzgerät (KDF bis 0,9 s unter Volllast, Rest ≈ 1,1 s für Kern laden, Kette prüfen, Umschlag öffnen, Tresor entschlüsseln), Messwerte im Abnahmebericht; (c) ein Speicherfehler der KDF erscheint als „zu wenig Speicher“, nie als „falsches Passwort“.

### 5.2 Strang Server
**S-01 · Gerüst** (M) — `passreachd`: axum, Konfiguration (TOML, Umgebungsvariablen, `LoadCredential`), Unix-Socket und TCP, strukturierte Logs ohne Geheimnisse (Test: Log-Ausgabe eines kompletten Szenarios enthält keine Tokens/Schlüssel), `/v1/health`, `/v1/server` mit Server-Identität (erzeugt beim ersten Start), Antwort-Signatur-Schicht. Abnahme: startet unter der systemd-Sandbox aus `04` §9.5.

**S-02 · Speicher** (M) — Schema und Migrationen nach `04` §4.3 (angepasst: Tabellen `commits`, `records`, `record_archive`), Trait `Storage`, `BlobStore` (Dateisystem, inhaltsadressiert). Tests: Migration vor/zurück; gleichzeitige Schreiber.

**S-03 · Einladung, Pairing-Postfach, Bootstrap** (M · nach S-02) — Einladungen (einmalig, 7 Tage), Pairing-Endpunkte und `GET /v1/account/bootstrap` laut `08` §8. Die Kontoanlage (`POST /v1/accounts`) gehört zu S-06, weil sie Ketten- und Commit-Prüfung braucht. Abnahme: Vertragstests.

**S-04 🔐 · Anmeldung und Sitzungen** (M) — Challenge, Gerätesignatur, Notfallkit-Weg mit `enroll_token`, Abmelden, Widerruf wirkt sofort. Tests: Wiederholung einer Nonce, abgelaufen, falsches Gerät, widerrufen.

**S-05 🔐 · Kontokette** (M) — Annehmen mit Prüfung (Signatur, `seq`, `prev_hash`), Umschlag ändern, Rotation atomar. Tests: jede ungültige Variante wird abgelehnt, nichts wird teilweise geschrieben.

**S-06 🔐 · Tresor-Commits und Kontoanlage** (L · nach S-03, S-05, C-04) — Kontoanlage mit Prüfung von Genesis und Gründungs-Commits; Annahme nachgereichter Commits (`08` §4.7); Commit-Annahme mit allen Prüfungen aus `08` §4.4 in einer Transaktion; Commits/Records ausliefern; Snapshot (gestreamt); Basis-Records; Aufräumen nach Fristen; Kontingente. Tests: 100 gleichzeitige Commits auf einen Tresor → genau einer je Runde gewinnt, Kette bleibt lückenlos; 50 000 Items Snapshot < 5 s lokal.

**S-07 · Ereignisse** (S) — SSE laut `08` §8, höchstens 5 Verbindungen je Gerät. Abnahme: Ereignis < 1 s nach Commit.

**S-08 🔐 · Schutzmaßnahmen** (M) — Rate-Limits nach `08` §8, Sperrzeiten, Größenlimits, Audit-Ereignisse (Anmeldung, Fehlversuch, Gerät neu/widerrufen, Umschlag geändert, Rotation), Sicherheits-Header. Tests: Brute-Force wird gebremst; Audit vollständig.

### 5.3 Strang Admin, CLI, Tests
**A-01 · `passreach-admin` Grundbefehle** (M) — lokaler Admin-Socket mit Prüfung der Unix-Benutzerkennung; `init` (Assistent), `invite create` (QR im Terminal), `status`, `accounts list|disable|quota`. Gestaltung nach `09` §7.
**A-02 · Sicherung** (M) — `backup now|verify|restore`: SQLite-Online-Backup + Blobs + Server-Identität in ein Archiv, mit `age` (PQ-Empfänger) verschlüsselt. Abnahme: Sicherung erstellen, danach weitere Änderungen von zwei Clients, dann Wiederherstellung in ein leeres Verzeichnis: Die Clients erkennen „Server im Rückstand“, reichen ihre Änderungen nach und alle Geräte konvergieren.
**A-03 · `doctor`** (S) — Prüfungen aus `04` §4.5; jede Meldung nennt die Abhilfe.

**L-01 · CLI Grundumfang** (M · nach C-07) — `setup`, `pair`, `unlock`, `lock`, `ls`, `search`, `get`, `add`, `edit`, `rm`, `sync`, `devices`, `status`, `doctor`; Agent-Prozess mit Unix-Socket (Prüfung der Benutzerkennung, Timeout); `--json`; Gestaltung nach `09` §7.

**T-01 🔐 · Angriffs-Server** (L) — in zwei Teilen: **T-01a** (nach F-05, C-02) baut `tools/evil-server` als Zwischenschicht, die CBOR-Antworten gezielt verändert, und prüft sie gegen aufgezeichnete Beispielantworten; **T-01b** (nach C-07, S-06, zusammen mit T-02) führt jeden Angriff gegen echten Client und Server aus. Schaltbare Angriffe: KDF-Parameter senken · Umschlag tauschen · Ketteneintrag fälschen/weglassen/umsortieren · Fork der Kette · fremdes Gerät einfügen · Commit weglassen · alten Kopf ausliefern (Rollback) · Fork der Commit-Kette · Record tauschen (gleiches Item alte Revision, anderes Item, anderer Tresor) · falscher `state_root` · Commit eines widerrufenen Geräts · falsche Server-Identität · Antwort ohne/mit falscher Signatur · Pairing-Postfach manipulieren (Schlüssel tauschen, eigenes Übergabepaket unterschieben) · Bootstrap-Daten fälschen · Server-Rückstand mit abweichendem Hash vortäuschen · Commit mit unlesbarem Record (muss als Autorenfehler enden, nicht als Sperre) · Snapshot unvollständig · überlange/kaputte CBOR-Antworten. Jeder Angriff ist ein benannter Testfall mit erwartetem Client-Fehler.
**T-02 · Ende-zu-Ende und Dauerlauf** (M · nach L-01, S-06) — Szenarien G1 als Skripte mit 2–3 CLI-Clients gegen `passreachd` in Containern; Dauerlauf nach 2.5.
**T-03 · Testseiten** (M · ohne Abhängigkeit, Besitz `tests/sites/`) — selbst geschriebene statische Seiten, lokal ausgeliefert unter mehreren Hostnamen: mindestens 60 Formulare (dazu **T-03b**: 20 weitere Seiten, die ein anderer Agent schreibt und die den Bau-Agenten von E-05 nicht gezeigt werden) (klassisch, mehrstufig, SPA mit History-API, Shadow-DOM, iframes gleich-/fremd-originär, Registrierung, Passwort ändern, Karte, Adresse, TOTP in einem und in sechs Feldern, `autocomplete`-Attribute vorhanden/fehlend/irreführend, deutsch/englisch beschriftet) und 20 Angriffsseiten (Überdeckung, Unsichtbarkeit, Popover-Top-Layer, sandboxed iframe, Subdomain-Verwechslung, Punycode, unsichtbare Zusatzfelder, schnelle Navigation, gefälschter Entsperrdialog). Jede Seite hat eine Erwartungsdatei.

### 5.4 Strang Oberflächen-Schale
**E-00 🎨 · Extension-Schale gegen `FakeClient`** (L · nach F-04, D-01, D-02)
- Liefert: Manifeste für Chromium (Service Worker) und Firefox (Hintergrundskripte), Build mit Vite (ein Bündel je Einstiegspunkt, keine entfernten Skripte, CSP `script-src 'self' 'wasm-unsafe-eval'`), WASM im Hintergrund, typisierter Nachrichtenkanal mit Sender-Prüfung; alle Ansichten aus `09` §6.1–§6.6 mit Attrappendaten: Sperrbildschirm, Popup, Tresor (Seitenleiste und Tab), Einrichtung, Geräte, Einstellungen, Zustand.
- Abnahme: lädt in Chrome und Firefox; Playwright erzeugt Bildschirmfotos aller Ansichten in beiden Themen; Design- und Bedien-Kritik bestanden; Popup-Öffnen nach `07` §3.

**G1** = T-02 grün einschließlich Dauerlauf · T-01 vollständig grün · `passreachd` läuft hinter `tailscale serve` · E-00 abgenommen.

## 6. Phase 2A — Extension und vollständige CLI

**Besitz in Phase 2A.** Jede Kern-Erweiterung besitzt ihre eigene Crate und genau eine neue Datei `crates/pr-client/src/features/<name>.rs` (die Schnittstelle dafür steht seit F-04 im Vertrag). In der Extension: E-02 `src/onboarding/`, E-03 `src/popup/`, E-04 `src/vault/`, E-05 und E-06 `src/content/` + `src/background/fill/` (nacheinander), E-07 `src/generator/`, E-08 `src/unlock/`, E-09 `src/passkeys/`, E-10 `src/data/`. Gemeinsame Bausteine (`src/ui/`, Nachrichtentypen) ändert nur ein eigenes kleines Paket, das zuerst eingemischt wird.

### 6.1 Kern-Erweiterungen
**C-08 🔐 · `pr-match`** (M) — Zuordnung nach `08` §6 mit eingebetteter Public Suffix List (Stand im Build festgehalten, Aktualisierung als eigener Befehl); Formularregeln als Daten; kleine mitgelieferte Liste gleichwertiger Domains. Vektoren: 300 Paare (Origin, URI, Modus → Stufe), darunter `ts.net`, `github.io`, `co.uk`, IDN, Ports, IP.
**C-09 · `pr-import`** (L) — Importer-Trait; Bitwarden JSON/verschlüsseltes JSON/CSV, KeePass KDBX 4, Browser-CSV (Chrome, Firefox, Safari), 1Password 1PUX, LastPass-CSV, CXF; Importplan mit Vorschau (neu, Duplikat, nicht zuordenbar) und Bericht; Export PRX1, CXF, JSON, CSV. Abnahme: Testdateien je Format; Bitwarden-Export mit 2 000 Einträgen: alle Felder, Anhänge-Verweise, Ordner→Tags, TOTP, Passkeys, Historie bleiben erhalten (Feld-für-Feld-Vergleich).
**C-10 · `pr-gen`, `pr-totp`, Zustandsbericht** (M) — Generatoren nach `07` §4.4; TOTP/HOTP/Steam; Stärkeschätzung (zxcvbn-Verfahren, eigene Implementierung oder geprüfte Crate); Bericht schwach/wiederverwendet/alt/ohne zweiten Faktor (eingebettete Liste von Diensten mit 2FA wird nicht in v1 geliefert: Kriterium ist „Login ohne TOTP-Feld und ohne Passkey“).
**C-11 🔐 · Passkey-Authenticator** (L) — WebAuthn-Erstellen und -Anmelden (ES256, EdDSA), Zähler, UV nur nach echter Bestätigung, Speicherung als `passkeys[]`. Prüfen, ob `passkey-rs` (MIT/Apache) als Grundlage taugt; sonst eigene Umsetzung mit `coset`/`ciborium`. Abnahme: Konformitätstests gegen eine Test-Relying-Party (webauthn-rs) für Erstellen, Anmelden, Discoverable Credentials.
**C-12 · Anhänge** (M) — Chunk-Verschlüsselung (64 KiB, STREAM), Upload/Download mit Fortsetzen, Vorschau-Entscheidung (nur Bilder/Text bis 5 MiB in der Oberfläche). Abnahme: 100 MiB mit zwei Abbrüchen; Abschneiden und Umsortieren werden erkannt.
**C-13 · Suche** (M) — Speicherindex über alle Textfelder, Präfix- und Tippfehlertoleranz (Abstand 1 ab 5 Zeichen), Rangfolge (Name > Adresse > Benutzername > Rest; zuletzt benutzt als Verstärker), Filter `#tag`, Typ. Abnahme: 10 000 Einträge < 50 ms je Anfrage im WASM.

### 6.2 Extension
**E-01 🔐 · Hintergrund mit echtem Kern** (M · nach C-07, E-00) — Schlüsselhaltung nach Entscheidung F-03g; Sperren (Leerlauf über `idle`-API, Systemsperre, Browser-Start); Nachrichten-Router: jede Nachricht wird über `sender.id`, `sender.origin`, `sender.frameId`, `sender.tab` geprüft, Tabelle erlaubter Nachrichten je Absenderart. Tests: Worker wird im Test zwangsbeendet → Popup bleibt entsperrt; Nachrichten von Content-Scripts können nur die für sie erlaubten Funktionen auslösen. Argon2id (ADR 0304, 0544; C-01-Kritik Runde 1): nur über `crates/pr-crypto/kdf-wasm` mit `kdf-host.mjs`, eine neue, danach verworfene Instanz je Ableitung, nie über die langlebige Kern-Instanz; in Chromium im Service Worker, in Firefox in einem dedizierten Worker, den die Event-Page startet (nie auf der Event-Page selbst). Abnahme zusätzlich: (a) Rückstandsprüfung im echten Browser-Kontext (Chromium-Service-Worker und Firefox-Worker), nicht nur in Node: Layout-Prüfung vor dem Schreiben des Passworts, null abweichende Bytes zwischen zwei Passwörtern nach dem Löschen; (b) Entsperr-Budget gemessen in beiden Browsern (unter 2 s nach `07` §3, KDF-Anteil getrennt ausgewiesen, auch unter Volllast); (c) die Firefox-Event-Page wird während der KDF nicht beendet (Lebensdauer ≈ 30 s); (d) „zu wenig Speicher“ bleibt getrennt von „falsches Passwort“.
**E-02 🎨 · Einrichtung und Server** (M) — Ablauf `09` §6.5 und `07` §4.1; Einladungslink; Fingerprint-Anzeige; Berechtigungsanfrage für den Server-Origin; Wahl Komfort/Streng (`07` §4.1); Diagnose; Pairing in beide Richtungen; Notfallkit-Druckseite (`08` §11, Gestaltung `09` §8). Abnahme: Bedien-Kritik „zweites Gerät < 2 min“.
**E-03 🎨 · Popup vollständig** (L) — `09` §6.2 mit echten Daten: Treffer-Stufen, Siegelvergleich, Schnellansicht, Befehle, Tastenkürzel, TOTP mit Docht, TOTP-Einrichtung per QR-Code aus der sichtbaren Seite, Kopieren mit Ablauf.
**E-04 🎨 · Tresor vollständig** (L) — `09` §6.3: Liste, Detail, Bearbeiten an Ort und Stelle für alle Vorlagen und Feldarten, Tags, Papierkorb, Archiv, Verlauf, Konflikt-Dialog, Anhänge, Zustand, Geräte mit Widerruf, Einstellungen (darin: Master-Passwort ändern, gleichwertige Domains, Komfort/Streng), Sicherheitsprotokoll, Adresse öffnen, Verlauf des Generators, Meldung „Diese Seite funktioniert nicht“ (speichert die Formularstruktur ohne Werte lokal).
**E-05 🔐 · Erkennen und Ausfüllen** (L · nach C-08) — Content-Script ohne Abhängigkeiten: Felder klassifizieren (Regeldaten aus `pr-match`), Füllen nur auf Befehl des Hintergrunds für genau einen Frame, unmittelbar davor erneute Prüfung (Tab vorn, Origin unverändert, Feld sichtbar, nicht `sandbox`/opak); Login, mehrstufig, Karte, Identität, TOTP; Feldmarke nach `09` §6.4; Kontextmenü-Eintrag, der das Popup öffnet. Abnahme: T-03: ≥ 95 % der 60 bekannten und ≥ 85 % der 20 zurückgehaltenen Formulare (T-03b) korrekt; alle 20 Angriffsseiten ohne Preisgabe.
**E-06 · Speichern und Aktualisieren** (M) — `07` §4.3.
**E-07 🎨 · Generator-Abläufe** (S) — `07` §4.4 einschließlich „Generieren und speichern“ als Entwurf.
**E-08 🔐 · PIN und Passkey-Entsperren** (M) — `08` §10.1; erneute Bestätigung je Eintrag.
**E-09 🔐 · Passkeys im Browser** (L · nach C-11) — Brücke in der Seitenwelt ohne Geheimnisse; Origin ausschließlich vom Browser; rpId gegen die Public Suffix List; nur HTTPS; Permissions-Policy beachtet; opake Origins abgelehnt; Bestätigung im Popup. Tests: die drei Cure53-Szenarien (BWN-14-003/004/005) und CVE-2026-55587 als Angriffsseiten.
**E-10 · Import, Export, Berichte** (M) — Oberflächen zu C-09/C-10; Leck-Abgleich über HIBP-Bereichsabfrage (nur die ersten 5 Zeichen des SHA-1 verlassen das Gerät) als ausdrückliches Opt-in mit Erklärung.
**E-11 · Firefox-Feinschliff** (S) — Seitenleiste, Berechtigungen, AMO-Lint.
**E-12 🔐 · Veröffentlichungskette** (M) — reproduzierbares Zip; Quellpaket und Nachbau-Anleitung für Mozilla; eigener CRX-Schlüssel (offline) für Verified Uploads; keine Store-Schlüssel in CI.
**T-04 · Extension-Tests** (L · läuft ab E-01 mit) — Playwright startet Chromium und Firefox mit geladener Extension gegen T-03 und einen lokalen `passreachd`; Abläufe aus `07` §4 als Tests; Bildschirmfoto-Vergleich; Messskript für `07` §3.
**L-02 · CLI vollständig** (M) — `import`, `export`, `totp`, `gen`, `history`, `restore`, `health`, `attach`, `run --env`, `emergency-kit`; Export im Bitwarden-Format für den Parallelbetrieb auf dem Handy.

**G2A** = Paritäts-Kritik ohne offene ✅-Zeile · Messlatte erfüllt · T-04 und T-01 grün · 4 Wochen Alltagsnutzung.

## 7. Phase 3 — Betrieb und Härtung (ab G1 parallel zu Phase 2A)

| ID | Ergebnis | Abnahme |
|---|---|---|
| O-01 | Installationspaket A: systemd-Unit mit Sandbox, Skript und Anleitung für `tailscale serve`, Beispiel für Tailnet-Zugriffsregeln, Tailnet Lock; Messung des Post-Quanten-Status (Tunnel und TLS) | Neuinstallation nach Anleitung < 30 min; Messwerte dokumentiert |
| O-02 | Container-Abbild (distroless, ohne Root) mit Tailscale-Beispiel | reproduzierbar |
| O-03 | Zwei Knoten: Litestream-Vorlage, Standby nur lesend, `standby promote|demote`, Blob-Abgleich, Gesundheitsendpunkt mit Rolle und Verzug | Umschalttest als Skript; nie zwei Schreiber |
| O-04 | Variante ohne Tailscale: eigenes TLS in `passreachd` (rustls ≥ 0.23.48, optional ACME DNS-01), Vertrauensanker und Pins in CLI | Testaufbau mit Headscale |
| O-05 | Überwachung: Kennzahlen, Alarm über ntfy | Alarm bei absichtlich alter Sicherung |
| O-06 | Monatlicher automatischer Wiederherstellungstest mit Bericht | — |
| A-04 🎨 | `passreach-admin tui` („Hausanzeige“ nach `09` §7) | Design-Kritik anhand von Terminal-Aufzeichnungen |
| R-01 🔐 | Recovery-Code (zweiter Umschlag, Ketteneintrag, Widerruf) | vergessenes Passwort → Zugriff mit Code + Secret Key |
| R-02 🔐 | Geräte-Widerruf mit Schlüsselrotation als wiederaufnehmbarer Ablauf nach `08` §4.8 (`rotation_begin` … `rotation_end`, `PUT /v1/account/rekey`, Grants für verbleibende Geräte, Neuverschlüsselung in Commits), Assistent nach `07` §4.6 | läuft auch gegen T-01; Abbruch an jeder Stelle wird von einem anderen Gerät fortgesetzt; zweites Gerät arbeitet nach der Rotation ohne erneutes Pairing weiter |
| L-03 | SSH-Agent im CLI-Agenten (Schlüssel aus dem Tresor, Bestätigung je Nutzung optional) | `ssh` und `git` gegen Testserver |
| SEC-01 🔐 | Fuzzing aller Parser und der Server-Endpunkte, Korpus in CI | 24 h ohne Fund |
| SEC-02 🔐 | Speicherrückstands-Tests nach Sperren (nativ und Extension) | keine Schlüsselreste |
| SEC-03 🔐 | Timing-Tests der Krypto-Hülle in CI | — |
| SEC-04 | Reproduzierbare Builds (Server, CLI, WASM, Extension) | zwei unabhängige Builds bytegleich |
| SEC-05 🔐 | Release-Signatur: SLH-DSA-Wurzel offline, Release-Schlüssel, signiertes Manifest, `passreach verify-release`; Bewertung minisign 2 | Zeremonie dokumentiert und geprobt |
| SEC-06 🔐 | Gesamt-Review gegen `02`/`03`/`08`; T-01 erweitern | Befundliste leer |
| SEC-07 | Abhängigkeitsprüfung (cargo-vet vollständig, npm minimal) | — |

## 8. Phasen 4 und 5

| ID | Ergebnis | Abnahme |
|---|---|---|
| SH-01 🔐 | Kontakte: Visitenkarte, Pin per Code/QR und Sicherheitsnummer, Anzeige von Schlüsselwechseln | untergeschobener Schlüssel (T-01) erkannt |
| SH-02 🔐 | Geteilte Tresore: Mitglieder-Log, Grants mit `seal_to` + Signatur, Rollen (lesen, schreiben, verwalten) | Injektion/Überschreiben (BW08/09) erkannt |
| SH-03 🔐 | Mitglied entfernen: neue Epoche, Re-Wrap, Verteilung | Entfernter kann Neues nicht lesen |
| SH-04 🎨 | Oberflächen fürs Teilen (Extension, CLI) | Familientest |
| R-03 | Notfallzugriff (optional) | — |
| REL-01 | Externes Audit (Protokoll/Krypto, Extension; später Android) | Bericht veröffentlicht, Befunde behoben |
| REL-02 | Dokumentationsseite (`09` §9), Migration von Bitwarden | — |
| REL-03 | Chrome Web Store, Firefox AMO, Edge; Paketquellen für Server/CLI (Homebrew, deb, Container) | — |
| REL-04 | Regeln für Maintainer, Release-Ablauf, Meldeweg für Sicherheitslücken | — |

## 9. Welle B — Android (Übersicht; Detailkarten vor Start)

N-00 Gerüst und UniFFI-Vorabtest · N-01 Kern einbinden · N-02 Einrichtung, Pairing, Diagnose · N-03 🔐 Entsperren (Keystore, Biometrie, PIN) · N-04 🎨 Tresor-Oberfläche mit Offline-Bearbeitung · N-05 Sync (WorkManager, SSE, optional UnifiedPush) · N-06 Autofill-Dienst · N-07 🔐 Aufrufer-Verifikation · N-08 Speichern/Aktualisieren · N-09 🔐 Credential-Provider (Passkeys) · N-10 Codes, Zwischenablage, Kachel · N-11 🔐 Härtung · N-12 Veröffentlichung (registrierter Schlüssel aus F-08). Abnahmekriterien: `04` §7.3. Gestaltung: `09` §10.

## 10. Abhängigkeiten und Startreihenfolge für die Agenten

```mermaid
flowchart LR
  F00[F-00 Werkzeuge] --> F01[F-01 Repo]
  F01 --> F02[F-02 Spec] & SP[Vorab-Tests F-03a–i] & D01[D-01 Tokens] & D02[D-02 Siegel] & I01[I-01 Sprachen] & T03[T-03 Testseiten]
  F02 --> F04[F-04 Client-Vertrag] & F05[F-05 Server-Vertrag] & F06[F-06 Vektoren]
  SP --> C01[C-01]
  F02 --> C02[C-02]
  C01 & C02 --> C03[C-03] & C04[C-04]
  C02 --> C05[C-05]
  C03 & C04 & C05 & F05 --> C06[C-06] --> C07[C-07] --> L01[L-01] --> T02[T-02]
  C01 --> S01[S-01] --> S02[S-02] --> S03[S-03] & S04[S-04]
  S04 --> S05[S-05] --> S06[S-06] --> S07[S-07] & T02
  F05 & C02 --> T01[T-01]
  F04 & D01 & D02 --> E00[E-00 Schale]
  T02 & T01 & E00 --> G1{{G1}}
  G1 --> E01[E-01] --> E02[E-02] & E03[E-03] & E04[E-04] & E05[E-05]
  G1 --> OPS[Phase 3]
```

**Gleichzeitig lauffähige Gruppen** (jede Zeile = ein Schub paralleler Agenten):
1. F-00 → F-01.
2. F-02 · F-03a · F-03b · F-03c · F-03d · F-03e · F-03f · F-03g · F-03h · F-03i · D-01 · D-02 · I-01 · T-03 (bis zu 14, sinnvoll 6–8 gleichzeitig).
3. F-04 · F-05 · F-06 · C-01 · C-02 (C-01 beginnt, sobald F-03a–e entschieden sind) → **G0** (Spec einfrieren).
4. C-03 · C-04 · C-05 · S-01 · T-01a · E-00.
5. C-06 · S-02 · A-03.
6. C-07 · S-03 · S-04 · A-01.
7. S-05 → S-06 · A-02 · L-01.
8. S-07 · S-08 · T-01b · T-02 → **G1**.
9. E-01 · C-08 · C-09 · C-10 · C-11 · C-13 · O-01 · SEC-01 · SEC-04.
10. E-02 · E-03 · E-04 · E-05 · C-12 · T-04 · L-02 · O-03 · A-04 · R-01.
11. E-06 · E-07 · E-08 · E-09 · E-10 · R-02 · SEC-02 · SEC-03 · SEC-05 · O-02 · O-04 · O-05 · L-03.
12. E-11 · E-12 · O-06 · SEC-06 · SEC-07 → **G2A**, **G3**.

**Kritischer Pfad:** F-02 → C-02 → C-04 → C-06 → C-07 → E-01 → E-05 → G2A. Die riskantesten Stücke sind C-04/C-06 (Merge und Sync), E-05 (Formularerkennung auf dem echten Web) und die Krypto-Vorab-Tests. Darum beginnen T-03 und E-00 so früh wie möglich.

## 11. Zeit

Grobe Schätzung bei 5–8 parallelen Agenten mit Kritik-Schleifen und einem Menschen, der Prüfpunkte abnimmt: G0 nach 2–3 Wochen, G1 nach weiteren 4–6, G2A (ohne die 4 Wochen Alltagsnutzung) nach weiteren 6–8. Welle B etwa 8–10 Wochen. Phase 4 etwa 5 Wochen. Das externe Audit bestimmt den Termin für 1.0. Das ist eine Schätzung, kein Versprechen.

## 12. Größte Risiken und Gegenmaßnahmen

| Risiko | Gegenmaßnahme |
|---|---|
| Junge Post-Quanten-Bibliotheken ändern sich oder zeigen Fehler | Alles hinter Traits; zweite Implementierung als Orakel; Suite-Kennung für Wechsel; externe Prüfung des Klebe-Codes |
| Formularerkennung erreicht auf echten Seiten nicht die Qualität von Bitwarden | Regeln als Daten; Testseiten früh; Alltagsphase mit Fehlermelde-Funktion („Diese Seite funktioniert nicht“ speichert die anonymisierte Formularstruktur lokal zum Einreichen) |
| Schlüsselhaltung im Browser über Worker-Neustarts | Vorab-Test F-03g; schlimmstenfalls häufigeres Entsperren mit PIN |
| Merge-Fehler mit Datenverlust | Property-Tests, Dauerlauf, lokaler Verlauf von 10 Revisionen als Sicherheitsnetz |
| Echte Passwörter liegen ab der Alltagsphase in einem Format, das noch kein externes Audit gesehen hat | Entwurfs-Suite 0 mit garantierter Migration (`08` §1); die CLI schreibt täglich einen verschlüsselten Export; Bitwarden bleibt bis zum Audit als zweite Kopie bestehen |
| Umfang wächst | Paritätsmatrix ist die Grenze für 1.0; alles mit 🔜 bleibt draußen |
| Ein Agent weicht still von der Spezifikation ab | Kritik-Agent ohne Bau-Kontext; Vertrags-Testsuiten; SCR-Pflicht |

## 13. Protokoll der Durchsicht vom 2026-12-11

| # | Befund am bisherigen Plan | Änderung |
|---|---|---|
| 1 | „Mindestens so gut wie Bitwarden“ war nicht messbar | Paritätsmatrix und Messlatte in `07` |
| 2 | Ohne Inline-Menü wäre das Ausfüllen spürbar umständlicher als bei Bitwarden | Feldmarke, die das vertrauenswürdige Popup öffnet (`07` §4.2) |
| 3 | „Exakter Host“ als einzige Regel hätte im Alltag oft nichts gefunden | Stufen Treffer / Verwandt / Kein Bezug (`08` §6) |
| 4 | Einzelsignatur je Record: fast 50 MB Signaturen bei 10 000 Einträgen; Mehrfach-Köpfe und Checkpoint-Wettläufe waren ungeklärt | Lineare Commit-Kette (`08` §4) |
| 5 | Aufräumen alter Daten, lange Offline-Zeiten, widerrufene Geräte waren nicht geregelt | `08` §3.2, §4.3, §4.4 |
| 6 | Ältere Clients hätten Felder neuerer Clients verlieren können | Offenes inneres Schema mit Erhalt unbekannter Daten (`08` §1, §5) |
| 7 | Abhängigkeit von einer HPKE-Crate, die unsere KEM evtl. nicht kann | Rückfall-Konstruktion mit Entscheidungsregel (`08` §2) |
| 8 | Unklar, wie der Kern im Browser speichert und überträgt | Traits `Store`, `Transport`, `Platform` (`08` §10) |
| 9 | Entsperren im Browser nur per Master-Passwort wäre schlechter als Bitwarden | PIN (nur im Arbeitsspeicher) und Passkey-PRF (`08` §10.1) |
| 10 | Keine Testinfrastruktur für die Extension, keine Testseiten | T-03, T-04 |
| 11 | Sprachen, Barrierefreiheit und Gestaltung fehlten | I-01, `07` §3, `09`, D-01, D-02 |
| 12 | Rotation nach Gerätediebstahl kam erst mit dem Teilen | R-01, R-02 in Phase 3 |
| 13 | Arbeitspakete waren Einzeiler | Karten mit Lieferumfang, Tests, Abnahme; Kritik-Schleife (§2.2) |
| 14 | Android blockierte den Dogfooding-Prüfpunkt | Wellen A und B mit eigenen Prüfpunkten |
| 15 | Werkzeuge auf dem Rechner fehlen (Rust) | F-00 |
| 16 | Notfallkit als PDF hätte eine PDF-Bibliothek im WASM verlangt | Druckbare HTML-Seite (`08` §11) |
| 17 | Wo der private Identitätsschlüssel liegt, war offen | Kontotresor (`08` §3.3, §4.6) |
| 18 | Argon2id mit p = 4 passt nicht zu Workern ohne Threads | p = 1, ein fester Parametersatz (`08` §3.1) |

**Unabhängige Gegenprüfung (Kritik-Agent, 2026-12-11): 22 Befunde, alle eingearbeitet.** Die wichtigsten:

| Befund | Korrektur |
|---|---|
| Pairing-Paket war gegenüber dem neuen Gerät nicht authentisiert; ein bösartiger Server hätte ein fremdes Konto unterschieben können | Pairing-Geheimnis im Link, MAC über die Geräteschlüssel, doppelt gebundene Übergabe, Bestätigung auf beiden Geräten (`08` §7.1) |
| Notfallkit-Login war zirkulär (Identitätsschlüssel lag im Tresor, den man erst danach laden darf) | Schlüssel-Umschlag und Bootstrap-Endpunkt (`08` §3.2, §7.2) |
| Eine Wiederherstellung aus der Sicherung hätte alle Clients dauerhaft in „Server nicht vertrauenswürdig“ versetzt | Zustand „Server im Rückstand“ mit Nachreichen; bewusstes Neu-Ankern (`08` §4.7) |
| Widerruf band nur Zähler; jedes Gerät hielt den Signaturschlüssel der Kette | Köpfe mit Hash, atomar geprüft; Kette wird von Geräten signiert; Rotation als Standard beim Widerruf (`08` §3.3) |
| Rotation passte nicht in einen Request und ließ offen, wie andere Geräte die neuen Schlüssel bekommen | Wiederaufnehmbarer Ablauf mit Grants je Gerät (`08` §4.8) |
| Ein unlesbarer Record hätte den Tresor für alle gesperrt | Autorenfehler getrennt von Serverfehlern (`08` §4.3) |
| Merge-Regeln unvollständig, Verlustfreiheit falsch formuliert | Regel je Schlüssel, präzise Eigenschaft (`08` §5) |
| Antwort-Signatur deckte Methode, Pfad und Status nicht ab; Rate-Limit hinter dem Proxy unklar | `08` §7.3, §8 |
| Siegel und Heimsiegel waren als Sicherheitsmerkmal beschrieben | Nur noch Wiedererkennung; Sicherheit trägt der Hostname (`09` §1, §5) |
| Feldmarke funktioniert nur mit Berechtigung für alle Seiten | Modus Komfort/Streng bei der Einrichtung (`07` §4.1, `06` D-11) |
| Reihenfolge und Abnahmekriterien teils nicht umsetzbar (Spec-Einfrieren vor den Vorab-Tests, 24-h-Läufe in CI, Kürzel-Kollisionen, doppelte Kennungen) | §4, §2.5, §10; `09` §6.2 |
