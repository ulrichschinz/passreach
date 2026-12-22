# 06 — Entscheidungen

Teil A listet Entscheidungen, die **du** treffen solltest, bevor die Umsetzung beginnt; zu jeder gibt es eine Empfehlung. Getroffene Entscheidungen sind mit ✅ und Datum markiert. Teil B sind Architekturentscheidungen, die der Plan bereits trifft. Sie lassen sich ändern, wirken sich dann aber auf mehrere Dokumente aus.

## A. Entscheidungen vor Phase 0

### Getroffen

| ID | Entscheidung | Datum |
|---|---|---|
| ✅ D-01 | **Lizenz:** Server `AGPL-3.0-or-later`; Kern-Crates, CLI, Extension und Android-App `MPL-2.0`; Spezifikation und Doku `CC-BY-4.0` | 2026-12-10 |
| ✅ D-02 | **Name:** PassReach. Eine formale Markenrecherche hält der Projektinhaber nicht für nötig. | 2026-12-10 |
| ✅ D-03 | **Account Secret Key:** ja. 2SKD aus Master-Passwort und 256-Bit-Geheimschlüssel; Pairing oder Notfallkit für neue Geräte | 2026-12-10 |
| ✅ D-13 | **Android-Verteilung:** Registrierung bei Googles Entwicklerverifizierung wird durchgeführt; Kanäle: GitHub/Obtainium, eigenes F-Droid-Repo, F-Droid-Hauptrepo angestrebt, Play Store optional. Details zum Aufwand siehe `research/04-android.md` §15 | 2026-12-10 |

### Bei der Durchsicht am 2026-12-11 festgelegt (durch den Plan, änderbar)

| ID | Festlegung | Wo beschrieben |
|---|---|---|
| D-18 | Tresor als lineare Commit-Kette, eine Signatur je Commit statt je Record | `08` §4 |
| D-19 | Zuordnung in drei Stufen: Treffer, Verwandt (mit Bestätigung), Kein Bezug | `08` §6 |
| D-20 | Feldmarke öffnet das Popup; kein Inline-Menü mit Daten in der Seite (ersetzt D-16) | `07` §4.2 |
| D-21 (für diese Version ausgesetzt am 2026-12-22, SCR-12: nur das Master-Passwort entsperrt) | Entsperren in der Extension zusätzlich per PIN (nur im Arbeitsspeicher) und Passkey-PRF | `08` §10.1 |
| D-22 | Item-Typen sind Vorlagen über ein gemeinsames Feldmodell; inneres Schema offen | `08` §5, `07` §5 |
| D-23 | Argon2id mit p = 1 und einem Parametersatz je Konto (64–256 MiB) | `08` §3.1 |
| D-24 | Reihenfolge: Welle A (alles außer Android), dann Welle B (Android) | `05` §1 |
| D-25 | Recovery-Code und Schlüsselrotation schon in Phase 3 | `05` §7 |
| D-26 | Design-System mit berechneten Siegeln und Heimsiegel | `09` |
| D-27 | Sprachen Deutsch und Englisch von Anfang an; WCAG 2.2 AA | `07` §3 |
| D-28 | Notfallkit als druckbare HTML-Seite, keine PDF-Bibliothek | `08` §11 |
| D-30 | Formate tragen bis zum externen Audit die Entwurfs-Suite 0 mit garantierter Migration | `08` §1 |
| D-31 | Pairing geht vom vorhandenen Gerät aus (Pairing-Link mit Geheimnis); Kontokette wird von Geräten signiert | `08` §3.3, §7.1 |
| D-29 | Bau → Kritik → Korrektur für jedes Arbeitspaket; Agenten entscheiden Unklarheiten selbst und halten sie als ADR fest | `05` §2 |
| D-10 | Extension-Oberfläche mit Preact, Build mit Vite | `05` E-00 |
| D-08, D-09, D-11, D-14, D-15, D-17 | wie empfohlen übernommen | unten |

### Übersicht aller Punkte (mit Empfehlung)

| ID | Frage | Optionen | Empfehlung | Warum |
|---|---|---|---|---|
| ✅ **D-01** | Lizenz | (a) alles AGPL-3.0 · (b) Server AGPL-3.0, Kern + Clients MPL-2.0, Spec CC-BY-4.0 · (c) alles Apache-2.0/MIT | **(b)** | AGPL verhindert geschlossene Hosting-Forks des Servers. MPL-2.0 hält Änderungen an unseren Dateien offen, erlaubt aber die Einbindung des Kerns in andere Projekte und ist mit App-Stores verträglich (GPL kollidiert dort mit dem App Store von Apple; relevant für eine spätere iOS-App). Eine offene Spec-Lizenz ermöglicht unabhängige Implementierungen. |
| ✅ **D-02** | Projektname | „PassReach“ oder anderer | Name vor Veröffentlichung auf Markenkollisionen prüfen (DPMA/EUIPO, GitHub, Stores) | Ein Umbenennen nach dem Store-Eintrag ist teuer. |
| ✅ **D-03** | Account Secret Key (zweiter Faktor in der Schlüsselableitung) | ja / nein | **ja** | Macht einen gestohlenen Server-Datenbestand für Offline-Angriffe wertlos und hebelt das KDF-Downgrade (ETH BW07) aus. Preis: Für ein neues Gerät braucht man ein vorhandenes Gerät (Pairing) oder das Notfallkit. |
| D-04 | OPAQUE für die Anmeldung per Passwort | v1 / später / nie | **später, optional** | Mit Account Secret Key nur geringer Zusatznutzen bei deutlich mehr Komplexität. |
| D-05 | Wiederherstellung | Recovery-Code in v1? Notfallzugriff? | **Recovery-Code in v1 (opt-in), Notfallzugriff später** | Ohne Recovery-Code führen ein vergessenes Passwort und ein verlorenes Kit zum Totalverlust. Das ist sicher, aber für Familienmitglieder hart. |
| D-06 | Sicherheitsstufe der PQ-Suite | Stufe 5 + P-384 · Stufe 3 + X25519 (X-Wing) | **Stufe 5 + P-384** | Größe und Geschwindigkeit sind bei einem privaten Tresor egal. Das NSA-Advisory von 12/2026 macht 256-Bit-Kurven als einzige klassische Absicherung fraglich. |
| D-07 | Symmetrisches AEAD | XChaCha20-Poly1305 + Commitment · AES-256-GCM-SIV | **XChaCha20-Poly1305**, außer BSI-Konformität ist dir wichtig | Große Zufalls-Nonces, schnell ohne AES-Hardware, gut in WASM. Die BSI-Liste enthält nur AES-Modi. Spike K-05 bestätigt. |
| D-08 | Repository-Struktur | Monorepo · mehrere Repos | **Monorepo** | Spec, Testvektoren, Server und Clients ändern sich in v1 gemeinsam. |
| D-09 | Web-Vault | ja / nein | **nein** | Ein vom Server ausgelieferter Client hebelt das Vertrauensmodell aus. Die Seitenleiste der Extension ersetzt ihn. |
| D-10 | UI-Framework der Extension | Preact · Svelte · Lit · Vanilla | **Preact (+ Signals)** | Sehr klein, ausgereift, wenige Abhängigkeiten (Lieferkettenrisiko). |
| D-11 | Berechtigungen der Extension | „Alle Seiten“ · nur `activeTab` | **Wahl bei der Einrichtung, Empfehlung „Komfort“ (alle Seiten)**; „Streng“ (nur `activeTab`) jederzeit umschaltbar | Feldmarke, Trefferzahl am Symbol und Speichern-Abfrage brauchen ein Content-Script auf der Seite, also die Berechtigung für alle Seiten. Ohne sie bleibt Tastenkürzel und Popup; das ist sicherer, aber unbequemer als Bitwarden. Verifiziert: `activeTab` erreicht keine fremd-originären iframes. |
| D-12 | Android-DI | Hilt · Koin · manuell | **Hilt** | Zur Kompilierzeit geprüft, Standard, keine Play-Services-Abhängigkeit. |
| ✅ **D-13** | Android-Verteilung und Entwicklerverifizierung (global ab 2027) | Registrierung als Person / als Organisation / keine | **Registrierung (Organisation, falls vorhanden)**, dazu F-Droid + GitHub/Obtainium; Play Store optional | Ohne Registrierung wird die Installation für andere Nutzer ab 2027 sehr umständlich. |
| D-14 | Teilen in der Familie | in v1 (MVP) / Phase 4 | **Phase 4** | Teilen ist sicherheitlich der heikelste Teil (ETH BW01/02/08/09). Erst muss das Einzelkonto stabil sein. |
| D-15 | Tailscale-Bindung | nur Tailscale · Tailscale-first mit Varianten | **Tailscale-first**, Variante C (eigenes TLS/Headscale) unterstützt | Als Open-Source-Projekt sollen auch andere Self-Hoster es nutzen können. |
| D-16 (ersetzt durch D-20) | Inline-Autofill-Menü im Browser | v1 / später opt-in / nie | **nie mit Daten in der Seite; stattdessen Feldmarke** | Klickjacking-Klasse (Tóth 2025). Popup, Tastenkürzel und Kontextmenü genügen für v1. |
| D-17 | Beitragsmodell | DCO · CLA | **DCO** | Üblich und schlank; kein Rechteübertrag nötig. |

## B. Bereits im Plan getroffene Architekturentscheidungen (ADR-Kandidaten)

| ADR | Entscheidung | Quelle |
|---|---|---|
| ADR-001 | Gemeinsamer Rust-Kern für alle Clients; keine Krypto in Kotlin/TypeScript | 03 §1, research/02 Regel 23 |
| ADR-002 | Server als Zero-Knowledge-Speicher mit Append-only-Logs; Delta-Sync | 04 §3.2, §4 |
| ADR-003 | Ein AEAD-Objekt pro Item, alle Metadaten innen, AAD-Bindung | 03 §5 |
| ADR-004 | Signierte Kontokette statt serverseitiger Geräte- und Sicherheitsverwaltung | 03 §7.1 |
| ADR-005 | Signierte Commit-Kette je Tresor gegen Rollback, Fork, Weglassen und Einschleusen | 08 §4 |
| ADR-006 | Hybrid-PQ ab v1 (ML-KEM-1024+P-384, ML-DSA-87+ECDSA-P-384), keine RSA | 03 §2 |
| ADR-007 | Server-Identitätsschlüssel, von Clients gepinnt, unabhängig von TLS | 03 §7.2 |
| ADR-008 | Gerätebasierte Anmeldung (Challenge-Response), Passwort nur für Notfallkit-Login | 03 §3.3 |
| ADR-009 | Offline-first mit Outbox und Drei-Wege-Merge, nie stiller Datenverlust | 04 §3.2 |
| ADR-010 | Keine Netzwerkzugriffe aus Tresorinhalten (keine Favicon-Dienste) | 03 §5 |
| ADR-011 | Deterministisches CBOR + CDDL als einziges signiertes Format | 03 §12 |
| ADR-012 | Kein Google-Push; SSE, WorkManager, optional UnifiedPush | 04 §7 |
| ADR-013 | Admin-Werkzeug lokal über Unix-Socket (CLI/TUI) statt Admin-Web-Oberfläche | 04 §4.5 |
| ADR-014 | Zuordnung in drei Stufen (Treffer bei gleichem Host, Verwandt mit Bestätigung, Kein Bezug); PSL-private Einträge als Grenze | 08 §6 |
| ADR-015 | Bitwarden-Code nur als Referenz lesen, nichts kopieren (Clean-Room) | 01 §8 |
