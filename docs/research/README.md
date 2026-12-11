# Recherche-Rohberichte (Stand 2026-12-10)

Englischsprachige Arbeitsberichte, aus denen die Analyse und der Plan in `docs/` abgeleitet sind.
Jede Aussage ist dort mit Repo-Pfad oder URL belegt; nicht verifizierte Punkte sind mit UNVERIFIED markiert.
Grundlage waren flache Klone von bitwarden/{server,clients,android,sdk-internal,self-host,contributing-docs,...}
und dani-garcia/vaultwarden vom 2026-12-10 sowie Primärquellen im Web.

| Datei | Inhalt |
|---|---|
| 01-server.md | Bitwarden-Server, API, Datenmodell, Auth, Sync, Self-Host, Vaultwarden-Vergleich, Lizenzen |
| 02-crypto.md | Schlüsselhierarchie, EncString/COSE, V2-Krypto, PQ-Stand, ETH-Angriffe BW01–BW12, 25 Designregeln |
| 03-extension.md | Browser-Extension: Anatomie, MV3-Zustand, Autofill, Passkeys, Cross-Browser-Realität |
| 04-android.md | Android-App: Architektur, Autofill, Credential Manager, Schwächen, Plattformstand 2026 |
| 05-pq.md | Post-Quanten-Standards, BSI/CNSA, Rust-Bibliotheken, empfohlene Suite |
| 06-tailscale-ops.md | Tailscale/Headscale, Referenz-Deployments, Backup, Härtung, Anforderungen |
| 07-extension-attacks.md | Veröffentlichte Angriffe auf Passwortmanager-Extensions 2014–2026 (Kurzfassung) |

Hinweis: Bitwarden-Code wurde nur gelesen, nichts kopiert. Siehe Lizenzabschnitt in `../01-analyse-bitwarden.md`.

## Nachprüfung 2026-12-10

Alle zuvor als UNVERIFIED, (K) oder „aus dem Gedächtnis“ markierten Aussagen wurden gegen Primärquellen geprüft. Jeder Bericht endet mit einer Tabelle „Verification pass (2026-12-10)“. Legende: ✔ bestätigt, ✘ korrigiert, ⚠ weiterhin offen.

| Bericht | ✔ | ✘ | ⚠ |
|---|---|---|---|
| 01-server | 17 | 3 | 1 |
| 02-crypto | 19 | 5 | 5 |
| 03-extension | 40 | 6 | 10 |
| 04-android (+ neuer §15 Entwicklerregistrierung) | 3 (+9 ohne Marker geprüft) | 4 | 5 |
| 05-pq | 52 | 18 | 12 |
| 06-tailscale-ops | 42 | 11 | 8 |

Weiterhin offen (Auswahl):
- Welches klassische Verfahren die Dezember-Offenlegungen betreffen.
- Ob `tailscale serve` X25519MLKEM768 tatsächlich aushandelt (Quellcode-Inferenz, Messung in O-01).
- Failover-Zeit von Tailscale Services nach einem Absturz.
- PRF mit eigener Extension-Origin in Firefox.
- Die Vier-Hersteller-ePrint-Fassung der ETH-Studie: Der Abruf scheitert mit HTTP 403, manuelles Herunterladen ist nötig.
- Reddit und Play-Store-Rezensionen: mit den verfügbaren Werkzeugen nicht abrufbar, ersatzweise Bitwarden-Forum.
