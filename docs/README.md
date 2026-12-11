# PassReach — Analyse und Plan

**PassReach** (Arbeitstitel) ist ein quelloffener, selbst gehosteter Passwortmanager:
- Rust-Server für zu Hause, erreichbar über Tailscale,
- Browser-Extension (Chromium + Firefox),
- native Android-App, die die Schwächen der Bitwarden-App gezielt behebt,
- CLI.

Sicherheitsziel: Selbst ein **kompromittierter eigener Server** und ein **künftiger Quantencomputer** sollen den Tresor nicht öffnen oder unbemerkt verändern können.

Stand: 2026-12-11 · Status: **Planung abgeschlossen und durchgesehen, noch kein Code**

## Dokumente (in Lesereihenfolge)

| Datei | Inhalt |
|---|---|
| [01-analyse-bitwarden.md](01-analyse-bitwarden.md) | Wie Bitwarden aufgebaut ist (Server, Krypto, Extension, Android), Schwachstellen inkl. ETH-Zürich-Analyse 2026, Lizenzen, was wir übernehmen/verbessern/weglassen |
| [02-bedrohungsmodell.md](02-bedrohungsmodell.md) | Güter, Angreifer, Sicherheitsziele, Nicht-Ziele, Vertrauensgrenzen, Abbildung der ETH-Angriffe auf Gegenmaßnahmen |
| [03-sicherheitsarchitektur-krypto.md](03-sicherheitsarchitektur-krypto.md) | Krypto-Suite (hybrid post-quantensicher), Schlüsselhierarchie, Formate, Kontokette, Pairing, Teilen, Recovery, lokale Speicherung, Lieferkette |
| [04-systemarchitektur.md](04-systemarchitektur.md) | Alle Produkte, Repo-Struktur, Kern-API, Server (Datenmodell, API, Admin-Tool), Extension, Android, Tailscale-Deployments |
| [07-produkt-und-paritaet.md](07-produkt-und-paritaet.md) | Paritätsmatrix zu Bitwarden, UX-Messlatte, Schlüsselabläufe, Erweiterungspunkte |
| [08-protokoll-praezisierung.md](08-protokoll-praezisierung.md) | Verbindliche Festlegungen: Formate, Commit-Kette, Merge, Zuordnung, Pairing, vollständige API (hat Vorrang vor 03/04) |
| [09-design-system.md](09-design-system.md) | Gestaltung aller Oberflächen |
| [05-implementierungsplan.md](05-implementierungsplan.md) | Wellen und Prüfpunkte, Arbeitsweise Bau → Kritik → Korrektur, Arbeitspakete mit Lieferumfang und Abnahme, Startreihenfolge für parallele Agenten |
| [06-entscheidungen.md](06-entscheidungen.md) | Offene Entscheidungen mit Empfehlung + bereits getroffene Architekturentscheidungen |
| [research/](research/) | Englische Rohberichte mit Belegen (Repo-Pfade, URLs); am 2026-12-10 vollständig nachgeprüft (jeder Bericht endet mit einer Tabelle „Verification pass“) |

## Die wichtigsten Erkenntnisse in Kürze

1. **Bitwardens Schwachstellen liegen nicht in den Primitiven, sondern im Vertrauen in den Server.** Die ETH-Zürich-Studie (USENIX Security 2026) zeigt 12 Angriffe eines bösartigen Servers:
   - untergeschobene Schlüssel,
   - manipulierte KDF-Parameter,
   - vertauschte Felder,
   - Downgrades.

   Mehrere davon hat Bitwarden als „Design“ akzeptiert. PassReach authentisiert deshalb *alles*, was vom Server kommt: signierte Kontokette, an die Kette gebundene Umschläge und eine signierte Commit-Kette je Tresor.
2. **Bitwarden ist Ende 2026 nicht post-quantensicher.** Es gibt nur eine ML-DSA-44-Signatur, keinen PQ-KEM. Alles Teilen läuft über RSA-2048, was ein „Harvest now, decrypt later“-Ziel ist. PassReach nutzt von Anfang an hybrid ML-KEM-1024 + P-384 und ML-DSA-87 + ECDSA-P-384.
3. **Self-Hosting bei Bitwarden ist schwerer als nötig:**
   - fünf .NET-Dienste;
   - Mobile-Push nur über Bitwardens Cloud;
   - kein Rate-Limiting im Self-Host;
   - 2FA-Seeds im Klartext in der DB.

   PassReach ist ein einzelnes Rust-Binary mit SQLite und lokalem Admin-Werkzeug.
4. **Die Android-App lässt sich deutlich verbessern:**
   - Offline-Bearbeitung;
   - verifizierte Aufrufer beim Autofill;
   - echte Suche;
   - Tailnet-Diagnose;
   - Entsperren ohne Neu-Login nach Prozess-Tod;
   - kein Google;
   - unter 25 MiB statt 93–138 MiB.
5. **Tailscale ist Transportschutz, nicht Vertrauensanker.** WireGuard ist seit v1.106.3 (Dezember 2026) hybrid post-quantensicher, sofern beide Peers ≥ 1.106 sind. Die Kontrollebene, Tailnet Lock und die Zertifikate bleiben klassisch. Trotzdem pinnen die Clients die Server-Identität selbst, und der Tresor ist Ende-zu-Ende verschlüsselt.
6. **Ehrliche Reifevorbehalte:**
   - PQ-Rust-Bibliotheken sind jung (Timing-Fixes noch im Dezember 2026);
   - HPKE-PQ ist noch ein Draft;
   - für Composite-Signaturen gibt es keine fertige Crate.

   Der Plan beginnt deshalb mit Vorab-Tests, hybriden Konstruktionen, Differentialtests und einem Angriffs-Server als Testwerkzeug, und endet mit einem externen Audit.

## Stand der Entscheidungen
Getroffen am 2026-12-10:
- **D-01 Lizenz:** Server AGPL-3.0, Kern/Clients MPL-2.0, Spec CC-BY-4.0.
- **D-02 Name:** PassReach.
- **D-03 Account Secret Key:** ja.
- **D-13 Android:** Entwicklerregistrierung + F-Droid/Obtainium.

Die übrigen Punkte in `06` folgen den Empfehlungen, solange nichts anderes entschieden ist. Nächster Schritt ist F-00 (Werkzeuge installieren) und dann Phase 0, siehe `05` §3, §4 und §10.
