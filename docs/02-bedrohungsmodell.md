# 02 — Bedrohungsmodell

> **Hinweis (SCR-01):** `spec/threat-model.md` ist die ausführliche englische Fassung dieses Dokuments, nachgeführt auf `08` und die ADRs. **Wo sie abweicht, gilt sie.**

Dieses Dokument legt fest, **wogegen** PassReach schützt. Jede Sicherheitsentscheidung in `03` und jedes Arbeitspaket mit Sicherheitsbezug in `05` verweist auf die IDs hier (A = Angreifer, Z = Ziel, N = Nicht-Ziel). Als Open-Source-Projekt wird dieses Dokument öffentlich gepflegt und bei jeder Protokolländerung aktualisiert.

## 1. Schützenswerte Güter

| ID | Gut | Schutzbedarf |
|---|---|---|
| G1 | Tresorinhalte: Passwörter, Notizen, TOTP-Seeds, Passkey-Private-Keys, Anhänge | Vertraulichkeit + Integrität, **jahrzehntelang** (HNDL) |
| G2 | Tresor-Metadaten: Item-Typen, Anzahl, Namen, Domains, Zeitpunkte | Vertraulichkeit + Integrität |
| G3 | Master-Passwort, Account Secret Key, Recovery-Code | Vertraulichkeit |
| G4 | Schlüsselmaterial: Vault-, Item-, Identitäts- und Geräteschlüssel | Vertraulichkeit, Authentizität |
| G5 | Verfügbarkeit des Tresors (auch offline, auch bei Serverausfall) | hoch |
| G6 | Integrität der ausgelieferten Software (Releases, Extension-Updates, APKs) | hoch |
| G7 | Server-Konfiguration, Kontoliste, Geräteliste | Integrität |

## 2. Angreifer

| ID | Angreifer | Fähigkeiten | Beispiel |
|---|---|---|---|
| A1 | **Bösartiger oder kompromittierter Server** | Volle Kontrolle über DB, API-Antworten und Zeitpunkte; kann beliebige Daten liefern, zurückhalten, umsortieren, alte Stände wiedergeben | Einbruch in den Heimserver, gestohlene Festplatte oder Backup, bösartiger Betreiber bei Fremd-Hosting |
| A2 | **Netzwerkangreifer, heute aufzeichnend, später mit Quantencomputer** (HNDL) | Zeichnet allen Verkehr und alle Backups auf; kann in Zukunft RSA/ECC brechen | Staatlicher Akteur, Mitschnitt beim ISP oder DERP-Relay |
| A3 | **Tailscale-Kontrollebene / Overlay-Betreiber** | Kann Knoten zum Tailnet hinzufügen, ACLs ändern, unter `ts.net` TLS-Zertifikate ausstellen lassen | Kompromittierter Tailscale-Account, Headscale-VPS |
| A4 | **Bösartige Webseite** | Beliebiges JavaScript/DOM, iframes, Popover, Clickjacking, Phishing-Domains, XSS auf einer Subdomain | Tóth-Clickjacking, Flashpoint-iframe |
| A5 | **Bösartige App auf dem Android-Gerät** | Gibt sich als andere App/Browser aus, liest die Zwischenablage, überlagert die UI (Tapjacking), nutzt Accessibility | AutoSpill, Overlay-Phishing |
| A6 | **Andere Browser-Extension** | Liest das DOM, injiziert Skripte, gibt sich als PassReach aus | SquareX „Polymorphic Extensions“ |
| A7 | **Dieb eines gesperrten Geräts** | Physischer Zugriff, Speicherabbild, Offline-Angriff auf lokale Daten | Verlorenes Handy |
| A8 | **Lieferketten-Angreifer** | Kompromittiert Abhängigkeiten, CI, Store-Konten, Signaturschlüssel | Cyberhaven, Shai-Hulud, Bitwarden-CLI 2026.4.0 |
| A9 | **Bösartiger Beitragender** (Open Source) | Reicht subtil fehlerhaften Code ein | xz-utils-Muster |
| A10 | **Familienmitglied/Mitnutzer mit eigenem Konto** | Legitimer Zugriff auf geteilte Tresore, versucht mehr | Zugriff auf nicht geteilte Items |
| A11 | **Automatisierung im entsperrten Client** | KI-Browser-Agent oder Skript bedient die entsperrte Extension | 1Password-Advisory Jan 2026 |

## 3. Sicherheitsziele

| ID | Ziel | Gegen |
|---|---|---|
| Z1 | Der Server lernt **keinen** Inhalt (G1) und so wenig Metadaten (G2) wie möglich: nur Kontokennung, Geräte-IDs, Tresor-IDs, Record-IDs, gepolsterte Größen, Upload-Zeitpunkte | A1 |
| Z2 | Ein bösartiger Server kann Inhalte **nicht unbemerkt ändern, vertauschen, einschleusen, löschen oder zurückrollen** | A1 (ETH BW04–06, BW08–12) |
| Z3 | Ein bösartiger Server kann **keine Schlüssel unterschieben**: keine eigenen Public Keys, keine neuen Geräte, keine Mitgliedschaften | A1, A3 (ETH BW01–03, BW08/09) |
| Z4 | Ein bösartiger Server kann die **Passwort-Ableitung nicht schwächen** (KDF-Downgrade) und erhält **kein offline angreifbares Passwort-Orakel**, das ohne den Account Secret Key nutzbar wäre | A1 (ETH BW07) |
| Z5 | Alles, was länger als die Sitzung lebt, ist **hybrid post-quantensicher** geschützt (klassisch + PQ, nicht schwächer als jede Komponente) | A2 |
| Z6 | Netzwerkzugang zum Server (Tailnet) ersetzt **nie** die Authentisierung; Serverechtheit wird unabhängig von TLS geprüft (Server-Identitätsschlüssel) | A3 |
| Z7 | Zugangsdaten werden **nur** an den richtigen Ursprung ausgegeben: Browser-Frame-Origin bzw. verifizierte App-Signatur; jedes Ausfüllen erfordert eine Nutzeraktion in vertrauenswürdiger UI | A4, A5, A6, A11 |
| Z8 | Ein gesperrtes Gerät gibt ohne Passwort/Biometrie/PIN nichts preis; PIN-Versuche sind hardwaregestützt begrenzt | A7 |
| Z9 | Releases sind signiert, reproduzierbar und überprüfbar; kein einzelner kompromittierter CI-Token kann ein Release veröffentlichen | A8, A9 |
| Z10 | Geteilte Tresore sind **kryptografisch** abgegrenzt (Schlüssel pro geteiltem Tresor), nicht nur per Server-ACL | A10 (ETH Issue 10) |
| Z11 | Der Tresor bleibt lesbar, wenn der Server ausfällt oder verschwindet (lokale Replik, Export, Notfallkit) | G5 |
| Z12 | Krypto-Agilität: Algorithmen sind versioniert und ohne Neuverschlüsselung aller Daten tauschbar (Re-Wrap) | Zukünftige Kryptanalyse |

## 4. Nicht-Ziele (bewusst ausgeschlossen, dokumentiert)

| ID | Nicht-Ziel | Begründung |
|---|---|---|
| N1 | Schutz bei vollständig kompromittiertem **entsperrtem** Endgerät (Root-Malware, Keylogger) | Mit keinem Software-Passwortmanager erreichbar; wir minimieren nur die Zeitfenster (Auto-Lock, Speicherhygiene) |
| N2 | Verbergen, **dass** jemand PassReach nutzt, und von Zugriffszeitpunkten gegenüber dem Server | Tailscale verbirgt das vor Dritten, aber nicht vor dem eigenen Server |
| N3 | Schutz gegen Zwang (Nutzer wird zur Herausgabe gezwungen) | Außerhalb des Umfangs |
| N4 | Schutz eines schwachen Master-Passworts, **wenn** der Angreifer zusätzlich den Account Secret Key hat | Dann zählt allein die Argon2id-Stärke |
| N5 | Verfügbarkeit gegen DoS durch den Server selbst | Ein bösartiger Server kann immer verweigern; Z11 begrenzt den Schaden |
| N6 | Seitenkanäle auf Mikroarchitektur-Ebene im Browser (Spectre) jenseits dessen, was die Browser-Isolation leistet, einschließlich datenabhängiger Befehlslaufzeiten der CPU (Arm DIT und Intel DOITM sind für Web-Inhalte nicht verfügbar; `spec/threat-model.md` §7 Nr. 19, SCR-08) | Plattformgrenze |

## 5. Vertrauensgrenzen

```
┌─────────────── Nutzergerät (vertrauenswürdig, solange entsperrt) ───────────────┐
│  Rust-Kern (Schlüssel, Krypto, Tresorlogik)  ◄── einzige Stelle mit Klartextschlüsseln
│      ▲ Handles/IDs, keine Rohschlüssel                                           │
│  UI-Schicht (Kotlin/TS)                                                          │
│      ▲ nur nach Nutzeraktion, nur passender Origin                               │
│ ─────┼──────────── Grenze B1: Webseite / fremde App (A4, A5, A6) ─────────────── │
└──────┼───────────────────────────────────────────────────────────────────────────┘
       │ TLS 1.3 hybrid (X25519MLKEM768) + innen: Ende-zu-Ende-Chiffrat + Signaturen
 ──────┼──────────── Grenze B2: Netzwerk/Tailnet (A2, A3) ─────────────────────────
       ▼
┌──────────── Server (NICHT vertrauenswürdig für Inhalte, A1) ───────────────┐
│ speichert: Chiffrat, signierte Logs, öffentliche Schlüssel, Sitzungen        │
│ darf: authentisieren, Konflikte melden, Speicher verwalten                   │
│ darf nicht: irgendetwas, das der Client ohne Signaturprüfung übernimmt       │
└──────────────────────────────────────────────────────────────────────────────┘
 ──────────── Grenze B3: Build/Release-Kette (A8, A9) ──────────────
```

## 6. Abbildung: ETH-Angriffe → PassReach-Gegenmaßnahme

| ETH | Angriff (Bitwarden) | PassReach-Gegenmaßnahme | Ziel | Abschnitt in 03 |
|---|---|---|---|---|
| BW01 | Org-Auto-Enrolment mit Server-Key | Kein Escrow ohne explizite, an einen verifizierten Schlüssel gebundene Zustimmung; keine Server-Policies, die Krypto auslösen | Z3 | §7, §9 |
| BW02 | Key-Substitution bei Rotation | Empfängerschlüssel nur aus der lokal gepinnten, signierten Kontaktliste bzw. der geprüften eigenen Kette. Rotation ist ein atomarer Schritt (`rotation_begin` + `identity_rotate`); `rotation_begin` widerruft selbst alle nicht gelisteten Geräte, die danach nichts mehr signieren. Grants gelten nur, wenn der URK den in der Kette verankerten Schlüssel-Umschlag öffnet und die Epoche die neueste ist. Der Identitäts-Login verlangt den Recovery-Code, nicht nur den `IK_sig`, den ein widerrufenes Gerät noch hat (SCR-01, ADR 0111, 0113, 0118) | Z3 | §8 |
| BW03 | Key-Connector-Umleitung | Existiert nicht; keine serverseitige Schlüsselablage | Z3 | — |
| BW04 | Metadaten unauthentisiert | Alle Metadaten im AEAD-Objekt; Server sieht nur IDs/Größen | Z1, Z2 | §5 |
| BW05 | Feldvertauschung | Ein AEAD-Objekt pro Item, AAD bindet Tresor-ID, Item-ID, Revision, Suite | Z2 | §5 |
| BW06 | Icon-Leak durch Feldvertauschung | Keine Netzwerkanfragen aus entschlüsselten Feldern; keine Icon-Abfragen bei Dritten | Z1 | §5, 04 §6 |
| BW07 | KDF-Downgrade | KDF-Parameter im authentisierten Passwort-Umschlag + Client-Untergrenze + Hash des Umschlags in der signierten Kontokette (ein Umschlag gilt nur, wenn er dem letzten `pw_envelope_hash`-Eintrag entspricht; ersetzt den „höchsten gesehenen Wert“, SCR-01, `08` §3.1); Account Secret Key macht das Orakel ohne Gerät wertlos | Z4 | §3 |
| BW08/09 | Org-Injektion/-Überschreibung | Mitgliedschaften nur mit Signatur des einladenden Mitglieds über dessen gepinnten Identitätsschlüssel; Tresor-Keys senderauthentisiert | Z3, Z10 | §8 |
| BW10 | Server meldet alte Version → Feature aus | Keine servergesteuerten Krypto-Flags; Sicherheitsstand steht im signierten Kontozustand | Z2 | §10 |
| BW11/12 | CBC-Downgrade, Typ-0-Fälschung | Es gibt genau eine Suite pro Version; Legacy-Decryptoren existieren nicht; Suite-ID steht im AAD | Z2, Z12 | §2 |
| Issue 10 | Collections nur per Server-ACL | Ein Schlüssel pro geteiltem Tresor | Z10 | §8 |

## 7. Restrisiken (bewusst akzeptiert, öffentlich dokumentiert)

1. **Junge PQ-Implementierungen:** Keine unabhängig auditierte Rust-Implementierung von ML-KEM/ML-DSA (Dezember 2026). Abschwächung: hybride Konstruktion, Differentialtests gegen eine zweite Implementierung, Abstraktion für schnellen Austausch.
2. **Klassische Komponente möglicherweise schwächer als gedacht:**
   - Die gemeinsame Erklärung von ONCD, NSA und CISA vom 2. Dezember 2026 spricht von Erkenntnissen amerikanischer „SI (Super Intelligence)“-Unternehmen, nennt aber keinen Algorithmus.
   - OpenAI und Anthropic (5. Dezember) verorten die Schwäche in der „zugrunde liegenden Mathematik“ und sagen, NIST-PQC sei nicht betroffen.
   - Mozilla und rustls 0.23.48 stufen P-384 inzwischen höher ein als X25519/P-256.
   - Abschwächung: P-384 statt X25519/Ed25519 als klassisches Bein, PQ-Bein auf Stufe 5.
3. **Erstkontakt (TOFU):** Beim Pairing mit dem Server und beim Hinzufügen von Familienmitgliedern muss der Nutzer Fingerprints/QR-Codes vergleichen. Wer das überspringt, ist gegen A1/A3 beim Erstkontakt verwundbar.
4. **Browser-Plattform:** Eine Extension kann sich nicht vor einer anderen Extension mit vollen Rechten schützen (A6) und nicht vor einem kompromittierten Browser.
5. **Android-Verteilung:** Ab 2027 verlangt Google eine Entwickler-Registrierung, ohne die die Installation erschwert ist. Das ist ein Verfügbarkeits-, kein Vertraulichkeitsrisiko.
6. **Metadaten gegenüber dem eigenen Server:** Anzahl der Records, gepolsterte Größen, Zeitpunkte und Geräte-IDs bleiben sichtbar.
7. **PQ-Schutz des Tailnets hängt an der Kontrollebene:** Ob zwei Peers hybrid (ML-KEM-768) verhandeln, steuert Tailscale mit; die Kontrollebene selbst, Tailnet Lock und `ts.net`-Zertifikate sind klassisch. Für die Vertraulichkeit des Tresors spielt das keine Rolle (E2E), für Metadaten schon. Der PQ-Status wird überwacht.
8. **Neues Gerät ohne Zweitgerät:** Beim Login nur mit Notfallkit gibt es keinen lokalen Zustand, gegen den ein Rollback erkannt werden könnte. Das Gerät vertraut beim ersten Sync dem Server und zeigt das an. Weil jede Rotation den ASK wechselt (ADR 0113), öffnet ein aktuelles Kit nur Umschläge, die nach dem letzten `identity_rotate` verankert sind; innerhalb einer ASK-Generation kann der Server neuere Einträge aber zurückhalten. Altes Kit und alter Recovery-Code sind nach einer Rotation zu vernichten: Gegen einen bösartigen Server, der die Kette vor der Rotation abschneidet, funktionieren sie noch.
9. **Widerrufenes Gerät ohne Rotation („nur widerrufen“):** Ein widerrufenes Gerät kann Kette und Tresore nicht mehr fortschreiben, kennt aber URK, ASK und den aktuellen `IK_sig`. Mit einem bösartigen Server liest es neue Daten, mit einem einmal gesehenen Passwort kommt es per Notfallkit hinein; „nur widerrufen“ hält es also **nicht** auf. Erst die Rotation (Standard im Widerruf-Assistenten) schützt künftige Daten; dabei ist `rotation_begin` selbst der Widerruf, sodass kein Fenster für das Einschreiben eines Helfers entsteht (ADR 0118). Kennt das Gerät nach „nur widerrufen“ auch `recovery_auth` (der Recovery-Code wurde auf ihm eingegeben), kann es über den Identitäts-Login sogar beim ehrlichen Server einen Helfer einschreiben; „nur widerrufen“ bietet deshalb `recovery_revoke` und einen neuen Code an, und die nächste Rotation lässt danach hinzugekommene Geräte ohne Bestätigung weg.
10. **Sitzungstoken nicht an den TLS-Kanal gebunden:** Wer TLS mit gültigem Zertifikat aufbricht, kann Chiffrat abrufen, aber weder entschlüsseln noch fälschen.
11. **Formate vor dem Audit:** Bis zum externen Audit gilt die Entwurfs-Suite; Migration ist zugesichert, eine zweite Kopie der Daten wird empfohlen.
