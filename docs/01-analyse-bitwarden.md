# 01 — Analyse: Wie Bitwarden funktioniert und was wir daraus lernen

Stand: 2026-12-10. Grundlage sind die Repositories `bitwarden/server`, `clients`, `android`, `sdk-internal`, `self-host`, `contributing-docs` (Stand 2026-12-09/10), `dani-garcia/vaultwarden` sowie Primärquellen. Die belegten Einzelheiten mit Datei- und URL-Verweisen stehen in `research/01`–`07`. Dieses Dokument verdichtet sie auf das, was für PassReach entscheidungsrelevant ist.

---

## 1. Gesamtbild

Bitwarden ist ein **Ende-zu-Ende-verschlüsselter Passwortmanager mit zentralem Sync-Server**. Die Clients verschlüsseln den Tresor lokal, der Server speichert Chiffrat und verwaltet Konten, Geräte, Organisationen und Benachrichtigungen.

```
                       ┌──────────────────────────── Bitwarden-Server (.NET, C#) ──────────────────────────┐
 Browser-Extension ──┐ │  Identity (OAuth2/OIDC, Login, Tokens)      Api (595 Routen: Sync, Items, Orgs …) │
 Web-Vault (SPA) ────┤ │  Notifications (SignalR Live-Sync)          Icons (Favicon-Proxy)                 │
 Desktop (Electron) ─┼─┤  Admin (Portal + Cleanup-Jobs)              Events/EventsProcessor (Enterprise)   │
 CLI (Node) ─────────┤ │  Billing, SSO, SCIM, Key Connector (Cloud/Enterprise)                             │
 Android (Kotlin) ───┤ │  Datenbank: MSSQL oder EF (Postgres/MySQL/SQLite)   Anhänge: Dateisystem/Blob     │
 iOS (Swift) ────────┘ └───────────────────────────────────────────────────────────────────────────────────┘
         │
         └── alle Clients nutzen zunehmend das Rust-SDK „sdk-internal“ (WASM im Browser, UniFFI auf Mobile)
```

### 1.1 Komponenten und ihre Relevanz für einen privaten Tresor

| Komponente | Aufgabe | Für Privat/Familie nötig? |
|---|---|---|
| **Identity** | Login (`/connect/token`), Prelogin (KDF-Parameter), Registrierung, WebAuthn | ja |
| **Api** | Sync, Items, Ordner, Anhänge, Sends, Geräte, 2FA, Organisationen, Notfallzugriff | ja (Kern ≈ 30–35 der 595 Routen) |
| **Notifications** | SignalR-Hub für Live-Sync (nicht Mobile) | optional |
| **Icons** | lädt Favicons der gespeicherten Domains | optional, **Datenschutzproblem** (s. 4.6) |
| **Admin** | Admin-Portal **und** Cleanup-Jobs (Sends, Papierkorb, Grants) | Jobs ja, Portal optional |
| Events, Billing, SSO, SCIM, Key Connector | Enterprise/Cloud | nein |
| **Bitwarden Lite** (Self-Host-Image) | fünf .NET-Prozesse + nginx unter supervisord, benötigt eine von Bitwarden ausgestellte Installations-ID | — |
| **Vaultwarden** (Drittprojekt, Rust) | API-kompatible, schlanke Re-Implementierung des Servers, ein Binary, SQLite/Postgres/MySQL | Referenz für „schlank“ |

### 1.2 Clients

| Client | Technik | Bemerkung |
|---|---|---|
| Browser-Extension | TypeScript/Angular, Rust-SDK als WASM | Chromium MV3 (Service Worker); Firefox und Safari weiterhin MV2; **kein Firefox-für-Android-Build** |
| Web-Vault | Angular-SPA, vom Server ausgeliefert | Der Server liefert hier den Client-Code — im Modell „bösartiger Server“ ein Grundproblem |
| Desktop | Electron | Biometrie, SSH-Agent, Native Messaging zur Extension |
| CLI | Node.js | npm-Paket (im April 2026 kompromittiert, s. 5) |
| Android | Kotlin, Jetpack Compose, Hilt, Room, Retrofit; Rust-SDK via UniFFI/JNA | minSdk 29, target 37; Flavors `standard` (mit Firebase/FCM) und `fdroid` (ohne Push-Ersatz) |
| iOS | Swift | nicht Teil unseres Umfangs |

---

## 2. Kryptografie und Schlüsselhierarchie (wie sie heute ist)

```
Master-Passwort + E-Mail als Salt + KDF-Parameter (vom Server geliefert, NICHT authentisiert)
        │  PBKDF2-SHA256 600k (Login-Untergrenze nur 5 000)  oder  Argon2id (t=6, 32 MiB, p=4)
        ▼
   Master Key (32 B) ──► PBKDF2 (1 Runde) ──► Master-Password-Hash ──► Server (der speichert PBKDF2-SHA512 100k darüber)
        │  HKDF-Expand "enc"/"mac"
        ▼
   Stretched Master Key  ──wrappt──►  User Key (V1: AES-256-CBC+HMAC 64 B; V2: XAES-256-GCM/COSE mit Key-ID)
                                         │
         ┌───────────────────────────────┼─────────────────────────────┬───────────────────────────┐
         ▼                               ▼                             ▼                           ▼
  RSA-2048 Private Key (OAEP-SHA1)  ML-DSA-44 Signaturschlüssel (V2)  Item-Keys (pro Item)    Ordner, Sends …
         │                         signiert Public Key + SecurityState   │
         ▼                                                               ▼
  Org-Keys, Notfallzugriff, Trusted Devices,                      Felder einzeln (V1) bzw. ganzes Item als
  Login-with-Device: alles unsigniertes RSA-OAEP                  Blob (V2, nur persönlich); Anhang-Keys
```

**Stand der „V2“-Account-Krypto (Ende 2026):**
- KDF: Seit Release 2026.2.1 hebt der Client Konten mit niedriger Iterationszahl beim nächsten Entsperren auf 600 000 an. Ein bösartiger Server kann beim Prelogin aber weiterhin 5 000 liefern, deshalb bleibt BW07 offen.
- Neue Registrierungen erzeugen seit 2026.11 V2-Konten. Die Migration bestehender Konten ist hinter einem Feature-Flag, standardmäßig aus.
- ML-DSA-44 wird für die Account-Signatur verwendet, **allein, nicht hybrid**.
- **Kein ML-KEM / kein hybrider KEM.** Alles Teilen (Organisationen, Notfallzugriff, Geräte) läuft über RSA-2048. Laut Hersteller kommt hybrides ML-KEM 2027.
  Belegt ist dieser Plan nur durch einen Blogbeitrag vom Dezember 2026, es gibt weder ADR noch Code.
  → Jeder heute mitgeschnittene oder gestohlene Datenbankinhalt mit RSA-gewrappten Schlüsseln ist ein „Harvest now, decrypt later“-Ziel.
- `akd-watch` (Key Transparency) existiert nur als Auditor; kein Client nutzt ein Schlüsselverzeichnis.

---

## 3. Protokoll: Login, Sync, Benachrichtigungen

| Bereich | So macht es Bitwarden | Konsequenz |
|---|---|---|
| Login | OAuth2-Password-Grant mit clientseitig abgeleitetem Hash; der Hash ist ein billiger Schritt vom Master Key entfernt | Ein bösartiger Server kann über manipulierte KDF-Parameter ein billig zu knackendes Orakel erzwingen (ETH-Angriff BW07) |
| Tokens | Access-Token = JWT, 1 h; Refresh-Token opak, gleitend 7–60 Tage, nicht rotiert | Security Stamp wird nur beim Refresh geprüft: nach Passwortwechsel bleibt ein Access-Token bis zu 1 h gültig |
| 2FA | TOTP, E-Mail, WebAuthn, YubiKey, Duo | **2FA-Seeds, Recovery-Codes und API-Keys liegen serverlesbar in der DB** |
| Sync | `/sync` liefert immer einen **vollständigen Snapshot**; Änderungen erkennt der Client über `accounts/revision-date` | Ineffizient bei großen Tresoren; keine Delta-Synchronisation |
| Konflikte | Optimistic Concurrency über `lastKnownRevisionDate` mit 1 s Toleranz, ohne Angabe gilt „last writer wins“ | Offline-Bearbeitung ist praktisch nicht vorgesehen |
| Live-Updates | SignalR für Web/Desktop/Extension; Mobile-Push über FCM/APNs, bei Self-Host **über Bitwardens Cloud-Relay** | Self-Hosting ohne Cloud-Relay = kein Push auf Mobilgeräten |

### 3.1 Was der Server sieht (Metadaten)

Klartext für den Server sind unter anderem:
- Item-ID, Besitzer, Typ (Login/Karte/Identität/…), Erstell-, Änderungs-, Lösch- und Archivdatum, Re-Prompt-Flag.
- Ordner- und Favoritenzuordnung (nur der Ordner*name* ist verschlüsselt).
- Anhanggrößen.
- Im klassischen Format die **JSON-Struktur**: ob ein TOTP existiert, wie viele URIs, Felder und Passworthistorie-Einträge.
- URI-Match-Typen und einige Datumsfelder.

Das neue Blob-Format (`format_version`) verbirgt die Struktur, gilt aber nur für persönliche V2-Items, und Typ/ID/Re-Prompt/Ordner bleiben trotzdem unauthentisiert außerhalb.

### 3.2 Was ein Datenbank-Dump bei Self-Host preisgibt

- Alle Metadaten von oben, E-Mails, Gerätenamen, IPs, Organisationsstruktur.
- **2FA-Geheimnisse im Klartext.**
- Alle RSA-gewrappten Schlüssel (HNDL-Ziel).
- Da die Data-Protection-Schlüssel bei Self-Host **unverschlüsselt neben der DB** liegen (und im Lite-Backup enthalten sind), werden auch der Server-Hash und der gewrappte User Key lesbar. Damit ist ein **Offline-Angriff auf das Master-Passwort** möglich; die Kosten bestimmt allein die Client-KDF.

---

## 4. Browser-Extension

### 4.1 Aufbau
- Chromium: MV3 mit Service Worker. Firefox/Safari: MV2 mit persistenter Hintergrundseite.
- Host-Permissions für alle Seiten ab Installation; CSP mit `wasm-unsafe-eval`.
- Zwei statische Content-Scripts, der Rest wird programmatisch injiziert; ein Script im MAIN-World patcht `navigator.credentials` für Passkeys.
- Popup ist eine eigene Angular-App mit eigener WASM-SDK-Instanz.
- Inline-Menü: Top-Layer-Popover → geschlossener Shadow Root → Extension-iframe → sandboxed iframe.

### 4.2 Auffällige Befunde aus dem Code
- Der entsperrte **User Key liegt ungewrappt in `chrome.storage.session`**; der entschlüsselte Tresor wird unter einem Session-Key auf die Platte geschrieben.
- Der Passkey-Authenticator der Extension ist TypeScript auf WebCrypto (nicht Rust), ohne PRF; das UV-Flag wird gesetzt, ohne dass wirklich verifiziert wird.
- Passwörter erreichen beim Ausfüllen das Content-Script; TOTP-Codes erreichen den Inline-Menü-Frame schon vor dem Klick.
- Eine selbst gehostete Server-URL wird ohne Prüfung des Servers akzeptiert.
- Kein reproduzierbarer Build; Release-Zip ≈ 30 MB.

### 4.3 Standard-Matching
- „Base domain“ ist Standard, also werden Zugangsdaten auf **allen Subdomains** angeboten.
- Wichtig für uns: `ts.net` ist ein Public Suffix. Base-Domain-Matching würde dort ein ganzes Tailnet als *eine* Site behandeln.

### 4.4 Veröffentlichte Angriffe (Auswahl, Details in `research/07`)

| Angriff | Kern | Lehre |
|---|---|---|
| DOM-basiertes Extension-Clickjacking (Tóth, DEF CON 33, 2025) | Inline-Autofill-UI liegt im Seiten-DOM und kann unsichtbar gemacht werden; alle 11 getesteten Manager betroffen | Keine geheimnisfreigebenden Klicks im Seiten-DOM |
| Cross-Origin-iframe-Autofill (Flashpoint 2023) | Füllen in fremde iframes; Base-Domain-Matching | Nur füllen, wenn der *Frame-Origin* passt; exakter Host als Standard |
| Passkey-Origin-Fehler (Cure53 BWN-14-003/004/005, CVE-2026-144661) | rpId-Suffixprüfung, sandboxed iframe, Permissions-Policy ignoriert | Origin nur vom Browser, rpId gegen PSL, opake Origins ablehnen |
| Lieferkette (Cyberhaven 2024, Trust Wallet 2025, **Bitwarden-CLI-npm 2026.4.0**) | Kompromittierte Store-Konten, CI-Secrets, GitHub Actions | Offline-Signaturschlüssel, Verified CRX Uploads, keine Store-Keys im CI, gepinnte Actions |
| KI-Browser-Agenten bedienen entsperrte Extension (2026) | Prompt-Injection steuert Agent | Sensible Aktionen nur mit Geste in Extension-UI |

---

## 5. Android-App

### 5.1 Architektur
- Kotlin, Compose + Navigation 3, Hilt, MVVM.
- Room **ohne** SQLCipher (die Inhalte sind bereits serververschlüsselt), dazu drei SharedPreferences-Stores.
- Retrofit/OkHttp auf Plattform-TLS, kein Pinning.
- Das Rust-SDK (UniFFI/JNA) übernimmt inzwischen auch API-Aufrufe und Zustand.
- Rust-Bibliothek 17,5 MiB (arm64); APK 93 MiB (fdroid) bzw. 138 MiB (standard).

### 5.2 Schwachstellen = unsere Chancen (belegt in `research/04`, §8 und §13)

| # | Problem bei Bitwarden | Beleg |
|---|---|---|
| 1 | **Keine Offline-Bearbeitung**: Anlegen/Ändern = erst POST, dann lokal speichern; kein Outbox-Muster | `CipherManagerImpl`; Forum-Request seit 2018, 274 Stimmen |
| 2 | **Keine verifizierte Aufrufer-Identität beim Autofill**: keine Prüfung von Signaturzertifikat oder Digital Asset Links; `webDomain` wird jeder App geglaubt | Code-Analyse |
| 3 | Passkeys in nativen Apps abhängig von Googles gehosteter Asset-Links-API | Issues #5329, #7451 offen |
| 4 | Biometrie-Key AES-128-CBC, kein StrongBox; jeder Prozess-Tod sperrt | #4650, #4366 |
| 5 | Sync ohne Google: nur Vollsync, beim Öffnen nach 30 min; F-Droid = manuell | Code |
| 6 | Suche nur Teilstring über Name/Untertitel/URI; keine Tags, keine Sortierung | Forum: Sortierung 678, Tags 491 Stimmen |
| 7 | Autofill-Lücken: kein Update beim Speichern, kein Speichern im Kompatibilitätsmodus, TOTP nur über Zwischenablage | #6107 (165 👍) |
| 8 | „Online“ heißt „hat Internet“, nicht „Server erreichbar“; URL-Prüfung nur syntaktisch | Code |
| 9 | Groß (93–138 MiB) | Releases |
| 10 | TLS über `ring` ohne hybriden PQ-Schlüsselaustausch | SDK-Abhängigkeiten |

### 5.3 Plattformzwänge Ende 2026
- **Developer Verification:** seit 2026-09-30 in Brasilien, Indonesien, Singapur und Thailand durchgesetzt. Der globale Rollout beginnt im Januar 2027; bis März 2027 sind alle Installationsquellen erfasst, auch F-Droid, GitHub und Obtainium.
  - Wer installiert, braucht für Apps nicht registrierter Entwickler den einmaligen „Advanced Flow“ (Entwickleroptionen, Neustart, 24 h Wartezeit) oder ADB.
  - Die Registrierung selbst ist überschaubar: 25 USD, Ausweis und Adressnachweis (research/04 §15).
- Android 17 Advanced Protection entzieht Accessibility-Services, die nicht als Bedienungshilfe deklariert sind.
- Der Keystore kann in Android 17 ML-DSA (nur mit KeyMint V5, also geräteabhängig), aber **kein ML-KEM**. StrongBox kann nur P-256/AES/HMAC.
- Das Standard-TLS von Android 17 bietet X25519MLKEM768 nicht standardmäßig an (nur hinter einem Flag).
- Der systemweite Import/Export über Credential Exchange braucht Play-Services.
- Ein VPN pro Profil; „Privates DNS“ kollidiert weiterhin mit MagicDNS.

---

## 6. Vaultwarden als Gegenentwurf
- Ein einziges Rust-Binary (Rocket), SQLite/Postgres/MySQL, WebSocket-Benachrichtigungen, einfaches Admin-Panel.
- API-kompatibel zu den offiziellen Clients, deshalb an deren Protokoll und Krypto-Entscheidungen gebunden.
- Sicherheitslage: 37 Advisories von 2024-12 bis 2026-10. Etwa die Hälfte sind Autorisierungsfehler bei Organisationen, der Rest betrifft SSO, Admin-Panel, Icon-SSRF, Rate-Limiting/2FA und Send-Limits. **Keines bricht die Verschlüsselung.**
- Lehren: Die Angriffsfläche steckt im Server-Funktionsumfang (Organisationen, Admin-Web, Icon-Fetcher), nicht in der Krypto. Weniger Features im Server bedeutet weniger Lücken.
- Vaultwarden prüft den Security Stamp bei jeder Anfrage (Bitwarden nur beim Refresh).

---

## 7. Die ETH-Zürich-Analyse (USENIX Security 2026, ePrint 2026/058)

Das Bedrohungsmodell der Studie ist ein **vollständig bösartiger Server**. Gegen Bitwarden fand sie 12 Angriffe; alle haben dieselbe Ursache: Clients vertrauen unauthentisierten Serverdaten.

| ID | Angriff | Ursache | Bitwarden-Reaktion |
|---|---|---|---|
| BW01–03 | Schlüsselsubstitution bei Org-Auto-Enrolment, Key-Rotation, Key-Connector | öffentliche Schlüssel nicht authentisiert | Fingerprint-Bestätigungen; signierte Org-Keys „in Entwicklung“ |
| BW04 | Item-Metadaten lesbar/änderbar | Metadaten nicht authentisiert verschlüsselt | **akzeptiert** |
| BW05/06 | Feldvertauschung; Passwort-Chiffrat als URL → Leak über Icon-Anfrage | keine Schlüsseltrennung pro Feld/Item | Item-Keys + URI-Checksummen |
| BW07 | KDF-Iterationen auf 1 setzen → billiger Hash | KDF-Parameter vom Server, unauthentisiert | **akzeptiert, in Untersuchung** (Untergrenze 5 000) |
| BW08/09 | Fremde Organisation injizieren / Org-Keys überschreiben | keine Sender-Authentisierung | **akzeptiert**, signierte Keys geplant |
| BW10–12 | Item-Keys abschalten; Downgrade auf CBC ohne MAC; User-Key-Fälschung | Legacy-Modi und servergesteuerte Feature-Flags | Typ 0 wird für den User Key **weiterhin akzeptiert** |

**1Password in derselben Studie (Vier-Hersteller-Fassung):** sechs Angriffe. Der Secret Key macht dort den KDF-Downgrade wertlos. Untergeschobene öffentliche Schlüssel bei neuen und geteilten Tresoren und eingeschleuste Tresore (RSA-OAEP ohne Senderauthentisierung) funktionieren trotzdem; 1Password nennt sie „bekannte Einschränkungen“. Für uns heißt das: Der Account Secret Key ist nötig, reicht aber allein nicht. Schlüssel-Authentisierung, senderauthentisierte Wraps und signierte Manifeste bleiben Pflicht.

**Kernaussage für PassReach:** Ende-zu-Ende-Verschlüsselung allein reicht nicht. Der Client muss *alles* authentisieren, was der Server liefert:
- KDF-Parameter,
- öffentliche Schlüssel,
- Mitgliedschaften,
- Metadaten,
- Vollständigkeit und Aktualität des Tresors (Rollback).

Das wird in `03-sicherheitsarchitektur-krypto.md` konkret umgesetzt.

---

## 8. Lizenzen und was das für uns bedeutet

| Repo | Lizenz | Konsequenz |
|---|---|---|
| bitwarden/server | AGPL-3.0, **außer `bitwarden_license/`** (proprietär, mit Wettbewerbsklausel) | `bitwarden_license/` nicht einmal als Vorlage für Code nutzen |
| bitwarden/clients | GPL-3.0, außer `bitwarden_license/` | wie oben |
| bitwarden/android | GPL-3.0 | — |
| bitwarden/sdk-internal | GPL-3.0-only **oder** Bitwarden-SDK-Lizenz | Für ein unabhängiges Projekt nur die GPL-Route; eine Abhängigkeit würde PassReach GPL-3.0-only machen |
| vaultwarden | AGPL-3.0-only | — |
| passkey-rs | MIT/Apache-2.0 | als Abhängigkeit nutzbar |
| credential-exchange (CXF) | MIT | nutzbar |

**Regel für PassReach:**
- Bitwarden ist **Referenz für Verhalten, Fehlerbilder und Testfälle**. Es wird kein Code übernommen (Clean-Room-Prinzip: wir lesen Konzepte, schreiben eigenen Code).
- Ausnahmen sind nur permissiv lizenzierte Bibliotheken als echte Abhängigkeiten (z. B. passkey-rs, falls geeignet).
- Die Projektlizenz ist eine offene Entscheidung (siehe `06-entscheidungen.md`).

---

## 9. Übernehmen, verbessern, weglassen

| Übernehmen (bewährt) | Verbessern (Schwächen) | Weglassen (Angriffsfläche ohne Nutzen für uns) |
|---|---|---|
| Ende-zu-Ende-Verschlüsselung, Server ohne Klartext | KDF-Parameter und Salt authentisieren, zufälliges Salt statt E-Mail | Web-Vault, das der Server ausliefert |
| Per-Item-Schlüssel | **ein** AEAD-Objekt pro Item inkl. aller Metadaten, gebunden an ID/Version | Icon-Proxy / Favicon-Fetching über Dritte |
| Gemeinsamer Rust-Kern für alle Clients | hybrides PQ (ML-KEM + ML-DSA) **ab Version 1**, keine RSA | Billing, SSO, SCIM, Enterprise-Policies, Events |
| Schlüsselspeicher mit Handles, Zeroize | signiertes, monotones Tresor-Manifest gegen Rollback/Injektion | Server-Feature-Flags, die Krypto-Verhalten steuern |
| Fingerprint-/Safety-Number-Konzept | signierte Geräteliste: der Server kann keine Geräte hinzufügen | Legacy-Formate jeder Art |
| Passkey-Speicherung, CXF-Import/-Export | Offline-first mit Outbox und Konfliktauflösung | Push über Google/Cloud-Relay |
| Testkorpora (test-the-web, map-the-web) als Inspiration | Autofill mit verifizierter Aufrufer-Identität (Android) und Frame-Origin (Browser) | 2FA-Geheimnisse serverlesbar speichern |
| — | Delta-Sync statt Voll-Snapshot | — |
