# 04 — Systemarchitektur: Welche Software entsteht

> **Hinweis:** Protokoll, API und Datenformate sind in `08-protokoll-praezisierung.md` verbindlich festgelegt (Vorrang bei Widerspruch). Produktumfang und Abläufe stehen in `07`, die Gestaltung in `09`.
>
> **Änderungen durch SCR-02** (2026-12-12, `docs/scr/SCR-02-matching-and-fill-rules.md`): §6.2 Regel 2 (Passwort nur in Felder, die beim Füllen `type=password` sind, ADR 0207) und neue Regel 3a (Ziel des Formulars, ADR 0205).

Vom Groben ins Detail: §1 nennt alle Produkte, §2 die gemeinsame Technik, §3–§8 beschreiben jede Komponente, §9 den Betrieb mit Tailscale.

---

## 1. Produktübersicht

| # | Produkt | Was es ist | Plattform / Sprache | Umfang v1 |
|---|---|---|---|---|
| P1 | **PassReach Core** | Gemeinsamer Rust-Kern: Krypto, Formate, Tresorlogik, Sync-Engine, Autofill-Matching, Import/Export, Passwortgenerator, TOTP | Rust (Bibliothek) | ja |
| P2 | **PassReach Server** (`passreachd`) | Zero-Knowledge-Sync-Server: Konten, Geräte, Ketten, Tresor-Logs, Blobs, Sitzungen, Live-Events | Rust, ein Binary, SQLite | ja |
| P3 | **PassReach Admin** (`passreach-admin`) | Server-Verwaltung: Setup-Assistent, Einladungen (QR), Status, Backup/Restore, Standby-Promote, Diagnose; CLI und TUI | Rust | ja |
| P4 | **PassReach CLI** (`passreach`) | Vollwertiger Client für Terminal und Skripte; zugleich Referenz-Client für Tests | Rust | ja |
| P5 | **Browser-Extension** | Chromium (Chrome, Edge, Brave, Vivaldi), Firefox Desktop; später Firefox Android, Safari | TypeScript + Core als WASM | ja (Chromium + Firefox) |
| P6 | **Android-App** | Native App mit Autofill-Service, Credential-Manager-Provider (Passkeys + Passwörter), Offline-first | Kotlin/Compose + Core via UniFFI | ja |
| P7 | **Deployment-Kit** | systemd-Units, Container-Image, Tailscale-Serve-Konfiguration, Litestream-Vorlage, Backup-Skripte, Hardening-Profil | Konfiguration/Doku | ja |
| P8 | **Spezifikation & Testvektoren** | Protokoll-Spec, CDDL-Schemas, Testvektoren, Bedrohungsmodell; die Grundlage für alternative Implementierungen | Markdown/CDDL/JSON | ja |
| P9 | Desktop-App | Tauri mit Core; Biometrie für die Extension per Native Messaging | Rust + Web-UI | später |
| P10 | iOS-App | Swift + Core via UniFFI | — | später |
| P11 | Web-Admin-Dashboard | Nur Statusanzeige, nur lokal/Tailnet, ohne Tresorzugriff | — | später, optional |

**Bewusst kein Web-Vault:** Ein vom Server ausgelieferter Web-Client würde das Vertrauensmodell aufheben, weil der Server den Code liefern würde, der die Schlüssel sieht. Die volle Tresorverwaltung am Desktop übernimmt die Extension (Seitenleiste bzw. eigener Tab), später die Desktop-App.

```
                         ┌───────────── P8 Spezifikation + Testvektoren ─────────────┐
                         ▼                                                            ▼
                  ┌─── P1 Core (Rust) ─────────────────────────────────┐        P2 Server (Rust)
                  │ pr-crypto · pr-format · pr-vault · pr-sync ·        │        passreachd
                  │ pr-client · pr-match · pr-import · pr-gen · pr-totp │        + P3 passreach-admin
                  └───────┬───────────────┬────────────────┬────────────┘              ▲
                     UniFFI│          wasm-bindgen    native│                            │ HTTPS (tailscale serve)
                          ▼               ▼                 ▼                            │
                    P6 Android      P5 Extension        P4 CLI  ─────────────────────────┤
                    (Kotlin)        (TS + WASM)         (Rust)                            │
                          └───────────────┴─────────────────┴──── Tailnet (WireGuard + ML-KEM) ┘
```

---

## 2. Gemeinsame Technik und Repository-Struktur

**Monorepo** (D-08): Protokoll, Kern und alle Clients ändern sich in v1 zusammen. Ein Repo erzwingt, dass Testvektoren, Server und Clients synchron bleiben.

```
passreach/
├── spec/                       # P8: protocol.md, cddl/*.cddl, vectors/*.json, threat-model.md
├── crates/
│   ├── pr-crypto/              # Suite PR1, Traits Kem/Sig/Aead/Kdf, Key-Typen mit zeroize
│   ├── pr-format/              # kanonisches CBOR, alle Strukturen aus spec/cddl, Parser (fuzzed)
│   ├── pr-account/             # Kontokette, Passwort-Umschlag, Geräte, Notfallkit, Kontakte
│   ├── pr-vault/               # Item-Modell, Item-Verschlüsselung, Commits, Merge
│   ├── pr-sync/                # Sync-Engine, Outbox, Konfliktbehandlung, Server-Client (HTTP)
│   ├── pr-store/               # lokale Persistenz-Abstraktion (SQLite nativ, IndexedDB/WASM-Adapter)
│   ├── pr-client/              # öffentliche Client-API (Handles, Zustandsmaschine Locked/Unlocked)
│   ├── pr-match/               # URL-/App-Matching, Public Suffix List, Formular-Klassifikation (Daten)
│   ├── pr-import/              # Bitwarden JSON/CSV, KeePass KDBX, CXF, 1Password 1PUX, CSV generisch
│   ├── pr-sigil/               # berechnete Siegel und Heimsiegel (SVG, Braille), siehe 09 §5
│   ├── pr-gen/                 # Passwort-/Passphrasen-Generator (EFF-Wortliste), Stärkeschätzung
│   ├── pr-totp/                # TOTP/HOTP/Steam, otpauth-URI-Parser
│   ├── pr-ffi/                 # UniFFI-Bindings (Android, später iOS)
│   ├── pr-wasm/                # wasm-bindgen-Bindings (Extension)
│   ├── pr-server/              # passreachd (axum, rustls, sqlx/SQLite)
│   ├── pr-admin/               # passreach-admin (CLI + TUI mit ratatui)
│   └── pr-cli/                 # passreach (Client-CLI)
├── apps/
│   ├── extension/              # TypeScript, Build mit Vite, UI mit Preact
│   └── android/                # Gradle, Kotlin, Compose
├── design/                     # tokens.json, Schriften, Symbol-Sprite (09)
├── i18n/                       # Fluent-Dateien de/en
├── tests/sites/                # eigene Testseiten und Angriffsseiten
├── tools/                      # mock-server, evil-server, vectors
├── deploy/                     # P7: systemd, Containerfile, tailscale serve, litestream.yml, backup/
├── docs/                       # Analyse, Architektur, Plan (dieses Verzeichnis)
└── .github/                    # CI: SHA-gepinnte Actions, reproduzierbare Builds, Signatur-Workflow
```

| Thema | Entscheidung |
|---|---|
| Rust | stabile Toolchain festgelegt (`rust-toolchain.toml`), Edition 2024; `cargo-deny` (Lizenzen, Advisories, Duplikate), `cargo-vet` für Abhängigkeitsprüfungen, `cargo-audit` |
| Serialisierung | deterministisches CBOR auf der Leitung und für alles Signierte; JSON nur für Admin-Ausgaben und Export |
| API-Stil | HTTP/1.1+2 REST-artig mit CBOR-Bodies, versioniert unter `/v1/`; Live-Events per **Server-Sent Events** |
| Fehlermodell | typisierte Fehlercodes in der Spec; der Client zeigt Ursachen verständlich an (Netz, VPN, TLS, Identität, Auth, Konflikt) |
| Zeit | Server-Zeit nur informativ; Sicherheitsentscheidungen nutzen Zähler, keine Uhren |

---

## 3. P1 — Core (Rust)

### 3.1 Öffentliche Client-API (Auszug, gilt gleichermaßen für UniFFI und WASM)

```
Client::new(store, platform_hooks) -> Client
client.status() -> Locked | Unlocked{account} | NoAccount
client.onboarding.create_account(server_invite, password) -> EmergencyKit
client.onboarding.pair_as_new_device(qr|code) -> PairingSession ; confirm_sas()
client.onboarding.login_with_emergency_kit(kit, password)
client.unlock_with_password(pw) / unlock_with_platform_key(handle) / lock()
client.vault.list(filter, sort) -> [ItemSummary]        # nur Anzeigefelder
client.vault.search(query) -> [ItemSummary]             # Volltext im Speicherindex
client.vault.get(item_id) -> ItemView                   # Felder einzeln, sensible Felder als Handle
client.vault.reveal(item_id, field) -> SecretString     # explizit, auditiert
client.vault.create/update/delete/restore(...)          # schreibt in Outbox, sofort lokal sichtbar
client.autofill.candidates(origin | app_identity) -> [Candidate]
client.autofill.fill_payload(candidate, context) -> FillPayload  # nur nach Nutzeraktion
client.passkeys.create/get(request, verified_origin) -> Response
client.totp.code(item_id) -> {code, remaining}
client.sync.now() / sync.state() -> {last_ok, pending_writes, conflicts, server_identity_ok}
client.devices.list/revoke ; client.sharing.* ; client.export/import ; client.generator.*
client.diagnostics.check_server(url) -> [Step{dns, tcp, tls, pq_kex, server_identity, auth}]
```

### 3.2 Sync-Engine (`pr-sync`)
Verbindlich: `08` §4 und §5.
- **Offline-first:** Jede Änderung landet sofort lokal (verschlüsselt) und in der **Outbox**. Die Oberfläche zeigt „ausstehend“.
- **Pull:** `GET /v1/vaults/{id}/commits?after=zähler` liefert neue Commits und Records; der Client prüft die Kette (`08` §4.3). Das ist Delta-Sync statt Voll-Snapshot; ein Snapshot wird nur für neue oder lange abwesende Geräte geladen.
- **Push:** Der Client führt zuerst zusammen und sendet dann **einen** Commit auf dem aktuellen Kopf. Hat sich der Kopf bewegt (`409 HeadMoved`), wiederholt er.
- **Zusammenführen** geschieht nur im Client, feldweise über die gemeinsame Basis-Revision. Echte Konflikte behalten beide Werte; es gibt nie stillen Datenverlust.
- **Auslöser:** beim Öffnen, beim Entsperren, nach jeder Änderung, per SSE-Ereignis, periodisch, manuell.
- **Mehrere Server-Endpunkte:** geordnete Liste mit Umschaltung; die Server-Identität muss bei allen gleich sein.

### 3.3 Matching (`pr-match`)
Verbindlich: `08` §6. Drei Stufen: **Treffer** (Standardmodus gleicher Host), **Verwandt** (gleicher registrierbarer Domainname, Füllen nach einmaliger Bestätigung) und **Kein Bezug** (nur über Suche, mit Warnung). Private Einträge der Public Suffix List (`ts.net`, `github.io` …) gelten als Grenze. Formularklassifikation liegt als testbare Regeldaten vor.

---

## 4. P2 — Server `passreachd`

### 4.1 Aufgaben (und bewusst nicht)

| Macht der Server | Macht der Server nicht |
|---|---|
| Kontoanlage per Einladung, Geräteauthentisierung (Challenge-Response), Sitzungen | Passwörter prüfen außer beim Notfallkit-Login (nur HMAC-Verifier) |
| Speichern und Ausliefern von Kontoketten, Commit-Ketten der Tresore, Mitgliederlisten, Blobs | Irgendetwas entschlüsseln; Favicons laden; Mails versenden (v1) |
| Prüfen von Signaturen und Kettenregeln (zusätzlich zum Client, verhindert Datenmüll) | Krypto-Verhalten der Clients steuern |
| Annahme von Commits nur auf dem aktuellen Kopf (Compare-and-Swap), Aufräumen nach Fristen, Speicherkontingente | Web-Client ausliefern |
| Pairing-Relay (Chiffrat-Postfach mit Ablauf) | 2FA-Seeds speichern |
| Live-Events per SSE (nur „Tresor X hat neue seq“) | Push über Google/Apple-Relays |
| Rate-Limiting, Audit-Log, Metriken, Health | — |

### 4.2 Technik
- **axum** + **tokio**; **rustls** mit **aws-lc-rs** und X25519MLKEM768, falls der Server TLS selbst terminiert (Variante C). Hinter `tailscale serve` lauscht er auf einem Unix-Socket.
- **SQLite** (WAL-Modus) über `sqlx` mit Migrationen. Ein Abstraktions-Trait erlaubt später PostgreSQL, ist aber nicht Teil von v1.
- **Blob-Speicher:** Dateisystem, inhaltsadressiert (SHA-512-Name); optional S3-kompatibel (später).
- Konfiguration über eine TOML-Datei und Umgebungsvariablen; Geheimnisse über `systemd-creds`/Dateien, nie in der Kommandozeile.
- Optional (Ausbaustufe): Tailscale-`whois` über den LocalAPI-Socket als **zusätzliches** Gate („nur Geräte mit Tag X“). Das ersetzt nie die App-Authentisierung.

### 4.3 Datenmodell (Server)

```
server_identity (srv_sig_pub, srv_sig_priv_wrapped, created_at)
accounts        (account_id, genesis_hash, chain_head_seq, quota, created_at, disabled)
chain_entries   (account_id, seq, entry_cbor, entry_hash)                -- signiert vom Konto
devices         (device_id, account_id, dk_sig_pub, dk_kem_pub, added_seq, revoked_seq, last_seen)
pw_envelopes    (account_id, envelope_cbor, auth_verifier_hmac)          -- nur für Notfallkit-Login
recovery_env    (account_id, envelope_cbor)                              -- optional
vaults          (vault_id, kind{personal,shared}, owner_account, epoch, head_seq)
vault_members   (vault_id, seq, member_log_entry_cbor)                   -- signiert von Admin-Mitglied
key_grants      (vault_id, epoch, account_id, grant_cbor)                -- KEM-Kapsel + Signatur
commits         (vault_id, counter, commit_hash, commit_cbor, received_at)        -- lineare Kette je Tresor
records         (vault_id, item_id, revision, record_hash, record_cbor, size)     -- aktueller Stand
record_archive  (vault_id, item_id, revision, record_cbor, superseded_at)         -- 90 Tage für Basis-Nachladen
blobs           (blob_id, vault_id, size_padded, sha512, path, refcount)
contacts_dir    (account_id, published_card_cbor)                        -- zum Finden, nicht zum Vertrauen
pairing_mailbox (pairing_id, expires_at, sealed_payload)
sessions        (token_hash, device_id, expires_at)
invites         (invite_id, token_hash, created_by, expires_at, used_at)
audit_events    (id, account_id, device_id, kind, ip, at)                -- für Nutzer sichtbar
```

### 4.4 API v1
Die vollständige Endpunktliste mit Feldern, Fehlercodes und Limits steht in `08` §8.

### 4.5 P3 — `passreach-admin`
Das ist das „gute serverseitige Tool“. Es läuft lokal auf dem Server (Unix-Socket mit Peer-Credentials, kein Netzwerk) und hat zwei Oberflächen: CLI und TUI.

| Befehl | Zweck |
|---|---|
| `passreach-admin init` | Assistent: Datenverzeichnis, Server-Identität, Tailscale-Erkennung, `tailscale serve`-Konfiguration vorschlagen, systemd-Unit installieren, erster Einladungscode |
| `invite create [--name]` | Einladung als QR-Code im Terminal + Link; enthält Server-URL(s), Server-Fingerprint, Token |
| `status` | Rolle (Primär/Standby), Version, Konten, Geräte, Speicher, letzte Sicherung, Replikationsverzug, Zertifikatsablauf, ob PQ-TLS aktiv ist |
| `accounts list/disable/quota` | Kontoverwaltung, ohne Inhaltszugriff |
| `backup now/verify/restore` | konsistenter Snapshot (SQLite-Backup-API + Blobs) → `age`-verschlüsselt; Wiederherstellungstest in einem temporären Verzeichnis |
| `standby promote/demote` | Zweiknoten-Betrieb (§9) |
| `doctor` | Prüfung von Rechten, systemd-Sandboxing, Socket, Tailscale-Erreichbarkeit, Uhr, freiem Speicher |
| `audit tail` | Sicherheitsereignisse |
| `tui` | interaktive Übersicht (ratatui) mit allen obigen Funktionen |

---

## 5. P4 — CLI `passreach`
- Befehle: `setup`/`pair`/`unlock`/`lock`, `ls`/`search`/`get`/`add`/`edit`/`rm`, `totp`, `gen`, `sync`, `import`/`export`, `history`/`restore`, `health`, `devices`, `status`, `doctor`, `run --env`, `emergency-kit`; später `share` und der SSH-Agent (`05` L-01 bis L-03).
- Ein Agent-Prozess hält die entsperrte Sitzung (Unix-Socket, Peer-UID-Prüfung, Timeout).
- Skriptfähig: `--json`, Exit-Codes, `passreach run --env` injiziert Geheimnisse in Umgebungsvariablen.
- Dient in CI als **Referenz-Client**: Ende-zu-Ende-Tests gegen echte Server.

---

## 6. P5 — Browser-Extension

### 6.1 Aufbau
```
manifest.json  (Chromium: MV3 service_worker; Firefox: MV3 background.scripts, gleiche Codebasis)
├── background/   Worker: Core (WASM) — einzige Stelle mit Schlüsseln; Nachrichten-Router mit Sender-Prüfung
├── offscreen/    Chromium: Zwischenablage-Timer, zweiter Schlüsselanteil (Vorab-Test BX-1)
├── popup/        Schnellzugriff: Suche, Kandidaten für aktuelle Seite, Ausfüllen, TOTP, Generator
├── vault/        Volle Tresorverwaltung als Seitenleiste (sidePanel / sidebar_action) und als Vollbild-Tab; Ersatz für Web-Vault
├── content/      Minimal: Formularerkennung, Ausfüllen auf Befehl; KEINE Drittabhängigkeiten, KEINE Geheimnisse vor Nutzeraktion
├── page-world/   Passkey-Brücke (navigator.credentials) im MAIN-World, ohne Geheimnisse; Origin kommt vom Browser
└── options/      Server-Endpunkte, Pinning-Anzeige, Matching-Standards, Timeouts, Diagnose
```

### 6.2 Sicherheitsregeln (aus research/03 und /07)
1. **Ausfüllen nur nach Nutzeraktion in vertrauenswürdiger UI:** Popup, Seitenleiste, Tastenkürzel, Kontextmenü. Statt eines Inline-Menüs gibt es die **Feldmarke**: ein Zeichen im Eingabefeld ohne Daten, dessen Klick nur das Popup öffnet (`07` §4.2, `09` §6.4). Geheimnisse erscheinen nie im Seiten-DOM, bevor der Nutzer im Popup gewählt hat.
2. Der Background entscheidet pro **Frame** anhand des vom Browser gelieferten `sender.origin`/`frameId`. **Popup aus der Feldmarke (SCR-04 Regel 3; Vorgabe, Entscheidung des Eigentümers ausstehend, SCR-08):** Bevor der Hintergrund nach einem Markenklick `openPopup()` aufruft, vermerkt er **je Fenster**, dass er es tut. Jedes Popup, das in diesem Fenster öffnet, solange der Vermerk lebt (bis `openPopup()` abgeschlossen ist und ein Popup ihn übernommen hat, höchstens 10 s; sofort verworfen, wenn **diese** Anfrage scheitert), ist nach `07` §4.2 gesperrt — auch wenn die Seite inzwischen neu geladen, ein Frame umgeleitet oder einen neuen Tab geöffnet hat. Die Anfrage ist an Tab, Frame und Dokument gebunden (`documentId` entscheidet; ohne `documentId` schlägt die Bindung fehl). Gilt die Bindung nicht mehr oder ist der aktive Tab nicht der des Markenklicks, bleibt das Popup gesperrt **und listet nichts**: Es sagt, dass sich Seite oder Tab geändert haben, und bietet nur die Suche; ein dort ausdrücklich gewählter Eintrag füllt nur in den aktuellen obersten Frame des aktiven Tabs, nach den üblichen Regeln. Unmittelbar vor dem Füllen wird erneut geprüft: Tab im Vordergrund, Origin unverändert, und jedes Zielfeld wird neu klassifiziert. Ein Passwort (auch ein neues Passwort) wird nur in ein Feld geschrieben, das **in diesem Moment** `type=password` ist (TOTP-Codes sind nicht betroffen); sonst wird das ganze Füllen abgelehnt, das Popup nennt den Grund und bietet Kopieren an. Das gilt auch, wenn der Nutzer selbst „Passwort anzeigen“ eingeschaltet hat oder die Seite ein `type=text`-Feld per CSS maskiert (SCR-02, ADR 0207).
3. Kein Ausfüllen in opake/sandboxed Origins und kein automatisches Füllen beim Laden. Fremd-Origin-iframes nur mit expliziter Bestätigung, die den Host nennt.

   **3a. Ziel des Formulars** (SCR-02, ADR 0205): Vor einem Login-Füllen bestimmt das Content-Script das tatsächliche Absendeziel — `formaction` der Standard-Absendeschaltfläche, sonst das `action`-Attribut des Formulars, aufgelöst gegen die Dokument-URL. Attribute werden über die Prototypen gelesen (`Element.prototype.getAttribute.call`), nie über überschreibbare Eigenschaften wie `form.action`. Hat das Ziel einen anderen **registrierbaren Domainnamen** als der Frame (PSL, `08` §6), verlangt das Füllen eine Bestätigung, die den Ziel-Host nennt (`cross-origin-form-action`); ist das Ziel zusätzlich `http`, sagt sie auch, dass die Verbindung nicht verschlüsselt ist. Ziele derselben Site (`www.shop.test` → `accounts.shop.test`) füllen ohne Bestätigung, außer das Ziel ist `http` auf einer `https`-Seite: dann die Warnung `insecure-scheme` mit dem Ziel-Origin (`08` §6 „Füllen auf `http` nur mit Warnung“ gilt für das Ziel des Passworts, nicht nur für die Seite). Erst zur Laufzeit bekannte Ziele (`fetch`, per Skript gesetzte `action`) sind nicht erfasst.
4. Nachrichten werden über den Browser-Sender authentisiert, nie über Payload-Felder. Content-Scripts erhalten nur das konkrete Füll-Payload — keine Trefferzahl, keinen Sperrzustand; die Antwort auf einen Markenklick ist konstant (`{ack: true}`) und wartet nicht auf das Popup (SCR-04 Regel 4).
5. Host-Permissions: `activeTab` + `scripting` reichen für das Füllen im Hauptframe und in gleich-originären Frames. **`activeTab` erreicht keine fremd-originären iframes** (verifiziert); für eingebettete Login-Frames wird die Host-Berechtigung der Frame-Domain gezielt nachgefragt. „Überall“-Rechte gibt es nur optional für die Speichern-Erkennung (D-11). Komfort braucht zusätzlich `scripting` (Nutzer-CSS über `insertCSS` mit `origin: "USER"`, damit Seiten-CSS `::backdrop`, `::before` und `::after` der Marke nie malen kann) und `webNavigation` (Frame-Bindung beim Umleiten verwerfen, beim Öffnen des Popups `documentId` prüfen); keine reicht über die Host-Rechte von Komfort hinaus (SCR-04 Regel 7; die Ergänzung der Berechtigungsliste in `06` D-11 entscheidet der Eigentümer). Den Server-Origin fragt die Extension als feste optionale Berechtigung an; diese dient auch als RP-ID für PRF-Entsperren.
6. `storage.session` nur für Trusted Contexts, kein `web_accessible_resources`-Fingerprinting (`use_dynamic_url`).
7. **Passkeys:** rpId strukturell gegen die PSL prüfen, nur HTTPS, Permissions-Policy beachten, opake Origins ablehnen. Echte Nutzerverifikation (Passwort/PIN/PRF) vor dem Setzen des UV-Flags. Der Authenticator läuft im Rust-Kern (ggf. auf Basis von `passkey-rs`, MIT/Apache).
8. Build mit wenigen, gepinnten Abhängigkeiten; reproduzierbares Zip; eigener CRX-Signaturschlüssel (Verified CRX Uploads); keine Store-API-Keys im CI. **Mozillas Prüfer bauen das WASM aus dem Rust-Quellcode nach und erwarten Bytegleichheit**, deshalb muss der WASM-Build von Anfang an reproduzierbar sein. Ab Chrome 148 gibt es den `browser.*`-Namensraum nativ; `webextension-polyfill` ist archiviert und wird nicht verwendet.

### 6.3 Server-Konfiguration
- Einrichtung per **Einladungslink/QR** (Server-URL(s) + Fingerprint) oder manuell (URL + Fingerprint-Vergleich).
- Die Diagnose zeigt: DNS, TCP, TLS, PQ-Schlüsselaustausch (soweit ermittelbar), Server-Identität, Auth.
- Hinweis bei Firefox mit DoH, der MagicDNS umgeht.

### 6.4 Plattformumfang

| Browser | v1 | Anmerkung |
|---|---|---|
| Chrome, Edge, Brave, Vivaldi, Opera | ja | MV3 Service Worker |
| Firefox Desktop | ja | MV3 mit `background.scripts` (Event Page) |
| Firefox Android | Ausbaustufe | kein Kontextmenü, keine Sidebar, **keine `commands`/`windows`**; Mozilla empfiehlt dort MV2, weil Nutzer MV3-Host-Berechtigungen nicht verwalten können. Popup-Workflow funktioniert |
| Safari | später | benötigt Apple-Entwicklerkonto; seit WWDC26 gibt es einen web-basierten Packager ohne Mac (nur TestFlight/App Store). Kein WebAuthn aus Extension-Seiten, also kein PRF-Entsperren |

---

## 7. P6 — Android-App („besser als Bitwarden“)

### 7.1 Architektur
- Kotlin, Jetpack Compose (Material 3), Navigation, Hilt/Koin (D-12), Coroutines/Flow, MVI-artige ViewModels.
- Rust-Kern per UniFFI. Kotlin enthält **keine Krypto** und keine Tresorlogik.
- minSdk 29 (Android 10), Ziel-SDK aktuell (37). Builds pro ABI (arm64-v8a, armeabi-v7a, x86_64), gestrippt; Ziel: **APK < 25 MiB** pro ABI.
- **Keine Google-Play-Services-Abhängigkeit** in irgendeinem Flavor. Ein Build für alle Kanäle.
- Eigenes TLS über den Rust-Kern (rustls ≥ 0.23.48 + aws-lc-rs → X25519MLKEM768), unabhängig von Conscrypt. Verifiziert: Das Standard-TLS von Android 17 bietet X25519MLKEM768 für OkHttp/`HttpsURLConnection` **nicht** standardmäßig an, nur hinter einem Flag; WebView und gebündeltes Conscrypt ≥ 2.7 können es.
- Schlüsselmaterial in Software (Rust-Kern), nur der Wrap-Schlüssel im Keystore. Keystore-ML-DSA (API 37) setzt KeyMint V5 voraus und ist geräteabhängig; StrongBox kann ohnehin nur P-256/AES/HMAC.
- „Lokales Netz“ wird über das Netzwerk-Interface erkannt (VPN), nicht über Adressbereiche wie 100.64.0.0/10.

### 7.2 Komponenten
| Komponente | Funktion |
|---|---|
| `AutofillService` | Eigene Parser-Heuristik für die AssistStructure, Inline-Vorschläge (IME), Speichern **und Aktualisieren**, TOTP direkt in OTP-Felder füllen, mehrstufige Logins (Benutzername → Passwort auf zweiter Seite) |
| **Aufrufer-Verifikation** | Paketname + Signaturzertifikat (`PackageManager`/`SigningInfo`). `webDomain` nur von Browsern einer gepflegten Allowlist (Paket + Zertifikat). App↔Web-Zuordnung nur über `assetlinks.json`, die direkt geladen, gecacht und geprüft wird, ohne Googles DAL-API. Unbekannte Apps: Nutzer bestätigt einmalig die Zuordnung „App X (Zertifikat …) ↔ Item Y“, die im Item gespeichert wird |
| `CredentialProviderService` | Passkeys und Passwörter über Credential Manager; privilegierte Browser per Allowlist; echte Nutzerverifikation. Systemweiter Import/Export über Credential Exchange setzt Play-Services voraus. Wir bieten stattdessen dateibasiertes CXF/JSON an |
| Schnelleinstellungs-Kachel und Benachrichtigungsaktion | Schnellsuche/Kopieren, wenn Autofill nicht greift. **Kein Accessibility-Service** (Advanced Protection, Missbrauchspotenzial) |
| Sync-Worker | WorkManager-Backstop; beim Öffnen/Entsperren; SSE-Stream im Vordergrund; optional **UnifiedPush** (z. B. ntfy im Tailnet) |
| Entsperren | Biometrie (Klasse 3, CryptoObject, StrongBox bevorzugt), PIN mit Argon2id, Passwort; „Schnell wieder entsperren“ nach Prozess-Tod ohne Neu-Login |
| Sicherheit | `FLAG_SECURE` (abschaltbar nur für Screenshots in den Einstellungen, mit Warnung), `filterTouchesWhenObscured` in sensiblen Dialogen, `allowBackup=false` + Datenextraktionsregeln, keine exportierten Komponenten außer den Plattform-Services, Intent-Validierung, Zwischenablage mit `EXTRA_IS_SENSITIVE` |

### 7.3 Was die App besser macht (Abnahmekriterien in `05`)
1. **Offline anlegen, bearbeiten, löschen** mit Outbox, Konfliktauflösung und sichtbarem Sync-Status.
2. **Verifizierte Aufrufer-Identität** beim Autofill und bei Passkeys (Signaturzertifikat + Asset Links).
3. **Echte Suche:** Volltext über Name, Benutzername, URLs, Notizen und Feldnamen; mehrere Begriffe; Tags; Sortierung; Filter-Chips.
4. **Tailnet-bewusste Verbindung:** Die App erkennt „VPN aus“, „DNS/Privates DNS blockiert MagicDNS“, „Server nicht erreichbar“, „Server-Identität falsch“ und sagt konkret, was zu tun ist. Sie meldet nie ab, nur weil der Server weg ist.
5. **Unlock ohne Schikane:** Prozess-Tod führt zu schneller Biometrie statt Neu-Login; StrongBox; AES-256-GCM.
6. **Autofill vollständig:** Update bei Passwortänderung, Speichern auch im Kompatibilitätsmodus, TOTP-Feld-Füllung, mehrstufige Logins.
7. **Kein Google** und trotzdem zeitnaher Sync (SSE, UnifiedPush optional, WorkManager).
8. **Klein und schnell:** weniger als 25 MiB, Kaltstart bis zur entsperrten Liste unter 1 s auf einem Mittelklassegerät (ohne KDF-Zeit).
9. **TOTP-Ansicht** als eigener Tab (wie eine Authenticator-App), mit Kopieren per Antippen.
10. **Diagnose- und Transparenzansicht:** Geräte, Sicherheitsereignisse (Audit), Server-Fingerprint, PQ-Status der Verbindung.

### 7.4 Verteilung
- **Kanäle:**
  - GitHub Releases + Obtainium (sofort);
  - eigenes F-Droid-Repo (reproduzierbar);
  - F-Droid-Hauptrepo (Ziel);
  - Play Store optional (D-13).
- **Developer Verification:** Die Registrierung ist entschieden (D-13). Der globale Rollout beginnt im Januar 2027; bis März 2027 sind alle Quellen erfasst, auch F-Droid, GitHub und Obtainium.
  - **Paketname und Signaturschlüssel müssen vor dem ersten öffentlichen Build feststehen.** Ein verlorener Schlüssel lässt sich nie registrieren.
  - F-Droid mit reproduzierbarem Build: Es gibt nur unseren Schlüssel, und nur dieser wird registriert.
  - Play Store (optional): Neue Privatkonten brauchen 12 Tester über 14 Tage; ab 2027-08-25 kommt eine Deklaration für die Local-Network-Berechtigung hinzu.
  - Details: `research/04-android.md` §15.

---

## 8. Gemeinsame Funktionen (Kurzliste; maßgeblich ist die Paritätsmatrix in `07` §1)

| Funktion | v1 | Später |
|---|---|---|
| Itemtypen: Login, Notiz, Karte, Identität, TOTP, Passkey, SSH-Schlüssel, WLAN, eigene Felder | ✓ | Dokument-Vorlagen |
| Mehrere URIs pro Login mit Matching-Modus | ✓ | |
| Tags (statt Ordner), Favoriten, Papierkorb, Archiv, Passwort-Historie | ✓ | |
| Passwort-/Passphrasen-Generator, Stärkeanzeige | ✓ | |
| TOTP (Anzeige, Kopieren, Autofill in OTP-Felder) | ✓ | |
| Passkeys speichern und nutzen (Android, Extension) | ✓ | PRF-Erweiterung |
| Anhänge (verschlüsselt, Chunks) | ✓ (bis 100 MiB) | |
| Import: Bitwarden, KeePass, CSV, CXF; Export: PRX1, CXF, JSON | ✓ | 1Password, Proton Pass |
| Mehrere Geräte, Pairing per QR, Gerätewiderruf | ✓ | |
| Teilen in der Familie (geteilte Tresore) | Phase 4 | |
| Passwort-Gesundheit offline (schwach, wiederverwendet, alt) | ✓ | Abgleich mit bekannten Datenlecks (HIBP-Bereichsabfrage) als Opt-in in Welle A |
| Notfallkit, Recovery-Code | ✓ | Notfallzugriff (Vertrauensperson) |
| SSH-Agent | Phase 3 (im CLI-Agenten) | |
| Sends (sicheres Teilen per Link) | — | evtl. später; widerspricht „nur Tailnet“ |

---

## 9. Betrieb mit Tailscale (Deployment-Kit P7)

### 9.1 Variante A — Ein Knoten (Start)
```
Mini-PC / NAS ─ tailscaled (Tag tag:passreach, Key-Expiry aus, Tailnet Lock empfohlen)
              ├ tailscale serve https:443 → unix:/run/passreach/http.sock   (TLS via ts.net, Let's Encrypt)
              ├ passreachd (systemd, eigener User, Sandboxing, DynamicUser oder passreach:passreach)
              ├ /var/lib/passreach  (SQLite WAL + blobs + srv_identity)
              └ Backup: passreach-admin backup → restic → zweites Ziel (NAS/USB/off-site), age-PQ verschlüsselt
```

### 9.2 Variante B — Zwei Knoten im Haus (Redundanz)
- Zwei getaggte Knoten; **Tailscale Service** `svc:passreach` (VIP, aktiv/passiv).
- **Familienmitglieder werden ins eigene Tailnet eingeladen.** Services lassen sich nicht an fremde Tailnets teilen (verifiziert).
- Primär repliziert per **Litestream** (v0.5.x) auf den Standby (SFTP über das Tailnet); Blobs per inhaltsadressierter Synchronisierung. Litestream 0.5 verschlüsselt nicht, deshalb nur auf eigene Hosts replizieren (die Records sind ohnehin E2E-verschlüsselt, Metadaten nicht).
- Beide Knoten teilen dieselbe **Server-Identität**. Der Standby antwortet nur lesend.
- **Ausfall:** Clients arbeiten offline weiter (volle lokale Replik). Der Admin führt `standby promote` aus. Eine automatische Promotion gibt es bewusst nicht: Tailscale schaltet nach Knoten-Lebendigkeit um, nicht nach Datenstand, und ein Split-Brain soll ausgeschlossen sein.
- Zusätzlich eine unabhängige Off-site-Sicherung.

### 9.3 Variante C — Ohne Tailscale-Firma (Headscale oder anderes Overlay)
- Headscale 0.29 braucht einen öffentlich erreichbaren Koordinationsserver; ts.net-Zertifikate, Services und Tailnet Lock gibt es dort nicht.
- `passreachd` terminiert TLS selbst (rustls, eigene Domain mit ACME DNS-01 oder eigene CA). Die Clients unterstützen konfigurierbare Vertrauensanker und Pinning.

### 9.4 Vertrauen in Tailscale (und warum es begrenzt bleibt)
- **Die Kontrollebene kann Knoten hinzufügen.** Tailnet Lock verhindert das, aber nur dieses.
- **Tailscale könnte über `ts.net` ein anderes gültiges Zertifikat erlangen.** Die Server-Identitäts-Pinnung (Sicherheitsarchitektur §7.2) fängt das ab.
- **Netzwerkzugang ist nie gleich Authentisierung.** Der Tresor bleibt Ende-zu-Ende-verschlüsselt mit PQ-Hybrid; ein Angreifer im Tailnet sieht nur Chiffrat.
- **Maschinennamen landen in Certificate-Transparency-Logs.** Deshalb einen neutralen Hostnamen verwenden (nicht „passwords“), ggf. den Tailnet-Namen randomisieren.

### 9.5 Härtung (im Deployment-Kit enthalten)
- **systemd-Sandboxing:**
  - `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `NoNewPrivileges`;
  - `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `SystemCallFilter=@system-service`, `MemoryDenyWriteExecute`;
  - `CapabilityBoundingSet=`, `IPAddressDeny=any` (bei TCP-Betrieb ergänzt um `IPAddressAllow=localhost`; bei TLS-Variante C angepasst), `LoadCredential` für Geheimnisse.
- Der Dienst lauscht nur auf dem Unix-Socket bzw. `tailscale0`. Die Firewall lässt nichts aus dem LAN/WAN zu.
- Festplattenverschlüsselung (LUKS, optional TPM2-Unlock über `systemd-cryptenroll`; **der Raspberry Pi 5 hat kein TPM**, dort Passphrase oder Clevis/Tang), automatische Sicherheitsupdates, NTP.
- Monitoring im Tailnet: Health-Endpoint, Metriken für Backup-Alter, Zertifikatsablauf, Replikationsverzug und **PQ-Status der Tailnet-Verbindungen** (Peer-Feld `Protocol`); Benachrichtigung über ntfy im Tailnet.
- Hardware: Mini-PC oder NAS mit SSD. Ein Raspberry Pi 5 nur mit NVMe, nicht mit SD-Karte.
