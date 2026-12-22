<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

<p align="center">
  <img src="apps/extension/icons/unlocked-128.png" width="96" height="96" alt="PassReach-Logo: das Siegel des Wortes passreach auf einer Messing-Kachel">
</p>

<h1 align="center">PassReach</h1>

<p align="center">
  Ein quelloffener, selbst gehosteter Passwortmanager, der so entworfen ist,
  dass dein Tresor verschlossen und manipulationserkennend bleibt, sogar
  gegenüber deinem eigenen Server.
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="docs/handbook/de/index.md">Handbuch</a> ·
  <a href="docs/architecture/overview.md">Architektur</a> (englisch) ·
  <a href="ROADMAP.md">Roadmap</a> (englisch) ·
  <a href="SECURITY.md">Sicherheit</a> (englisch)
</p>

PassReach ist ein Passwortmanager für alle, die den Server selbst betreiben
und ihm trotzdem nicht vertrauen wollen. Alles wird auf deinen Geräten
verschlüsselt, bevor es sie verlässt. Der Server speichert Chiffrat, signierte
Ketten und gepolsterte Größen. Die Clients sind so entworfen, dass sie einen
Server erkennen, der Daten ändert, vertauscht, einschleust, löscht oder
zurückrollt oder Schlüssel und Geräte unterschiebt. Langlebige Geheimnisse
sollen hybrid post-quantensicher geschützt sein (ML-KEM-1024 und ML-DSA-87,
jeweils kombiniert mit P-384), damit mitgeschnittene Daten auch gegenüber
einem künftigen Quantencomputer verschlossen bleiben. Du benutzt PassReach über eine Browser-Erweiterung für
Chromium und Firefox und über einen Kommandozeilen-Client.

> [!WARNING]
> **PassReach ist eine Alpha (0.2.0-alpha.1). Probiere es mit Testdaten aus.**
> Es gab kein externes Audit, und der größte Teil des Codes hatte noch keine
> Kritikrunden und keine Sicherheitsprüfung. Einige Lücken können dich den
> Zugang oder Daten kosten, zum Beispiel nach dem Zurückspielen einer
> Server-Sicherung (siehe
> [Bekannte Lücken der Alpha](#bekannte-lücken-der-alpha)). Für echte
> Passwörter empfehlen wir PassReach noch nicht. Entscheidest du dich trotzdem
> dafür, geh nach
> [Mit echten Passwörtern starten](docs/handbook/de/12-live-phase.md) vor und
> pflege deinen bisherigen Passwort-Manager daneben weiter.

## Inhalt

- [Höhepunkte](#höhepunkte)
- [Bildschirmfotos](#bildschirmfotos)
- [Schnellstart (etwa 5 Minuten)](#schnellstart-etwa-5-minuten)
- [Funktionsstand](#funktionsstand)
- [Bekannte Lücken der Alpha](#bekannte-lücken-der-alpha)
- [Architektur](#architektur)
- [Dokumentation](#dokumentation)
- [Mitmachen](#mitmachen)
- [Sicherheitslücken melden](#sicherheitslücken-melden)
- [Lizenz](#lizenz)
- [Danksagung](#danksagung)

## Höhepunkte

- **Ende-zu-Ende-verschlüsselt.** Einträge werden im Client mit
  XChaCha20-Poly1305 und Key-Commitment verschlüsselt. Das Master-Passwort
  läuft durch Argon2id (256 MiB, t = 3, p = 1), zusammen mit einem zufälligen
  Account Secret Key, der nur auf deinen Geräten und in deinem Notfallkit
  liegt.
- **Selbst gehostet.** Ein kleiner Server, `passreachd`, mit einer einzigen
  SQLite-Datei. Kein Cloud-Dienst, keine Telemetrie.
- **Hybride Post-Quanten-Kryptografie.** Schlüssel werden mit HPKE über den
  hybriden KEM ML-KEM-1024 + ECDH P-384 an Geräte versiegelt; Signaturen sind
  zusammengesetzt aus ML-DSA-87 + ECDSA P-384 (RFC 10073). Der Entwurf soll
  sicher bleiben, solange eine der beiden Hälften hält; die zusammengesetzten
  Konstruktionen sind noch nicht extern geprüft.
- **Manipulationserkennender Tresor, sogar gegenüber dem eigenen Server.**
  Konto, Geräte und Tresoränderungen bilden signierte Ketten, die die Clients
  prüfen, und der Server signiert seine Antworten. Das Entwurfsziel: Ein
  bösartiger oder übernommener Server kann deine Daten nicht unbemerkt
  ändern, umordnen, einschleusen, löschen oder zurückrollen, keine Geräte
  hinzufügen und keine Schlüssel unterschieben (Ziele Z1–Z4 im
  [Bedrohungsmodell](docs/02-bedrohungsmodell.md)). Die Clients prüfen die
  Signatur jeder Serverantwort. Die Angriffstests, die das von außen belegen
  sollen (T-01), gibt es noch nicht.
- **Browser-Erweiterung für Chromium und Firefox** (Manifest V3): Popup mit
  Treffern für die aktuelle Seite, eine vollständige Tresorseite, Ausfüllen
  von Logins und Einmal-Codes, das Angebot, neue Logins zu speichern, Passkeys
  auf Websites und berechnete Siegel, an denen du Seiten auf einen Blick
  wiedererkennst.
- **Funktioniert offline.** Die Geräte halten eine verschlüsselte Kopie des
  Tresors: Entsperren, Lesen und Ändern gehen ohne Server; Änderungen werden
  später gesendet. Ein neu hinzugefügtes Gerät muss vorher einmal
  synchronisieren.
- **Kommandozeilen-Client** `passreach`: Konto anlegen, Geräte hinzufügen und
  widerrufen, alle Eintragsarten, Suche, Einmal-Codes, Anhänge, Import und
  Export, Schlüsselrotation, dazu eine Sitzung und eine interaktive Shell.

## Bildschirmfotos

Echte Bildschirmfotos der Alpha-Erweiterung (Chromium) an einem lokalen
`passreachd`, nur mit Testdaten. Die Oberfläche auf den Bildern ist englisch;
die Erweiterung gibt es auch auf Deutsch.

| Popup auf einer Anmeldeseite | Tresor |
|---|---|
| <img src="docs/assets/readme/popup-dark.png" width="300" alt="Popup im dunklen Thema: Der Eintrag Forum Test passt zu community.forum.test und kann ausgefüllt werden; zwei weitere Einträge stehen unter zuletzt benutzt"> | <img src="docs/assets/readme/vault-dark.png" width="520" alt="Tresorseite im dunklen Thema: links die Eintragsliste, rechts der gewählte Eintrag Forum Test mit Adresse, Benutzername und verdecktem Passwort"> |
| <img src="docs/assets/readme/popup-light.png" width="300" alt="Dasselbe Popup im hellen Thema"> | <img src="docs/assets/readme/vault-light.png" width="520" alt="Dieselbe Tresorseite im hellen Thema"> |

Das Thema folgt deiner Systemeinstellung (dunkel „Nacht“, hell „Papier“).

## Schnellstart (etwa 5 Minuten)

Alles läuft auf einem Rechner, auf `127.0.0.1` über einfaches HTTP, mit
Wegwerfdaten. Der Ablauf folgt [docs/START.md](docs/START.md). Die ausführliche
Fassung steht im [Handbuch](docs/handbook/de/index.md). Einen Server für den
Alltag richtest du nach
[Kapitel 12 des Handbuchs](docs/handbook/de/12-live-phase.md) ein.

**Du brauchst:** `git`, [`rustup`](https://rustup.rs) (die Rust-Version ist in
`rust-toolchain.toml` festgelegt) und für die Erweiterung zusätzlich
[`just`](https://just.systems), Node.js ab 22.12 sowie Chromium/Chrome (ab
121) oder Firefox (ab 140). `just setup` prüft die Systemwerkzeuge und
installiert die festgelegten Rust-Werkzeuge, darunter `wasm-bindgen`.

### 1. Server und CLI bauen

```sh
git clone <repository-url> passreach
cd passreach
cargo build --release -p pr-server -p pr-cli   # baut passreachd und passreach
```

Verwende Release-Builds: Argon2id mit 256 MiB ist im Debug-Build sehr langsam.
Die Programme melden die Workspace-Version (0.2.0-alpha.1); die Release-Kette steht in [docs/release.md](docs/release.md).

### 2. Server starten

```sh
./target/release/passreachd --data ./pr-test/server --new-invite
```

Der Server gibt seine Basis-URL (`http://127.0.0.1:8787`), seine `server_id`
und wegen `--new-invite` einen Einladungslink `passreach:invite?u=...` aus.
Jede Einladung reicht für genau ein Konto. Lass ihn laufen; Strg-C beendet
ihn.

- Er lauscht nur auf `127.0.0.1`; `--port N` ändert den Port.
- Er läuft mit seinen Standard-Ratenlimits. Verwende `--no-rate-limits` nicht
  (nur für Tests): `passreach unlock` (Schritt 3) hält eine Sitzung, sodass
  Befehle sich nicht neu anmelden.
- `--seed-key DATEI` hält den Signatur-Seed des Servers mit einem Schlüssel aus
  einer Datei oder systemd-Credential verpackt statt im Klartext in seiner
  SQLite-Datei. `passreachd backup-key`, `backup` und `restore` erstellen und
  spielen verschlüsselte Sicherungen zurück; ein Restore setzt den Server auf
  den Stand der Sicherung zurück, und Geräte mit neueren Änderungen lehnen ihn
  dann ab. Siehe das
  [Server-Handbuch](docs/handbook/de/03-server.md).
- Verwende `--test-control` niemals mit echten Daten.

### 3. Konto mit der CLI anlegen

In einem zweiten Terminal:

```sh
P=./target/release/passreach
$P --data-dir ./pr-test/cli-1 init 'passreach:invite?u=...'   # Link aus Schritt 2
```

Vergleiche den Fingerprint, vergib ein Master-Passwort (nur Testdaten) und
bewahre das ausgegebene **Notfallkit** auf. Sein **Kit-Link**
(`passreach:kit?...`) enthält Server, Konto und Account Secret Key; du
brauchst ihn, um dich auf einem weiteren Gerät oder in der Erweiterung
anzumelden.

```sh
$P --data-dir ./pr-test/cli-1 add "Beispiel" --url https://example.test --username alice
$P --data-dir ./pr-test/cli-1 ls
$P --data-dir ./pr-test/cli-1 get Beispiel --show
$P --data-dir ./pr-test/cli-1 shell    # bleibt zwischen Befehlen entsperrt; `quit` beendet
```

Ohne Sitzung fragt jeder Befehl das Master-Passwort ab.
`$P --data-dir ./pr-test/cli-1 unlock` startet einen Hintergrund-Agenten (nur
Unix, 15 Minuten Leerlauf), sodass Lesen und einfache Änderungen kein Passwort
und keine neue Anmeldung brauchen; `lock` beendet ihn. Befehle, die etwas Neues
abfragen oder mit Dateien arbeiten (zum Beispiel `import`), fragen weiter nach
dem Master-Passwort.
`$P --data-dir ./pr-test/cli-1 import --bitwarden export.json` importiert einen
Bitwarden-JSON-Export (unverschlüsselt oder passwortgeschützt). Unter macOS liegt der Account Secret Key im
Schlüsselbund; der Eintrag hängt am Pfad des Datenverzeichnisses, nach Verschieben
oder Wiederherstellen des Verzeichnisses braucht es wieder den Kit-Link. Der
Client prüft die Antwortsignatur des Servers (`PassReach-Server-Sig`) bei jeder
Antwort und bricht ab, wenn sie fehlt oder falsch ist. Ein zweites CLI-Gerät meldet sich
mit `$P --data-dir ./pr-test/cli-2 login` an und fragt nach Kit-Link und
Master-Passwort. `PASSREACH_DEBUG=1` zeigt bei Fehlern die technische Ursache.

### 4. Browser-Erweiterung bauen und laden

```sh
just setup                    # einmal: prüft und installiert die Werkzeuge
PR_DEV_HOSTS=1 just ext-build-alpha
```

Das baut den echten WASM-Kern und die Erweiterung „PassReach (alpha)“.
`PR_DEV_HOSTS=1` erlaubt den Zugriff auf `http://127.0.0.1` ohne
Berechtigungsdialog; für einen Server mit `https://`-Adresse baust du ohne sie. (`just ext-build` ohne
`-alpha` baut stattdessen die Demo mit dem Fake-Client.)

- **Chromium/Chrome:** `chrome://extensions` öffnen, Entwicklermodus
  einschalten, „Entpackte Erweiterung laden“ wählen und
  `target/extension-chromium` angeben.
- **Firefox:** `about:debugging#/runtime/this-firefox` öffnen, „Temporäres
  Add-on laden“ wählen und `apps/extension/dist/manifest.json` angeben.
  Firefox entfernt es bei jedem Neustart.

### 5. In der Erweiterung anmelden

1. Nach der Installation öffnet sich die Einrichtungsseite. Wähle **„Ich habe
   schon ein Konto“**.
2. Gib die Serveradresse `http://127.0.0.1:8787`, den **Kit-Link** (ein bloßer
   Account Secret Key reicht beim echten Client nicht) und dein
   Master-Passwort ein.
3. Öffne das Popup mit Strg+Umschalt+L (⌘⇧L auf macOS). Es zeigt Treffer für
   die aktuelle Seite und alle Einträge; Enter auf einem Treffer füllt das
   Anmeldeformular aus.

Wenn du fertig bist, beende `passreachd` mit Strg-C und lösche `./pr-test`.

## Funktionsstand

Was in 0.2.0-alpha.1 funktioniert und was geplant ist. Die vollständige Liste
mit Paritätsmatrix und den Arbeitspaketen des Plans steht in
[ROADMAP.md](ROADMAP.md) (englisch).

| Bereich | Funktioniert jetzt (Alpha) | Geplant |
|---|---|---|
| Server | `passreachd` mit SQLite-Speicher, Einladungslinks, Antwortsignaturen aus ML-DSA-87 + ECDSA P-384, Prüfung der Client-Signaturen, Ratenlimits, Anhängen, Live-Ereignissen, Seed-Schlüssel, verschlüsselter Sicherung und Zurückspielen; `passreach-admin` mit `doctor`; Installationsskripte für Docker mit Tailscale und für systemd | Eigenes TLS, zwei Knoten, Überwachung, Sicherungen über 64 MiB ([geplant](ROADMAP.md)) |
| Konto | Konto mit Notfallkit anlegen; Geräte per Pairing oder Kit-Link hinzufügen; Geräte widerrufen, Schlüsselrotation, Wiederherstellungs-Code, Master-Passwort ändern, Sicherheitsprotokoll | Entsperren mit PIN und Passkey, Umzug auf eine andere Serveradresse ([geplant](ROADMAP.md)) |
| Tresor | Elf Eintragsarten, eigene Felder, Tags, Favoriten, Archiv, Papierkorb, Einmal-Codes, Anhänge, Verlauf, Bericht über schwache Passwörter; verschlüsselte lokale Kopie, offline lesen und ändern, Live-Synchronisation | Konflikte anzeigen und auflösen, geteilte Tresore ([geplant](ROADMAP.md)) |
| CLI | All das, dazu Import (Bitwarden, CSV, KeePass-XML), Export (verschlüsselt, Bitwarden), `run --env`, `ssh-add`, `type`, `--json`, Sitzung mit `unlock` | Dauerhafte Einstellungen ([geplant](ROADMAP.md)) |
| Erweiterung | Konto anlegen oder anmelden, Popup mit Treffern der Seite, Logins und Einmal-Codes ausfüllen (auch in iframes derselben Herkunft und im Shadow DOM), neue Logins speichern, Passkeys auf Websites, Tresor bearbeiten, Generator, Import und verschlüsselter Export, Deutsch und Englisch; getestet in Chromium und Firefox | Karten und Identitäten ausfüllen, dauerhafte Einstellungen, Pakete für die Stores ([geplant](ROADMAP.md)) |
| Prüfungen im Client | Signatur jeder Serverantwort, Kontokette ab dem festgehaltenen Genesis, signierte Tresor-Commits, `server_id` | Änderungen an einen zurückgespielten Server erneut senden; Angriffstests T-01 ([geplant](ROADMAP.md)) |
| Android-App | – | Welle B, nach Prüfpunkt G1 ([geplant](ROADMAP.md)) |
| Release | – | Externes Audit, signierte Releases, 1.0 (Prüfpunkt G5) ([geplant](ROADMAP.md)) |

## Bekannte Lücken der Alpha

Am 22.12.2026 am Code geprüft; das Arbeitsprotokoll ist
[docs/STATUS.md](docs/STATUS.md) (englisch).

- **Nach dem Zurückspielen einer Server-Sicherung lehnen Geräte, die neuere
  Änderungen kennen, den Server ab** und lassen sich nicht entsperren, solange
  er erreichbar ist. Der Ausweg steht in
  [Kapitel 12 des Handbuchs](docs/handbook/de/12-live-phase.md#wenn-der-server-verloren-ist).
- Ist `passreachd` angehalten, während `tailscale serve` noch für ihn antwortet,
  verweigern die Geräte das Entsperren, statt offline zu arbeiten.
- Ein Gerät, das mit dem Kit-Link, per Pairing oder durch Wiederherstellung
  dazukam, lässt sich erst offline entsperren, wenn es einmal synchronisiert hat
  (`passreach sync`, Erweiterung: **Jetzt synchronisieren**).
- Eine Sicherung des Servers fasst höchstens 64 MiB, Anhänge eingeschlossen.
- Konflikte zwischen Geräten bleiben erhalten, lassen sich aber noch nicht
  anzeigen oder auflösen.
- Einstellungen (Sperrzeit, Zeit für die Zwischenablage, Liste „nie speichern“)
  liegen nur im Arbeitsspeicher und fallen nach einem Neustart des Browsers auf
  die Vorgaben zurück.
- Das Master-Passwort wird noch nicht NFKC-normalisiert; nimm nur einfache
  Buchstaben, Ziffern und ASCII-Zeichen, keine Umlaute.
- Außerhalb von macOS legt die CLI den Account Secret Key als Datei mit Rechten
  0600 in `<data-dir>/slots/` ab; die Erweiterung speichert ihn unverschlüsselt
  im Browserprofil. Eine gestohlene Festplatte schützt dann nur noch das
  Master-Passwort.
- Ohne `--seed-key` liegt der Signatur-Seed des Servers unverschlüsselt in
  seiner SQLite-Datei. Beide Installationsskripte setzen einen Seed-Schlüssel.
- `passreachd` hat kein eigenes TLS und lauscht nur auf Loopback; setze
  `tailscale serve` davor.
- JavaScript-Kopien des Master-Passworts in der Erweiterung lassen sich nicht
  löschen.
- Der `unlock`-Agent der CLI läuft nur unter Unix.
- Noch offen: Kritik und Sicherheitskritik der seit dem 14.12.2026
  zusammengeführten Pakete, die Phasenkritik G0 (die Spezifikation ist nicht
  eingefroren), die Angriffs-Server-Suite T-01, der Dauertest T-02 und ein
  externes Audit. Der volle `just ci` mit Coverage und kurzem Fuzzing lief am
  15.12.2026 unter x86_64-Linux und macOS durch.

## Architektur

```mermaid
flowchart LR
  subgraph Devices["Deine Geräte (Klartext bleibt hier)"]
    direction TB
    EXT["Browser-Erweiterung<br/>apps/extension<br/>TypeScript + Preact"]
    WASM["pr-wasm<br/>(WASM-Bindungen)"]
    CLI["passreach CLI<br/>crates/pr-cli"]
    CLIENT["pr-client<br/>öffentliche Client-API, Sperrzustand"]
    CORE["pr-account · pr-vault · pr-sync · pr-store<br/>pr-crypto · pr-format · pr-sigil · pr-i18n"]
    EXT --> WASM --> CLIENT
    CLI --> CLIENT
    CLIENT --> CORE
  end
  subgraph Server["Dein Server"]
    D["passreachd<br/>crates/pr-server"]
    DB[("SQLite<br/>Chiffrat, signierte Ketten")]
    D --> DB
  end
  CORE -- "HTTP-API (spec/api.md)<br/>verschlüsselte Records, signierte Anfragen und Antworten" --> D
```

Der Server sieht nie Klartext oder Schlüssel. Alle Clients teilen einen
Rust-Kern (`pr-client` und die Crates darunter); die Erweiterung nutzt ihn
über WebAssembly. Die Datenformate sind deterministisches CBOR, definiert in
[`spec/`](spec/). Mehr in [docs/architecture/overview.md](docs/architecture/overview.md)
und [docs/architecture/components.md](docs/architecture/components.md)
(englisch).

## Dokumentation

| Für | Wo |
|---|---|
| Nutzerinnen und Nutzer | [Handbuch (Deutsch)](docs/handbook/de/index.md) · [Handbook (English)](docs/handbook/en/index.md) · [Mit echten Passwörtern starten](docs/handbook/de/12-live-phase.md) · [Alpha-Schnellstart](docs/START.md) |
| Mitwirkende (englisch) | [Architekturüberblick](docs/architecture/overview.md) · [Komponenten](docs/architecture/components.md) · [Protokoll](docs/architecture/protocol.md) · [Sicherheitsmodell](docs/architecture/security-model.md) · [Bauen und Testen](docs/architecture/building-and-testing.md) |
| Spezifikation (englisch) | [spec/](spec/): Protokoll, API, CDDL, Fehlercodes, Bedrohungsmodell, Testvektoren |
| Projekt | [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [Statusprotokoll](docs/STATUS.md) · [Governance](GOVERNANCE.md) (englisch) |
| Alles | [Dokumentationsindex](docs/README.md), mit den deutschen Entwurfsdokumenten 01–09, ADRs und Spec-Änderungspaketen |

Die Entwurfsdokumente `docs/01`–`docs/09` (mit dem Implementierungsplan
`docs/05`) und `docs/START.md` sind deutsch; das Statusprotokoll
`docs/STATUS.md` ist englisch. Die öffentliche Dokumentation ist englisch;
das Handbuch gibt es auch auf Deutsch.

## Mitmachen

Beiträge sind willkommen. Weil PassReach Sicherheitssoftware ist, ist der
Ablauf etwas strenger als üblich: kleine, geprüfte Änderungen, Sign-off nach
dem Developer Certificate of Origin, und jede Änderung, die ein Sicherheitsziel
berührt oder von der Spezifikation abweicht, muss das sagen. Lies
[CONTRIBUTING.md](CONTRIBUTING.md) und den
[Verhaltenskodex](CODE_OF_CONDUCT.md), danach
[docs/architecture/building-and-testing.md](docs/architecture/building-and-testing.md)
(alle englisch). Die Kurzfassung:

```sh
just setup    # festgelegte Werkzeuge prüfen und installieren (idempotent)
just --list   # alle Rezepte
just ci       # alles, was die CI ausführt (lang: etwa eine Stunde)
```

Solange die Alpha erprobt wird, ruhen neue Funktionen; Fehlerberichte und
Verbesserungen der Dokumentation helfen gerade am meisten.

## Sicherheitslücken melden

Melde Sicherheitslücken bitte vertraulich, wie in [SECURITY.md](SECURITY.md)
beschrieben, niemals in einem öffentlichen Issue. Es gibt noch keine
unterstützten Versionen.

## Lizenz

PassReach folgt der [REUSE-Spezifikation](https://reuse.software). Jede Datei
trägt einen SPDX-Kopf oder ist in [`REUSE.toml`](REUSE.toml) erfasst; die
vollständigen Texte liegen in [`LICENSES/`](LICENSES/).

| Teil | Lizenz |
|---|---|
| Server: `crates/pr-server` (`passreachd`), `crates/pr-admin` | [AGPL-3.0-or-later](LICENSES/AGPL-3.0-or-later.txt) |
| Kern-Crates (`pr-crypto`, `pr-format`, `pr-account`, `pr-vault`, `pr-sync`, `pr-store`, `pr-client`, `pr-sigil`, `pr-i18n`, `pr-wasm`, `pr-gen`, `pr-import`, `pr-match`, `pr-totp`), die CLI `pr-cli`, die Browser-Erweiterung `apps/extension`, `design/`, `i18n/`, `tools/`, `tests/`, Spike-Code | [MPL-2.0](LICENSES/MPL-2.0.txt) |
| Spezifikation und Dokumentation: `spec/`, `docs/`, `README.md`, `README.de.md`, `CONTRIBUTING.md`, `SECURITY.md`, `GOVERNANCE.md`, `ROADMAP.md`, `CHANGELOG.md`, `.github/pull_request_template.md`, Markdown in `spikes/` | [CC-BY-4.0](LICENSES/CC-BY-4.0.txt) |
| `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1) | [CC-BY-4.0](LICENSES/CC-BY-4.0.txt) |
| Mitgelieferte Schriften Atkinson Hyperlegible Next, Atkinson Hyperlegible Mono, Fraunces (`design/fonts/`) | [OFL-1.1](LICENSES/OFL-1.1.txt) |
| Phosphor-Icons-Sprite (`design/icons/sprite.svg`) | [MIT](LICENSES/MIT.txt) |
| Testvektoren Dritter: Wycheproof | [Apache-2.0](LICENSES/Apache-2.0.txt) |
| Testvektoren Dritter: NIST ACVP | [NIST-Software](LICENSES/NIST-Software.txt) |
| Testvektoren Dritter: IETF-RFCs und -Drafts | [IETF Trust Legal Provisions](LICENSES/LicenseRef-IETF-Trust-Legal-Provisions.txt) |

Dateien ohne Kommentarsyntax (JSON, Lock-Dateien, Bilder, WASM) stehen
standardmäßig unter MPL-2.0, in den Server-Crates unter AGPL-3.0-or-later und
in `docs/` und `spec/` unter CC-BY-4.0.
Maßgeblich ist `REUSE.toml`; weicht diese Tabelle davon ab, gilt
`REUSE.toml`. `reuse lint` (oder `just reuse`) prüft das.

## Danksagung

PassReach baut auf der Arbeit vieler anderer auf:

- **Standards:** FIPS 203 (ML-KEM) und FIPS 204 (ML-DSA); RFC 10073
  (zusammengesetztes ML-DSA); RFC 9180 (HPKE) mit draft-ietf-hpke-pq und den
  Hybrid-KEM-Drafts draft-irtf-cfrg-hybrid-kems und
  draft-irtf-cfrg-concrete-hybrid-kems; RFC 9106 (Argon2); RFC 5869 (HKDF);
  RFC 6979; RFC 8949 (deterministisches CBOR).
- **Kryptografie-Bibliotheken:** [libcrux](https://github.com/cryspen/libcrux)
  (ML-KEM, ML-DSA als Differential-Orakel in Tests) und die
  [RustCrypto](https://github.com/RustCrypto)-Crates (`ml-dsa`, `ml-kem` als
  Orakel, `p384`, `ecdsa`, `chacha20poly1305`, `argon2`, `sha2`, `sha3`,
  `hkdf`) sowie die Crate [`hpke`](https://github.com/rozbb/rust-hpke).
- **Testdaten:** Project Wycheproof (C2SP), die NIST-ACVP-Vektoren und die
  mit den genannten IETF-Dokumenten veröffentlichten Testvektoren.
- **Gestaltung:** die Schriften Atkinson Hyperlegible Next und Mono sowie
  Fraunces und die Phosphor Icons.
- **Verhaltensreferenz:** [Bitwarden](https://bitwarden.com) diente als
  Referenz für Funktionen und Verhalten, und die veröffentlichte
  wissenschaftliche Analyse von Angriffen bösartiger Server auf
  Passwortmanager hat das Bedrohungsmodell geprägt. Es wurde kein
  Bitwarden-Code in PassReach übernommen. PassReach ist mit Bitwarden weder
  verbunden noch von Bitwarden unterstützt.
