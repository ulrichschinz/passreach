# PassReach Alpha: Schnellstart

> **WARNUNG: Alpha ohne Sicherheitsprüfung.** Dieser Stand (Sprint 2026-12-14) wurde
> ohne Kritikrunden und ohne die volle Testsuite zusammengeführt. Benutze **nur
> Testdaten**: keine echten Passwörter, keine echten Konten. Das gilt, bis die
> zurückgestellten Test- und Kritik-Branches durchgelaufen sind. Siehe auch
> „Was fehlt“ unten.

## Vorbereitung

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"
export RUSTC_WRAPPER=sccache CARGO_INCREMENTAL=0
cd <repo>                 # dein Klon des Repositorys
cargo build --release -p pr-server -p pr-cli   # passreachd und passreach
```

Release-Builds verwenden: Argon2id läuft mit 256 MiB und ist im Debug-Build sehr langsam.

## 1. Server starten (passreachd)

```sh
./target/release/passreachd --data ~/passreach-test-data --new-invite
```

- Der Server lauscht auf `http://127.0.0.1:8787`, nur lokal (`--port N` ändert den Port).
- Er gibt `server_id` und mit `--new-invite` einen Einladungslink aus
  (`link passreach:invite?...`). Jede Einladung reicht für genau ein Konto.
- Die Daten liegen in `<data>/passreachd.sqlite3`. Der Schlüssel des Servers liegt
  dort **unverschlüsselt**, außer du gibst `--seed-key DATEI` an (32 Zufallsbytes,
  Rechte 0600, außerhalb von `<data>`, getrennt sichern; Handbuch Kap. 3, ADR 0694).
- Die Ratenlimits des Servers bleiben an (Standard). `--no-rate-limits` ist nicht mehr
  nötig: `passreach unlock` öffnet eine CLI-Sitzung (siehe unten), damit sich nicht
  jeder Befehl neu anmeldet. Verwende `--no-rate-limits` nicht.
- Strg-C beendet den Server. Niemals `--test-control` mit echten Daten verwenden.

### Sicherung und Dauerbetrieb

```sh
./target/release/passreachd backup-key --out ~/passreach-backup.key   # einmal; Kopie weg von der Maschine
./target/release/passreachd backup --data ~/passreach-test-data --key ~/passreach-backup.key --out ~/pr-$(date +%F).prbak
./target/release/passreachd restore --from ~/pr-….prbak --key ~/passreach-backup.key --data ~/passreach-restored
```

- `backup` läuft, während der Server läuft, und schreibt eine verschlüsselte Datei.
  `restore` schreibt nur in ein leeres Datenverzeichnis und prüft die `server_id`.
- Linux-Heimserver mit systemd, täglicher Sicherung und `tailscale serve`:
  `deploy/systemd/` und Handbuch Kapitel 3 („Betrieb als Dienst“, „Sicherungen“).

## 2. Konto mit der CLI anlegen

```sh
P=./target/release/passreach
$P --data-dir ~/passreach-cli-1 init 'passreach:invite?u=...'   # Link aus Schritt 1
```

- Prüfe den angezeigten Fingerprint und vergib ein Master-Passwort.
- Die CLI zeigt das **Notfall-Kit** mit Account Secret Key und **Kit-Link**
  (`passreach:kit?...`). Bewahre den Kit-Link auf, denn ein zweites Gerät braucht ihn.
- Die Daten liegen in `--data-dir` (Standard `~/.passreach`). Der Account Secret Key
  liegt auf macOS im **Schlüsselbund** (Dienst `passreach-cli`; eine alte Datei in
  `<data-dir>/slots/` wird beim ersten Lesen dorthin verschoben; ADR 0695). Auf Linux
  liegt er weiter als Datei in `<data-dir>/slots/` (Rechte 0600).

**CLI-Sitzung:** `$P --data-dir ~/passreach-cli-1 unlock` fragt einmal das
Master-Passwort ab und startet einen Hintergrundprozess (Agent), der die entsperrten
Schlüssel und die Server-Sitzung nur im Speicher hält (Socket
`<data-dir>/run/agent.sock`, Ordner 0700). Lesebefehle (`ls`, `search`, `get`, `copy`,
`status`, `sync`, `generate`) laufen dann ohne Passwort und ohne neue Anmeldung. Nach
15 Minuten ohne Befehl sperrt der Agent und endet; `$P --data-dir ~/passreach-cli-1 lock`
beendet ihn sofort. `add`, `edit` und `rm` fragen weiterhin das Passwort ab. Läuft kein
Agent, fragt jeder Befehl das Passwort ab.

Wichtige Befehle (ohne Sitzung fragt jeder das Master-Passwort ab; `shell` bleibt entsperrt):

```sh
$P --data-dir ~/passreach-cli-1 add "Beispiel" --url https://example.test --username alice
$P --data-dir ~/passreach-cli-1 ls
$P --data-dir ~/passreach-cli-1 get Beispiel --show
$P --data-dir ~/passreach-cli-1 edit Beispiel --username bob
$P --data-dir ~/passreach-cli-1 sync
$P --data-dir ~/passreach-cli-1 shell          # interaktiv, `quit` beendet
```

Ein zweites CLI-Gerät meldet sich mit `login` an. Gib dabei den **Kit-Link** und das
Master-Passwort ein:

```sh
$P --data-dir ~/passreach-cli-2 login --device-name zweites-geraet
```

`PASSREACH_DEBUG=1` zeigt bei Fehlern die technische Ursache.

## 3. Browser-Erweiterung bauen und laden

```sh
PR_DEV_HOSTS=1 just ext-build-alpha
```

Das baut das echte WASM-Paket (`target/wasm-pkg-real`) und die Erweiterung
„PassReach (alpha)“. `PR_DEV_HOSTS=1` erlaubt `http://127.0.0.1` ohne
Berechtigungsdialog; getestet wurde nur diese Variante. Ohne die Variable fragt das
Anmeldeformular nach der Berechtigung für den Server. `just ext-build` (ohne
`-alpha`) baut weiterhin die Demo mit dem Fake-Client.

- **Chrome/Chromium:** `chrome://extensions` öffnen, Entwicklermodus einschalten,
  „Entpackte Erweiterung laden“ wählen und `target/extension-chromium` angeben.
- **Firefox:** `about:debugging#/runtime/this-firefox` öffnen, „Temporäres Add-on
  laden“ wählen und `apps/extension/dist/manifest.json` angeben.

## 4. In der Erweiterung anmelden

1. Die Einrichtungsseite öffnet sich nach der Installation. Wähle dort
   **„Ich habe schon ein Konto“**.
2. Serveradresse `http://127.0.0.1:8787`, dazu den **Kit-Link** (ein bloßer Account
   Secret Key reicht beim echten Client nicht) und das Master-Passwort.
3. Das Popup (Strg+Umschalt+L / ⌘⇧L) zeigt Treffer für die aktuelle Seite und alle
   Einträge. Enter auf einem Treffer füllt das Login-Formular der Seite aus.

## Was funktioniert (im Durchlauf vom 2026-12-14 geprüft)

- passreachd: echte Server-Signaturen (ML-DSA-87 + ECDSA P-384), SQLite-Persistenz und
  echte Prüfung der Client-Signaturen.
- CLI: `init` legt das Konto an. Danach `add` (zwei Einträge), `sync`, Anmeldung eines
  zweiten CLI-Geräts mit Kit-Link und Passwort (beide Einträge sichtbar),
  Bearbeiten auf einem Gerät, `sync` auf beiden, die Änderung kommt auf dem anderen an.
- Erweiterung (Chromium, Playwright): Anmeldung über das Formular, die Einträge aus
  der CLI erscheinen, das Popup zeigt den Treffer auf der T-03-Testseite
  `community.forum.test/login.html`, Enter füllt Benutzername und Passwort aus.

## Was fehlt oder eingeschränkt ist

- **Keine Sicherheitsprüfung, kein `just ci`, kein Fuzzing, keine Coverage.**
- Die CLI behält abgerufene Tresordaten verschlüsselt in `client.sqlite3` und holt
  beim Entsperren nur Neues (ADR 0680); Entsperren braucht trotzdem den Server. Änderungen, die beim Beenden nicht synchronisiert sind, gehen verloren (die
  CLI synchronisiert nach `add`/`edit`/`rm` automatisch).
- Die Erweiterung hält das Konto nur im Speicher. Nach einem Browser-Neustart oder
  einem Neuladen der Erweiterung musst du dich neu anmelden.
- Seit H-4 prüft der Client jede Antwort des Servers gegen `PassReach-Server-Sig`
  (Schlüssel aus der Einladung bzw. dem Kit gepinnt, ADR 0691). Eine Antwort ohne
  gültige Signatur wird verworfen (`ServerIdentityMismatch`). Folge: der Mock-Server
  (Schein-Signatur) funktioniert mit dem echten Client nicht mehr; nutze `passreachd`.
- Die Erweiterung füllt kein Login-Formular, das an eine andere Website oder an
  `http://` sendet (ADR 0692); eine Bestätigung dafür gibt es noch nicht.
- Nur HTTP auf localhost, kein TLS. WASM: Argon2id läuft je Ableitung in einer
  eigenen, verworfenen Instanz (ADR 0544, 0696).
- Das Master-Passwort wird nicht NFKC-normalisiert (Nicht-ASCII-Passwörter meiden).
- Nicht vorhanden: PIN/Passkey-Entsperren, Geräte-Pairing, TOTP, Anhänge, Teilen,
  Export (Import nur aus Bitwarden: `passreach import --bitwarden <datei>`),
  Schlüsselrotation, Speichern neuer Logins aus der Seite, Ausfüllen in
  iframes und Shadow DOM.
- Ausfüllen auf dem echten Client: Ein „Treffer“ zählt nur für eine https-Seite auf
  dem Standardport, deren Host genau dem Host des Eintrags entspricht. Alles andere
  verlangt eine Bestätigung.
- Firefox mit dem echten Client wurde in diesem Durchlauf nicht erneut geprüft.

## Formatstabilität (H-6)

- Server-Datenbank und lokaler Speicher tragen eine Schemaversion. Beim Öffnen
  heben geordnete Migrationen eine ältere Datei in einer Transaktion an; eine
  neuere oder fremde Datei wird abgelehnt und nicht verändert. Eine Alpha-
  Datenbank des Servers wird so übernommen. Sichere trotzdem vor jedem Update
  das Datenverzeichnis.
- `just g0-freeze` prüft, dass eingefrorene Verträge (`docs/G0-freeze.md`) nur
  mit einem SCR-Verweis in der Commit-Nachricht geändert werden.
