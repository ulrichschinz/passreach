# 2. Installation

Für PassReach 0.2.0-alpha.1 gibt es **noch keine veröffentlichten Programme
und keine Pakete**. Du baust es aus dem Quellcode. Die Release-Kette, die
Archive für macOS arm64 und Linux x86_64 und die Store-Pakete der Erweiterung
vorbereitet, gibt es schon ([Release-Archive](#release-archive-vorbereitet-nicht-veröffentlicht)),
ebenso ein [Installationsskript](#installationsskript-cli-und-server) für CLI
und Server und ein [Entwurf einer Homebrew-Formel](#homebrew-formel-entwurf-nicht-veröffentlicht);
signierte Releases sind geplant (siehe [Roadmap](../../../ROADMAP.md)).

> PassReach ist eine Alpha. Lies die [Warnung zur Alpha](index.md), bevor du
> echte Passwörter speicherst.

## Was du baust

| Programm | Gebaut aus | Was es ist |
|---|---|---|
| `passreachd` | `crates/pr-server` | der Server |
| `passreach` | `crates/pr-cli` | der Kommandozeilen-Client |
| Browser-Erweiterung „PassReach (alpha)“ | `apps/extension` + `crates/pr-wasm` | die Erweiterung für Chromium-basierte Browser und Firefox |
| `passreach-admin` | `crates/pr-admin` | Admin-Werkzeug: Einladungen, Konten, Server-Info, Sicherung, `doctor` (siehe Kapitel Server) |

Die Programme melden die Release-Version (`passreach version` gibt
`passreach 0.2.0-alpha.1` aus). Die Erweiterung zeigt in Chromium
`0.2.0-alpha.1` und in Firefox `0.2.0.1`, weil Firefox nur Zahlen mit Punkten
erlaubt.

## Release-Archive (vorbereitet, nicht veröffentlicht)

Wer das Projekt betreut, kann dieselben Archive bauen, die ein Release enthalten wird:

```sh
just release-native     # dist/passreach-0.2.0-alpha.1-macos-arm64.tar.gz (auf einem Mac)
just ext-package        # dist/release/: Zips für Chromium und Firefox, Quell-Zip, Notizen, SHA256SUMS
```

Jedes native Archiv enthält `passreachd`, `passreach`, `passreach-admin`, die
Man-Page und die Shell-Vervollständigungen. Prüfe es mit
`shasum -a 256 -c passreach-0.2.0-alpha.1-macos-arm64.tar.gz.sha256`, entpacke
es mit `tar xzf …` und lege die Programme in deinen `PATH`. Die Zips der
Erweiterung lädst du wie die Build-Ausgabe unten (Chromium: entpacken, dann
„Entpackte Erweiterung laden“; Firefox: `about:debugging`, „Temporäres Add-on
laden“, Zip auswählen). Einzelheiten, die Abbildung der Version und die
Schritte zum Signieren stehen in [`docs/release.md`](../../release.md)
(Englisch).

## Installationsskript (CLI und Server)

`tools/release/install.sh` (oder `just install`) legt `passreach`,
`passreachd` und `passreach-admin` nach `~/.local/bin`, die Man-Page nach
`~/.local/share/man/man1` und die Vervollständigungen für bash, zsh und fish
unter `~/.local/share`. Es braucht kein root.

```sh
just install                                   # Archiv dieser Version aus dist/, sonst ein Release-Build
tools/release/install.sh --archive dist/passreach-0.2.0-alpha.1-macos-arm64.tar.gz
tools/release/install.sh --from-source         # immer aus diesem Checkout bauen
tools/release/install.sh --prefix /opt/passreach   # anderer Ort (absoluter Pfad)
tools/release/install.sh --dry-run             # Schritte zeigen, nichts ändern
```

- Ein Archiv wird nur installiert, wenn die Prüfsummendatei `<archiv>.sha256`
  daneben liegt und passt. Es gibt keine Option, die Prüfung zu überspringen.
  Pfade im Archiv außerhalb seines eigenen obersten Verzeichnisses werden
  abgelehnt.
- Der Bau aus dem Quellcode braucht die [Voraussetzungen](#voraussetzungen)
  für Server und CLI.
- Liegt `~/.local/bin` nicht in deinem `PATH`, sagt das Skript das und gibt
  die `export`-Zeile für dein Shell-Profil aus.
- Die zsh-Vervollständigung wird gefunden, wenn
  `~/.local/share/zsh/site-functions` in deinem `fpath` steht; bash-completion
  und fish finden ihre von selbst.
- Ein erneuter Lauf aktualisiert die Programme (und startet den
  Benutzerdienst neu, falls du einen eingerichtet hast); Schlüssel und Daten
  fasst er nie an.

### Der Server als Benutzerdienst

```sh
tools/release/install.sh --service
```

startet zusätzlich `passreachd` auf `http://127.0.0.1:8787` unter deinem
Benutzer: unter macOS als launchd-Agent `org.passreach.passreachd`
(`~/Library/LaunchAgents/org.passreach.passreachd.plist`), unter Linux als
systemd-Benutzer-Unit `passreachd.service` (`~/.config/systemd/user/`). Der
Server hält seine Daten in `~/.passreach-server` (Modus 0700; unter macOS
liegt das Log dort in `passreachd.log`, unter Linux
`journalctl --user -u passreachd`) und startet mit dem
[Seed-Schlüssel](03-server.md#der-seed-schlüssel)
`~/.config/passreachd-seed-key`. Das Skript erzeugt diesen Schlüssel einmal
(0600) und überschreibt ihn nie: **Kopiere ihn weg von diesem Rechner**; ohne
ihn ist die Server-Identität verloren. `PASSREACH_SERVER_DATA` und
`PASSREACH_SEED_KEY` wählen andere Pfade.

Der Dienst startet ohne Einladung. Um eine für das
[erste Konto](04-first-account.md) zu erzeugen, stoppe den Dienst, erzeuge sie
mit [`passreach-admin`](03-server.md#einladungen-mit-passreach-admin-verwalten)
(es gibt den Link einmal aus) und starte den Dienst wieder:

```sh
launchctl bootout gui/$(id -u)/org.passreach.passreachd          # Linux: systemctl --user stop passreachd
passreach-admin --data ~/.passreach-server invite create --seed-key ~/.config/passreachd-seed-key
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.passreach.passreachd.plist   # Linux: systemctl --user start passreachd
```

Für einen Heimserver, den andere Geräte über Tailscale erreichen, nimm
stattdessen den Systemdienst aus [Kapitel 3](03-server.md#betrieb-als-dienst).

### Mit dem Skript deinstallieren

```sh
tools/release/install.sh --uninstall
```

stoppt und entfernt den Benutzerdienst und löscht genau die Dateien, die in
`~/.local/share/passreach/install-manifest` stehen. Die Serverdaten, der
Seed-Schlüssel und die Daten der CLI (`~/.passreach`) bleiben; lösche sie
selbst, wenn du willst (sicher, falls sie je etwas anderes als Testdaten
enthielten).

## Homebrew-Formel (Entwurf, nicht veröffentlicht)

Einen Tap für PassReach gibt es noch nicht. `packaging/homebrew/passreach.rb`
ist ein Entwurf der Formel, die ein Release benutzen wird. Sie installiert das
native Archiv (Programme, Man-Page, Vervollständigungen) und bietet
`brew services start passreach` an, mit den Daten in
`$(brew --prefix)/var/passreach/data` und einem einmal erzeugten
Seed-Schlüssel in `$(brew --prefix)/etc/passreach/seed-key`. Wer das Projekt
betreut, erzeugt sie aus den Archiven in `dist/`:

```sh
just release-native
just release-homebrew                                  # dist/homebrew/passreach.rb mit file://-URLs
just release-homebrew --base-url https://<host>/0.2.0-alpha.1/ --out packaging/homebrew/passreach.rb
```

Der Generator berechnet den SHA-256 jedes Archivs neu und bricht ab, wenn er
von der `.sha256`-Datei abweicht. Den Entwurf mit Homebrew zu installieren
wurde **nicht getestet** (er ist nur mit `ruby -c` und den Release-Tests
geprüft); bis es einen Tap gibt, nimm das Installationsskript.

## Voraussetzungen

Geprüft unter macOS (Apple Silicon) und Linux (x86_64).

Für den Server und die CLI:

- **git**
- **rustup**. Das Repository legt Rust **1.100.1** in `rust-toolchain.toml`
  fest; rustup installiert diese Toolchain (mit den WebAssembly-Zielen) beim
  ersten Aufruf von `cargo` im Repository.
- **Einen C-Compiler**. SQLite wird in die Programme einkompiliert
  (`rusqlite` mit dem Feature `bundled`). Unter macOS die Xcode Command Line
  Tools (`xcode-select --install`), unter Linux `gcc` oder `clang` (unter
  Debian/Ubuntu zum Beispiel das Paket `build-essential`).

Zusätzlich für die Browser-Erweiterung:

- **just** (ein Befehlsausführer)
- **Node.js 22.12 oder neuer** mit `npm`
- **wasm-bindgen-cli 0.2.130**, genau die Version des Crates `wasm-bindgen`
  in `Cargo.lock`
- Chrome/Chromium 121 oder neuer, oder Firefox 140 oder neuer

Für die Zwischenablage (`passreach copy`): unter macOS `pbcopy` (eingebaut);
unter Linux `wl-copy` (Wayland) oder `xclip`.

Unter macOS mit Homebrew:

```sh
brew install rustup just node
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"   # Homebrew's rustup is keg-only
cargo install --locked wasm-bindgen-cli --version 0.2.130            # only for the extension
```

Homebrews rustup ist „keg-only“, deshalb die `PATH`-Zeile; `wasm-bindgen-cli`
brauchst du nur für die Erweiterung.

Unter Debian oder Ubuntu (auf anderen Distributionen heißen die Pakete
eventuell anders):

```sh
sudo apt install git build-essential curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # rustup, see rustup.rs
# for the extension: just, Node.js >= 22.12 from your distribution or nodejs.org, then
cargo install --locked wasm-bindgen-cli --version 0.2.130
```

Für die Erweiterung brauchst du außerdem `just` und Node.js ab 22.12 aus
deiner Distribution oder von nodejs.org.

Wer zum Projekt beitragen und die volle Testsuite ausführen will, braucht
weitere Werkzeuge; [`docs/dev-setup.md`](../../dev-setup.md) und `just setup`
beschreiben sie.

## Den Quellcode holen

```sh
git clone <repository-url> passreach
cd passreach
```

## Server und CLI bauen

Verwende immer einen **Release-Build**. Die Schlüsselableitung (Argon2id mit
256 MiB) ist in einem Debug-Build sehr langsam.

```sh
cargo build --release -p pr-server -p pr-cli
```

Die Programme liegen danach in `target/release/`:

```sh
./target/release/passreachd --help
./target/release/passreach version
```

`passreachd --help` gibt seine Aufrufzeile aus (und endet mit dem Status 2,
wie bei jedem Fehler in den Argumenten):

```
usage: passreachd --data DIR [--port N] [--listen ADDR] [--new-invite] [--trusted-proxy] [--no-rate-limits] [--no-request-log] [--seed-key FILE]
```

Du kannst die beiden Programme an eine beliebige Stelle in deinem `PATH`
kopieren, zum Beispiel nach `~/.local/bin`. Im Rest dieses Handbuchs heißen
sie einfach `passreachd` und `passreach`.

Ein Release-Build beider Programme dauerte auf einem Linux-Rechner mit 32
Kernen und warmem Compiler-Cache etwa 1,5 Minuten; der erste Build dauert
länger.

## Die Browser-Erweiterung bauen

Die Erweiterung gibt es in zwei Varianten:

| Variante | Befehl | Name der Erweiterung | Worauf sie läuft |
|---|---|---|---|
| **alpha** (echter Client) | `just ext-build-alpha` | „PassReach (alpha)“ | dein `passreachd` |
| Demo | `just ext-build` | „PassReach (pre-alpha, demo data)“ | eingebaute Beispieldaten; speichert nichts |

Für deinen eigenen Server baust du die echte Variante:

```sh
just ext-build-alpha                  # Server mit https://-Adresse
PR_DEV_HOSTS=1 just ext-build-alpha   # Server auf http://127.0.0.1, derselbe Rechner
```

Das kompiliert `crates/pr-wasm` mit dem echten Client zu WebAssembly
(`target/wasm-pkg-real`), installiert die festgelegten npm-Abhängigkeiten der
Erweiterung und baut die Erweiterung zweimal:

- `target/extension-chromium/`: der Build für Chromium
- `apps/extension/dist/`: der Build für Firefox

Build-Optionen (Umgebungsvariablen):

| Variable | Wirkung |
|---|---|
| `PR_DEV_HOSTS=1` | Gibt der Erweiterung schon bei der Installation Zugriff auf `http://127.0.0.1`, sodass die Anmeldung an einem lokalen `passreachd` ohne Rückfrage nach der Berechtigung auskommt. Ohne sie bittet das Anmeldeformular den Browser um die Erlaubnis, deinen Server zu erreichen. Für einen Server mit einer Adresse `https://…ts.net` baust du **ohne** diese Variable. |
| `PR_CLIENT=real`, `PR_WASM_PKG=<dir>` | Setzt `just ext-build-alpha` selbst (über `just ext-build-real <dir>`); du brauchst sie nicht direkt. |

Die Erweiterung darf `https://`-Server erreichen und einfaches `http://` nur
auf `localhost` und `127.0.0.1` (ihre Content Security Policy). `passreachd`
spricht nur einfaches HTTP auf Loopback: Entweder läuft die Erweiterung auf
**demselben Rechner**, oder du setzt mit `tailscale serve` HTTPS vor den
Server ([Kapitel 3](03-server.md)) und verwendest
`https://<maschine>.<tailnet>.ts.net`; Einrichtungs- und Anmeldeseite fragen
den Browser dann nach Zugriff auf diesen Host.

### Die Erweiterung in Chrome oder Chromium laden

1. Öffne `chrome://extensions`.
2. Schalte oben rechts den **Entwicklermodus** (Developer mode) ein.
3. Klicke auf **Entpackte Erweiterung laden** (Load unpacked) und wähle den
   Ordner `target/extension-chromium`.
4. Die Einrichtungsseite öffnet sich in einem neuen Tab. Weiter geht es mit
   [Kapitel 4](04-first-account.md) oder [Kapitel 6](06-extension.md#anmelden).

Der Browser erkennt die Erweiterung am Pfad dieses Ordners und bewahrt darunter
das Konto auf. Lass den Ordner, wo er ist: Aus einem anderen Pfad geladen, ist
sie eine neue Erweiterung ohne Konto. `cargo clean` löscht den Ordner; baue
wieder, bevor du den Browser startest. Ist das Konto weg, meldest du dich mit
dem Kit-Link neu an.

Brave hat dieselbe Seite als `brave://extensions`, mit denselben Schaltflächen.
Ausprobiert wurde die Erweiterung in Google Chrome 159 und Brave 159
(30.12.2026: Konto anlegen, importieren, sperren, entsperren, ausfüllen). Auch
Edge und Vivaldi haben eine solche Seite; sie wurden nicht getestet.

### Die Erweiterung in Firefox laden

1. Öffne `about:debugging#/runtime/this-firefox`.
2. Klicke auf **Temporäres Add-on laden…** (Load Temporary Add-on…) und wähle
   die Datei `apps/extension/dist/manifest.json`.

Firefox entfernt ein temporäres Add-on beim Beenden; du lädst es also nach
jedem Neustart erneut. Die Kennung des Add-ons ist fest; ob Firefox das
gespeicherte Konto behält, wenn ein temporäres Add-on verschwindet, wurde aber
nicht getestet: Halte den Kit-Link bereit. Wenn das Anmeldeformular sagt, dass PassReach deine
Erlaubnis braucht, den Server zu erreichen, erlaube es.

### Nach einem neuen Build

Wenn du die Erweiterung neu gebaut hast, klicke auf ihre Schaltfläche zum
Neuladen (Chrome: auf ihrer Karte in `chrome://extensions`; Firefox:
**Neu laden** in `about:debugging`). Das Neuladen sperrt den
Tresor; das Konto bleibt, und du entsperrst mit dem Master-Passwort. Wenn du
die Erweiterung **entfernst**, löscht der Browser ihre Daten: Danach brauchst
du wieder den Kit-Link.

## Aktualisieren

```sh
git pull
cargo build --release -p pr-server -p pr-cli
just ext-build-alpha   # falls du die Erweiterung nutzt; mit PR_DEV_HOSTS=1 für http://127.0.0.1
```

Hast du mit dem Skript installiert, führe nach `git pull` statt der
`cargo build`-Zeile `just install` (oder `tools/release/install.sh --from-source`)
aus; es ersetzt die Programme und startet den Benutzerdienst neu.

Die letzte Zeile brauchst du nur, wenn du die Erweiterung benutzt. Bevor du
einen Server aktualisierst, auf dem Daten liegen, die dir wichtig sind, lies
[Den Server aktualisieren](03-server.md#den-server-aktualisieren). Die
Datenbanken werden mit getesteten Migrationen angehoben (ADR 0699), und die
Spezifikation ist eingefroren (G0). Mach trotzdem vorher eine
Sicherung und einen [Export](05-cli.md#export).

## Deinstallieren

- Entferne die Erweiterung in `chrome://extensions` oder `about:addons`.
- Lösche die Programme, die du kopiert hast, oder führe
  `tools/release/install.sh --uninstall` aus, wenn du mit dem
  [Skript](#mit-dem-skript-deinstallieren) installiert hast.
- Lösche das Datenverzeichnis des Servers und das der CLI (Standard
  `~/.passreach`). Beide enthalten Schlüssel; lösche sie sicher, wenn sie
  jemals etwas anderes als Testdaten enthalten haben.
