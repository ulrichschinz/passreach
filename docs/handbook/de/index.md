# PassReach-Handbuch

Dieses Handbuch erklärt, wie du PassReach in seinem heutigen Stand baust,
betreibst und benutzt: die **Alpha 0.2.0-alpha.1**. Es
beschreibt den Server (`passreachd`), den Kommandozeilen-Client (`passreach`)
und die Browser-Erweiterung.

> **Warnung zur Alpha.** Agenten des Projekts haben den Code bis zum 24.12.2026
> mehrmals unabhängig von seinen Autoren geprüft; ein **externes Audit gab es
> nicht**. Die bekannten
> Lücken stehen unter
> [Was die Alpha nicht kann](01-introduction.md#was-die-alpha-nicht-kann).
> Probiere PassReach zuerst mit Testdaten aus. Willst du danach echte
> Passwörter speichern, geh nach [Kapitel 12](12-live-phase.md) vor: Pflege
> deinen bisherigen Passwort-Manager daneben weiter, damit du jederzeit
> zurückkannst.

Dies ist die deutsche Fassung. Das englische Original liegt in
[`docs/handbook/en/`](../en/); bei Abweichungen gilt die englische Fassung.
Die Entwurfsdokumente (`docs/01`–`09`, `docs/START.md`) sind auf Deutsch, das
Statusprotokoll `docs/STATUS.md` ist auf Englisch; das Handbuch verweist auf
sie, wo sie mehr Details enthalten.

## Inhalt

1. [Einführung](01-introduction.md): was PassReach ist, das Bedrohungsmodell
   in einfachen Worten, was die Alpha kann und was nicht
2. [Installation](02-installation.md): aus dem Quellcode bauen unter macOS und
   Linux, das Installationsskript (mit Benutzerdienst), der Homebrew-Entwurf,
   Server, CLI und die Erweiterung in Chrome/Chromium und Firefox
3. [Den Server betreiben](03-server.md): Optionen von `passreachd`,
   Datenverzeichnis, Einladungen, Ports, Betrieb als Dienst, Sicherungen,
   Aktualisierung, Ratenbegrenzung
4. [Dein erstes Konto](04-first-account.md): Einladung, `passreach init`, der
   Account Secret Key und das Notfallkit
5. [Referenz des Kommandozeilen-Clients](05-cli.md): jeder Befehl mit
   Beispielen, Exit-Status und Umgebungsvariablen
6. [Browser-Erweiterung](06-extension.md): Anmelden, Sperren und Entsperren,
   Popup, Tresor-Ansicht, Logins füllen, Tastenkürzel, Einstellungen,
   Statuswörter
7. [Synchronisation und Geräte](07-sync-and-devices.md): wie Sync
   funktioniert, ein zweites Gerät, Konflikte, offline arbeiten
8. [Sicherheitsleitfaden](08-security-guide.md): Master-Passwort,
   Aufbewahrung des Notfallkits, Sperrzeiten, verlorene Geräte, was der Server
   sieht und was nicht, Abweichungen der Alpha
9. [Fehlerbehebung](09-troubleshooting.md): jede Meldung von CLI, Server und
   Erweiterung mit Ursache und Abhilfe
10. [Häufige Fragen](10-faq.md)
11. [Glossar](11-glossary.md)
12. [Mit echten Passwörtern starten](12-live-phase.md): installieren, die
    Schlüssel sicher aufbewahren, erste Sicherung und Probe-Rückspielung,
    Umzug von Bitwarden, verlorene Geräte, der Weg zurück

## Schnellstart

Wenn du PassReach nur auf einem Rechner ausprobieren willst (macOS oder Linux,
Rust installiert):

```sh
git clone <repository-url> passreach && cd passreach
cargo build --release -p pr-server -p pr-cli

# Terminal 1: der Server, mit einer neuen Einladung
./target/release/passreachd --data ~/passreach-test/server --new-invite

# Terminal 2: ein Konto mit dem oben ausgegebenen Einladungslink anlegen
./target/release/passreach --data-dir ~/passreach-test/cli init 'passreach:invite?u=...'
```

Weiter geht es mit [Kapitel 4](04-first-account.md). Eine kurze Fassung
derselben Schritte steht in [`docs/START.md`](../../START.md).

## Konventionen

- Zeilen mit `$` und Code-Blöcke sind Befehle für eine POSIX-Shell (zsh oder
  bash).
- `<repository-url>` steht für die Adresse des Repositorys, aus dem du baust.
- **Geplant** kennzeichnet eine Funktion, die entworfen, aber noch nicht
  gebaut ist. Die [Roadmap](../../../ROADMAP.md) (Englisch) sagt, wann sie
  erwartet wird.
- Die Ausgaben in diesem Handbuch stammen von den echten Programmen der Alpha
  mit Wegwerf-Testdaten. Kennungen, Schlüssel und Links in Beispielen sind
  gekürzt oder durch `…` ersetzt.
- Befehle und Ausgaben sind unverändert wiedergegeben. Die CLI und der Server
  sprechen in der Alpha Englisch; nur die Meldungen des Client-Kerns erscheinen
  auf Deutsch, wenn deine Spracheinstellung Deutsch ist (siehe
  [Kapitel 5](05-cli.md#globale-optionen)). Die Browser-Erweiterung zeigt ihre
  Oberfläche auf Deutsch, wenn dein Browser auf Deutsch eingestellt ist; dieses
  Handbuch nennt ihre deutschen Texte.

## Lizenz dieses Handbuchs

Das Handbuch ist Dokumentation und steht wie ganz `docs/` unter CC-BY-4.0
(siehe [`REUSE.toml`](../../../REUSE.toml)). Die Software selbst ist je
Komponente lizenziert; siehe [Kapitel 1](01-introduction.md#lizenzen).
