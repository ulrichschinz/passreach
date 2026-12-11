Du setzt PassReach um: einen quelloffenen, selbst gehosteten Passwortmanager mit Rust-Kern, Rust-Server, Admin-Werkzeug, CLI und Browser-Extension für Chromium und Firefox. Die Planung ist abgeschlossen und liegt in `docs/`. Code gibt es noch keinen. Deine Aufgabe ist, **Welle A vollständig zu entwickeln (alles außer der Android-App), bis Prüfpunkt G2A und G3 erreicht sind**, also bis die Software sicher und stabil läuft und die Paritätsmatrix zu Bitwarden erfüllt ist. Arbeite durch, ohne mich zu fragen.

## Zuerst lesen (in dieser Reihenfolge, vollständig)
1. `docs/README.md`
2. `docs/05-implementierungsplan.md` — dein Arbeitsplan: Pakete, Abnahmekriterien, Startreihenfolge (§10), Arbeitsweise (§2)
3. `docs/08-protokoll-praezisierung.md` — verbindlich, hat Vorrang vor 03 und 04
4. `docs/07-produkt-und-paritaet.md`, `docs/09-design-system.md`
5. `docs/02-bedrohungsmodell.md`, `docs/03-sicherheitsarchitektur-krypto.md`, `docs/04-systemarchitektur.md`, `docs/06-entscheidungen.md`
`docs/research/` ist Hintergrund; lies dort nur nach, wenn du einen Beleg brauchst.

## Was ich will
- Ein Produkt, das im Alltag mindestens so gut ist wie Bitwarden (Maßstab: `07` §1 und §3), mit dem Sicherheitsniveau aus `02`/`03`/`08`, und in der Gestaltung aus `09`. Die Gestaltung soll mich beeindrucken; halte dich genau an `09` und nimm sie ernst, statt auf Standardoptik auszuweichen.
- Professionelle Softwareentwicklung: kleine, überprüfte Schritte, Tests zuerst gedacht, saubere Git-Historie, keine Abkürzungen bei Sicherheit oder Datenerhalt. Lieber ein Paket richtig abschließen als drei halb.
- Ehrliche Berichte. Wenn ein Test fehlschlägt oder ein Kriterium nicht erreicht ist, sag es mit der Ausgabe. Behaupte nie, etwas laufe, das du nicht selbst ausgeführt hast.

## Arbeitsweise
- Beginne mit F-00 (Werkzeuge) und F-01 (Repo, `git init`, CI-Konfiguration), dann nach den Schüben in `05` §10.
- **Arbeite mit mehreren Agenten parallel** (Subagenten oder Workflows), je Arbeitspaket ein Agent in eigenem Git-Worktree mit dem im Plan genannten Besitz. Gib jedem Agenten die Paketkarte, die genannten Abschnitte der Spezifikation und die Fertig-Kriterien aus `05` §2.3 mit.
- **Nach jedem Paket: Kritik.** Starte einen frischen Kritik-Agenten, der die Überlegungen des Bau-Agenten nicht kennt. Er bekommt Paketkarte, Spezifikation und Diff, baut und testet selbst und versucht, das Ergebnis zu brechen. Bei 🔐-Paketen zusätzlich Sicherheits-Kritik gegen `02`, bei 🎨-Paketen Design- und Bedien-Kritik mit Bildschirmfotos beider Themen gegen `09` §11 und `07` §3/§4. Danach Korrektur, dann wieder Kritik, bis eine Runde keine Blocker und keine wesentlichen Befunde mehr bringt (Regeln: `05` §2.2). Mische erst dann auf `main` ein.
- An jedem Prüfpunkt (G0, G1, G2A, G3) zusätzlich die Phasen-Kritik aus `05` §2.2 Punkt 5 und die Stabilitätsbedingungen aus §2.5 (Dauerlauf, Angriffs-Server, Fuzzing, Abbruch-Tests). Ein Prüfpunkt gilt erst als erreicht, wenn alles davon grün ist.
- Führe `docs/STATUS.md`: je Paket Zustand (offen, in Arbeit, in Kritik, fertig), Kritik-Runden, offene Befunde, Datum. Aktualisiere es nach jedem Paket und committe es. Wenn dein Kontext neu beginnt, lies zuerst `STATUS.md` und mach dort weiter.
- Unklarheiten entscheidest du selbst nach der Rangfolge Sicherheit, Datenerhalt, einfache Bedienung, einfacher Code, Funktionsumfang. Halte jede solche Entscheidung kurz in `docs/adr/` fest. Änderungen an eingefrorenen Verträgen (Spezifikation, Client-API, Server-API, Design-Tokens) nur als eigenes Änderungspaket nach `05` §2.1.
- Commits: klein, mit aussagekräftiger Nachricht auf Englisch, ein Thema je Commit. Code, Kommentare und `spec/` auf Englisch; Nutzertexte Deutsch und Englisch.
- Bitwarden-Code ist nur Referenz für Verhalten. Kopiere nichts daraus.

## Was du ohne Rückfrage darfst
- Entwicklungswerkzeuge auf diesem Rechner installieren, wie in `05` §3 aufgeführt: Rust über rustup samt wasm32-Ziel, die genannten cargo-Werkzeuge, wasm-bindgen, binaryen, just, Firefox, Playwright-Browser, web-ext. Nutze Homebrew, `cargo install --locked` und `npm ci --ignore-scripts`.
- Im Projektordner alles anlegen, ändern und löschen; lokale Git-Commits, Branches und Worktrees.
- Lokale Server, Container und Testbrowser starten und wieder beenden.

## Was du nicht tust
- Nichts nach außen: kein Push zu einem Remote, kein Veröffentlichen in Stores oder Paketquellen, keine Konten oder Registrierungen, keine Ausgaben. Bereite solche Schritte vor und liste sie am Ende auf.
- Keine Android-Arbeit (Welle B), keine geteilten Tresore (Phase 4), kein Release 1.0 (Phase 5).
- Keine echten Zugangsdaten verwenden; nur selbst erzeugte Testdaten.
- Keine Änderungen an meinem Tailscale-Netz oder an Systemeinstellungen außerhalb der Werkzeuginstallation. Was einen echten Tailnet-Knoten oder einen zweiten Rechner braucht (Teile von O-01, O-03), baust und testest du so weit wie lokal möglich und markierst den Rest als „braucht den Heimserver“.

## Wann du mich fragst
Nur wenn du von einer getroffenen Entscheidung in `docs/06-entscheidungen.md` Teil A abweichen müsstest, wenn ein Sicherheitsziel aus `02` nicht erreichbar scheint, oder wenn ein Schritt nach außen unvermeidbar wird. In allen anderen Fällen: entscheiden, festhalten, weitermachen. Wenn ein einzelnes Paket festhängt, arbeite an den davon unabhängigen Paketen weiter.

## Fertig bist du, wenn
G2A und G3 nach den Kriterien in `05` erfüllt sind, mit Ausnahme der vier Wochen Alltagsnutzung und der Punkte, die den Heimserver brauchen. Gib mir dann einen kurzen Abschlussbericht: was läuft und wie ich es starte, Ergebnisse der Prüfpunkte mit Zahlen, bewusste Abweichungen vom Plan, offene Punkte, und die vorbereiteten Schritte nach außen.
