# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Statusfaden und Diagnose (docs/09 §6.6, docs/07 §4.5).

## Statusfaden: Punkt und Wort links am unteren Rand.

status-connected = verbunden
# $count (Zahl) – Änderungen, die der Server noch nicht hat.
status-pending = { $count } ausstehend
status-sync = Jetzt synchronisieren
status-offline = offline — Änderungen werden nachgereicht
# $count (number) – Änderungen, die offline warten.
status-offline-pending = offline — { $count ->
    [one] 1 Änderung wartet
   *[other] { $count } Änderungen warten
} auf den Server
# $count (number) – Einträge, die auf zwei Geräten zugleich geändert wurden.
status-conflicts = { $count ->
    [one] 1 Konflikt zu prüfen
   *[other] { $count } Konflikte zu prüfen
}
# Nach dem Zurückspielen einer Sicherung (docs/adr/0765): Änderungen warten, bis sich alle Geräte gemeldet haben.
status-restoring = Server wiederhergestellt, wartet auf deine anderen Geräte
# $count (number) – Änderungen auf diesem Gerät, die mitwarten.
status-restoring-pending = Server wiederhergestellt, wartet auf deine anderen Geräte — { $count ->
    [one] 1 Änderung wartet
   *[other] { $count } Änderungen warten
} hier
status-behind = Sendet dem wiederhergestellten Server, was ihm fehlt
status-untrusted = Server-Antworten werden abgelehnt
status-untrusted-short = Server nicht vertrauenswürdig
status-untrusted-action = Was tun?
status-locked = gesperrt
status-no-account = noch kein Konto auf diesem Gerät
status-open-diagnosis = Verbindung prüfen

## Diagnose: die Schritte, die ein Browser beobachten kann.

diag-title = Verbindung prüfen
diag-step-reachable = Server erreichbar
diag-step-secure = Sichere Verbindung
diag-step-identity = Server-Identität
diag-step-login = Anmeldung
diag-step-vault = Stand des Tresors
diag-ok = In Ordnung.
diag-skipped = Nicht geprüft, weil ein Schritt davor nicht geklappt hat.
diag-vault-current = Dein Tresor ist auf dem neuesten Stand.
diag-vault-behind = Dem Server fehlen Änderungen, die dieses Gerät schon hat, etwa nach dem Zurückspielen einer Sicherung. Dieses Gerät reicht sie nach. Es geht nichts verloren, und für dich ist nichts zu tun.
diag-vault-restoring = Dein Server wurde aus einer Sicherung wiederhergestellt und wartet, bis sich alle deine Geräte verbunden haben. Entsperre jedes einmal. Was du bis dahin änderst, bleibt auf diesem Gerät gespeichert und wird später gesendet. Hast du eines der Geräte nicht mehr, sag der Person Bescheid, die den Server betreibt.
diag-login-expired = Die Anmeldung ist abgelaufen. Entsperre deinen Tresor, dann meldet sich dieses Gerät neu an.
diag-login-revoked = Dieses Gerät hat keinen Zugang mehr zu deinem Tresor. Wenn du es weiter nutzen willst, füge es von einem anderen Gerät aus neu hinzu.
diag-more = Eine ausführliche Diagnose zeigt der Befehl „passreach doctor“ im Terminal.
diag-vault-pending = { $count } Änderungen warten auf den Server.
