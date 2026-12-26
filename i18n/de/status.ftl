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
# Der Server ist da, hat dieses Gerät aber um eine Pause gebeten (429, docs/adr/0823).
status-busy = Server bittet um eine Pause — Änderungen werden nachgereicht
# $count (number) – Änderungen, die so lange warten.
status-busy-pending = Server bittet um eine Pause — { $count ->
    [one] 1 Änderung wartet
   *[other] { $count } Änderungen warten
}
# $count (number) – Einträge, die auf zwei Geräten zugleich geändert wurden.
status-conflicts = { $count ->
    [one] 1 Konflikt zu prüfen
   *[other] { $count } Konflikte zu prüfen
}
# Nach dem Zurückspielen einer Sicherung (docs/adr/0775): Änderungen warten, bis jemand bestätigt hat, dass kein Gerät fehlt.
status-restoring = Server wiederhergestellt, wartet auf deine Bestätigung
# $count (number) – Änderungen auf diesem Gerät, die mitwarten.
status-restoring-pending = Server wiederhergestellt, wartet auf deine Bestätigung — { $count ->
    [one] 1 Änderung wartet
   *[other] { $count } Änderungen warten
} hier
status-behind = Sendet dem wiederhergestellten Server, was ihm fehlt
status-untrusted = Server-Antworten werden abgelehnt
status-untrusted-short = Server nicht vertrauenswürdig
status-untrusted-action = Was tun?
# Ein Gerät, das entfernt wurde und lesbar bleibt (docs/adr/0807).
status-removed = aus dem Konto entfernt
# Die Schlüssel des Kontos wurden gewechselt, und dieses Gerät hat die neuen nicht.
status-grant-rejected = neue Schlüssel fehlen
status-grant-rejected-title = Diesem Gerät fehlen die neuen Schlüssel deines Kontos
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
# Button beside signin-permission: the browser then asks for access to the server.
diag-allow = Zugriff erlauben
diag-ok = In Ordnung.
diag-skipped = Nicht geprüft, weil ein Schritt davor nicht geklappt hat.
diag-vault-current = Dein Tresor ist auf dem neuesten Stand.
diag-vault-behind = Dem Server fehlen Änderungen, die dieses Gerät schon hat, etwa nach dem Zurückspielen einer Sicherung. Dieses Gerät reicht sie nach. Es geht nichts verloren, und für dich ist nichts zu tun.
diag-vault-restoring = Dein Server wurde aus einer Sicherung wiederhergestellt und wartet auf deine Geräte. Entsperre jedes einmal und bestätige dann auf einem davon, dass keines fehlt. Was du bis dahin änderst, bleibt auf diesem Gerät gespeichert und wird später gesendet.
diag-login-expired = Die Anmeldung ist abgelaufen. Entsperre deinen Tresor, dann meldet sich dieses Gerät neu an.
diag-login-revoked = Dieses Gerät hat keinen Zugang mehr zu deinem Tresor. Wenn du es weiter nutzen willst, füge es von einem anderen Gerät aus neu hinzu.
diag-grant-rejected = Die Schlüssel deines Kontos wurden gewechselt, und dieses Gerät hat die neuen nicht bekommen. Was darauf ist, bleibt lesbar, aber es synchronisiert nicht mehr. Exportiere hier zuerst deinen Tresor, denn nicht gesendete Änderungen gibt es nur auf diesem Gerät. Melde dich dann mit dem neuesten Notfallkit neu an und importiere die Datei. Wenn niemand ein solches Notfallkit hat, lege ein neues Konto an und importiere die Datei dort.
account-format-old = Dieses Konto stammt aus einer alten Testversion und lässt sich nicht mehr verwenden. Es wurde nichts verändert. Exportiere den Tresor mit jener Version. Entferne dann die Daten von { -brand-name } von diesem Gerät, lege ein neues Konto an und importiere die Datei.
diag-more = Eine ausführliche Diagnose zeigt der Befehl „passreach doctor“ im Terminal.
diag-vault-pending = { $count } Änderungen warten auf den Server.

## Nach dem Zurückspielen einer Sicherung: wer fehlt, und ein Mensch bestätigt.

restored-title = Dein Server wurde aus einer Sicherung wiederhergestellt
restored-intro = Neue Änderungen warten auf jedem Gerät, bis du bestätigst, dass kein Gerät fehlt. Deine Einträge bleiben lesbar, und was du änderst, bleibt bis dahin auf diesem Gerät gespeichert.
# $date (text) – Datum und Uhrzeit, schon formatiert.
restored-backup-at = Die Sicherung ist vom { $date }.
restored-backup-unknown = Die Sicherung enthält keine Angabe, wann sie gemacht wurde.
restored-devices = Geräte, die der Server kennt
restored-connected = verbunden
restored-missing = noch nicht vollständig: einmal entsperren, während es online ist, und dort nachsehen, was es sagt
restored-this-device = dieses Gerät
# $name (text) – Name des Geräts.
restored-lost = Ohne „{ $name }“ weitermachen: Ich habe es nicht mehr, oder es wird nicht vollständig.
restored-ask = Hast du nach dieser Sicherung noch ein Gerät hinzugefügt?
restored-ask-body = So ein Gerät kennt der Server nicht, deshalb steht es nicht in der Liste. Entsperre es zuerst und warte, bis es hier auftaucht. Ein Gerät, das du jetzt vergisst, bleibt lesbar, gleicht sich aber nicht mehr ab, bis du dort seine Änderungen übernimmst.
restored-ask-check = Es kam kein Gerät dazu, oder es steht jetzt in der Liste
restored-finish = Bestätigen, dass kein Gerät fehlt
restored-refresh = Noch einmal prüfen
restored-done = Bestätigt. Deine Geräte gleichen sich wieder ab.
# Kein Erfolg: Dieses Gerät weiß von neueren Schlüsseln, die nur ein verlorenes Gerät hatte.
restored-keys-gone = Der Server wartet nicht mehr auf andere Geräte, aber dieses Gerät kommt nicht weiter. Es weiß, dass die Schlüssel des Kontos geändert wurden, und nur ein fehlendes Gerät könnte die neuen zurückbringen. Alles auf diesem Gerät bleibt lesbar. Exportiere deine Einträge hier. Melde dann ein neues Gerät an, mit dem Notfallkit und dem Master-Passwort, die galten, als die Sicherung gemacht wurde, und importiere die Datei dort. Hast du dieses Notfallkit nicht mehr, importiere die Datei in ein neues Konto. Taucht das fehlende Gerät doch noch auf, entsperre es, bevor du auf einem anderen Gerät etwas änderst.
# Die Verbindung brach ab, oder die Liste hat sich geändert, nachdem dieses Gerät etwas gesendet hatte.
restored-maybe-sent = Der Server hat es nicht bestätigt und wartet noch. Änderungen dieses Geräts können aber schon auf dem Server sein. Ein Gerät, ohne das du gerade weitermachen wolltest, kann sich dann vielleicht nicht mehr anschließen. Prüfe die Verbindung, sieh dir die Liste noch einmal an und bestätige erneut.
restored-remove-next = Ist eines dieser Geräte endgültig weg? Dann entferne es aus der Geräteliste. Hast du es noch, oder könnte es wieder auftauchen, lass es in der Liste und entsperre es: Es kann seine Änderungen nur übernehmen, solange es nicht entfernt wurde. Danach kannst du sie dort nur noch exportieren.
# Auf einem Gerät, das etwas für sich behält, während der Server wartet (docs/adr/0838).
restored-keeps = Dieses Gerät sendet gerade nichts, weil andere Geräte vielleicht ohne es weitergemacht haben. Es hält vielleicht etwas zurück, was dem Server fehlt. Entsperre zuerst das Gerät, das du zuletzt benutzt hast. Hast du es nicht mehr, mach ohne es weiter, hier oder auf einem anderen Gerät. Andere Geräte nennen dieses hier dann „noch nicht vollständig“: Auch dort kannst du ohne es weitermachen. Es behält alles, was es hat. Nach deiner Bestätigung gleicht es sich wieder ab oder sagt, was zu tun ist.
restored-link = Dein Server wurde aus einer Sicherung wiederhergestellt. Prüfe, ob ein Gerät fehlt.

## Ein Gerät, ohne das die anderen weitergemacht haben.

late-title = Dieses Gerät ist zurückgeblieben
late-body = Die anderen Geräte haben ohne dieses weitergemacht, nachdem der Server aus einer Sicherung wiederhergestellt wurde. Deine Einträge hier sind vollständig und bleiben lesbar, aber es wird nichts mehr gesendet oder empfangen. Hat niemand den Server wiederhergestellt, mach hier nicht weiter: Frag die Person, die ihn betreibt.
late-help = Übernimm deine Änderungen: Dieses Gerät schließt sich den anderen wieder an und nimmt alles mit, was nur hier vorhanden ist. Wurde ein Eintrag auf beiden Seiten geändert, siehst du beide Werte und wählst aus.
late-password = Gib das Master-Passwort ein, das deine anderen Geräte verwenden. Es kann ein älteres sein als hier; danach gilt es auch auf diesem Gerät.
late-confirm = Änderungen übernehmen
# $count (number) – Einträge, deren Änderungen mitgenommen wurden.
late-done = { $count ->
    [0] Dieses Gerät gleicht sich wieder ab. Es hatte nichts, was den anderen fehlte.
    [one] Dieses Gerät gleicht sich wieder ab. Die Änderungen an 1 Eintrag wurden übernommen.
   *[other] Dieses Gerät gleicht sich wieder ab. Die Änderungen an { $count } Einträgen wurden übernommen.
}
late-block-keys = Das geht hier nicht, weil sich die Schlüssel des Kontos unterscheiden. Alles auf diesem Gerät bleibt lesbar. Exportiere deine Einträge hier, melde es mit dem Notfallkit neu an, das ein anderes Gerät jetzt anzeigt, und importiere die Datei dort. Hattest du die Schlüssel erneuert, bevor der Server wiederhergestellt wurde, und kein Kit funktioniert mehr? Hast du sie auf diesem Gerät erneuert, muss die Sicherung, die vor dem Erneuern zuletzt zurückgespielt war, noch einmal zurückgespielt werden, und dieses Gerät musst du als erstes entsperren. Ist das Gerät mit den neuesten Schlüsseln weg, melde dich mit dem Notfallkit und dem Master-Passwort aus der Zeit der Sicherung an, oder erstelle ein neues Konto, und importiere die Datei dort. Das Handbuch erklärt es im Kapitel über den Server.
# $names (text) – Namen der Geräte, durch Kommas getrennt.
late-block-devices = Dieses Gerät weiß, dass diese Geräte entfernt wurden, der Server lässt sie aber wieder zu: { $names }. Entferne sie zuerst auf einem anderen Gerät und versuche es dann hier noch einmal.
# $names (text) – Namen der Geräte, durch Kommas getrennt.
late-block-written = Dieses Gerät weiß, dass diese Geräte entfernt wurden, sie haben dein Konto auf dem Server aber seitdem geändert: { $names }. Das übernimmt dieses Gerät nicht, und sie noch einmal zu entfernen macht es nicht rückgängig. Prüfe auf einem anderen Gerät die Einträge, entferne diese Geräte und ändere die Schlüssel des Kontos. Exportiere dann deine Einträge auf diesem Gerät, melde es mit dem neuen Notfallkit neu an und importiere die Datei dort.
# $names (text) – Namen der Geräte, durch Kommas getrennt.
late-block-let-in = Auch diese Geräte wurden von ihnen zugelassen: { $names }. Entferne jedes, das du nicht kennst.

## Ein Gerät, das nach der Sicherung dazukam und das der wiederhergestellte Server nicht kennt.

late-alone-title = Der wiederhergestellte Server kennt dieses Gerät nicht
late-alone-body = Es kam erst nach der Sicherung dazu. Hast du noch ein anderes Gerät, das schon vor der Sicherung in Gebrauch war? Entsperre zuerst das und warte einen Moment. Gibt es keins, kann dieses Gerät selbst alles zurückbringen.
late-alone-password = Gib das Master-Passwort ein, das galt, als die Sicherung gemacht wurde, auch wenn du es seitdem geändert hast. Danach gilt weiter das heutige Passwort.
late-alone-keys = Es kam erst nach der Sicherung dazu, und seitdem wurden die Schlüssel des Kontos geändert. Deshalb kann es nichts zurückbringen. Alles darauf bleibt lesbar. Exportiere deine Einträge auf diesem Gerät und bitte die Person, die den Server betreibt, das Warten auf andere Geräte zu beenden. Melde dann ein neues Gerät an, mit dem Notfallkit und dem Master-Passwort, die galten, als die Sicherung gemacht wurde, und importiere die Datei dort. Hast du dieses Notfallkit nicht mehr, importiere die Datei in ein neues Konto.
late-alone-confirm = Alles von diesem Gerät zurückbringen
late-alone-done = Der Server hat wieder alles von diesem Gerät.

## Ein Gerät, das entfernt wurde und vielleicht etwas hat, was den anderen fehlt.

removed-title = Dieses Gerät wurde aus deinem Konto entfernt
removed-body = Was es hat, ist hier weiterhin lesbar, aber es sendet und empfängt nichts mehr. Hat es vielleicht etwas, was deinen anderen Geräten fehlt: Exportiere deine Einträge auf diesem Gerät, füge es als neues Gerät wieder hinzu und importiere die Datei dort.
