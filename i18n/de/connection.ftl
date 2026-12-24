# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Verbindungsfehler (docs/07 §2, Punkt 6: VPN, DNS, TLS, Server-Identität).
### Jede Meldung sagt, was passiert ist und was du tun kannst.
### $host ist der Servername aus der Einrichtung, nie ein Wert vom Server.

## Allgemein

conn-retry = Noch einmal versuchen
conn-local-data-safe = Deine Einträge auf diesem Gerät bleiben unverändert.

## Offline und VPN

conn-offline-title = Dieses Gerät ist offline.
conn-offline-body = Du kannst weiter mit deinem Tresor arbeiten. Änderungen werden nachgereicht, sobald du wieder online bist.
conn-vpn-title = Der Server ist von hier aus nicht erreichbar.
conn-vpn-body = Dein Server ist wahrscheinlich nur aus deinem Heimnetz erreichbar. Wenn du unterwegs bist, schalte den Fernzugang zu deinem Heimnetz ein (oft „VPN“ genannt) und versuche es dann noch einmal. Wenn du nicht weißt, wie das geht, sag der Person Bescheid, die den Server betreibt.
conn-captive-title = Das Netz verlangt eine Anmeldung.
conn-captive-body = Das passiert oft im Hotel oder im Zug. Melde dich im Browser beim WLAN an und versuche es dann noch einmal.

## DNS

conn-dns-title = Der Servername wird nicht gefunden.
conn-dns-body = { $host } ist in diesem Netz nicht bekannt. Wenn du unterwegs bist, schalte zuerst den Fernzugang zu deinem Heimnetz ein (oft „VPN“ genannt). Wenn es dann nicht klappt, sag der Person Bescheid, die den Server betreibt.

## Erreichbarkeit

conn-timeout-title = Der Server antwortet nicht.
conn-timeout-body = Die Verbindung zu { $host } kam nicht zustande. Vielleicht ist der Server ausgeschaltet, oder das Netz, in dem du gerade bist, lässt die Verbindung nicht durch. Versuche es später noch einmal. Wenn es so bleibt, sag der Person Bescheid, die den Server betreibt.
conn-refused-title = Der Server nimmt keine Verbindung an.
# $port (Text, keine Zahl, damit nichts gruppiert wird) – die Nummer am Ende der Server-Adresse.
conn-refused-body = { $host } ist erreichbar, aber { -brand-name } antwortet dort nicht. Vielleicht läuft { -brand-name } auf dem Server gerade nicht, oder die Nummer am Ende der Adresse ({ $port }) stimmt nicht. Sag der Person Bescheid, die den Server betreibt.
conn-busy-title = Der Server bittet um eine Pause.
conn-busy-body = Er hat in kurzer Zeit zu viele Anfragen bekommen, zum Beispiel weil du oft hintereinander entsperrt hast. { -brand-name } versucht es von selbst wieder. Deine Änderungen bleiben auf diesem Gerät, bis sie gesendet sind.
conn-server-error-title = Der Server hat einen Fehler gemeldet.
conn-server-error-body = Versuche es in ein paar Minuten noch einmal. Deine Einträge auf diesem Gerät bleiben erhalten. Wenn es so bleibt, sag der Person Bescheid, die den Server betreibt.

## TLS

conn-tls-title = Die Verbindung ist nicht sicher.
# $date – Ablaufdatum des Zertifikats, schon für die Sprache formatiert.
conn-tls-expired-body = Ein Server weist sich mit einer Art Ausweis aus, einem Zertifikat. Das Zertifikat von { $host } ist am { $date } abgelaufen. Bis es erneuert ist, verbindet sich { -brand-name } nicht. Sag der Person Bescheid, die den Server betreibt.
conn-tls-name-body = Der Server zeigt einen Ausweis (ein Zertifikat), der nicht für { $host } ausgestellt ist. { -brand-name } verbindet sich deshalb nicht. Sag der Person Bescheid, die den Server betreibt.
conn-tls-untrusted-body = Der Ausweis (das Zertifikat) von { $host } stammt von keiner Stelle, der dieses Gerät vertraut. Installiere wegen dieser Meldung nichts und ändere keine Einstellungen. Sag der Person Bescheid, die den Server betreibt.
conn-tls-intercepted-body = Ein anderes Programm oder Netz hat sich zwischen dieses Gerät und den Server geschaltet, zum Beispiel ein Virenscanner oder das Netz einer Firma. Über diese Verbindung sendet { -brand-name } nichts. Versuche es in einem anderen Netz, etwa zu Hause, oder sag der Person Bescheid, die den Server betreibt.
conn-tls-old-body = Der Server verschlüsselt nur auf eine veraltete Art. Das muss auf dem Server geändert werden. Sag der Person Bescheid, die den Server betreibt.

## Server-Identität

conn-identity-title = Der Server antwortet, aber er ist nicht deiner.
conn-identity-body = Sein Fingerabdruck stimmt nicht mit dem überein, den du bei der Einrichtung bestätigt hast. { -brand-name } lehnt seine Antworten ab.
# $fingerprint – vier Wortgruppen.
conn-identity-expected = Erwartet: { $fingerprint }
# $fingerprint – vier Wortgruppen.
conn-identity-received = Erhalten: { $fingerprint }
conn-identity-help = Ändere nichts und sag der Person Bescheid, die den Server betreibt. Füge dieses Gerät nur dann neu hinzu, wenn sie dir sagt, dass der Server neu aufgesetzt wurde.
conn-signature-body = Eine Antwort des Servers ist nicht echt unterschrieben. Jemand könnte sie verändert haben. { -brand-name } übernimmt nichts daraus, und deine Einträge auf diesem Gerät bleiben unverändert. Sag der Person Bescheid, die den Server betreibt.
conn-rollback-body = Der Server zeigt einen Stand deines Tresors, der nicht zu dem passt, was dieses Gerät schon sicher kennt. Das ist ein Warnzeichen: Jemand könnte den Server verändert haben. { -brand-name } übernimmt nichts davon, und deine Einträge auf diesem Gerät bleiben unverändert. Sag der Person Bescheid, die den Server betreibt.
