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
conn-vpn-body = Dein Server ist wahrscheinlich nur zu Hause erreichbar. Verbinde dich mit deinem VPN und versuche es dann noch einmal.
conn-captive-title = Das Netz verlangt eine Anmeldung.
conn-captive-body = Das passiert oft im Hotel oder im Zug. Melde dich im Browser beim WLAN an und versuche es dann noch einmal.

## DNS

conn-dns-title = Der Servername wird nicht gefunden.
conn-dns-body = { $host } ist in diesem Netz nicht bekannt. Prüfe die Schreibweise. Wenn der Server nur zu Hause erreichbar ist, verbinde dich zuerst mit deinem VPN.

## Erreichbarkeit

conn-timeout-title = Der Server antwortet nicht.
conn-timeout-body = Die Verbindung zu { $host } kam nicht zustande. Vielleicht ist der Server aus, oder eine Firewall hält die Verbindung auf.
conn-refused-title = Der Server nimmt keine Verbindung an.
# $port (Zahl) – der Port aus der Server-Adresse.
conn-refused-body = Auf { $host } antwortet unter Port { $port } kein PassReach. Prüfe die Adresse und ob der Dienst läuft.
conn-server-error-title = Der Server hat einen Fehler gemeldet.
conn-server-error-body = Versuche es in ein paar Minuten noch einmal. Wenn es so bleibt, steht der Grund im Protokoll des Servers.

## TLS

conn-tls-title = Die Verbindung ist nicht sicher.
# $date – Ablaufdatum des Zertifikats, schon für die Sprache formatiert.
conn-tls-expired-body = Das Zertifikat von { $host } ist am { $date } abgelaufen. Der Server braucht ein neues Zertifikat. Bis dahin verbindet sich PassReach nicht.
conn-tls-name-body = Das Zertifikat gehört nicht zu { $host }. Prüfe, ob die Adresse stimmt.
conn-tls-untrusted-body = Das Zertifikat von { $host } ist von keiner Stelle unterschrieben, der dieses Gerät vertraut. Wenn dein Server ein eigenes Zertifikat nutzt, richte es zuerst auf diesem Gerät ein.
conn-tls-intercepted-body = Ein Programm zwischen diesem Gerät und dem Server hat sich in die Verbindung geschaltet, etwa ein Firmen-Proxy oder ein Virenscanner. Über diese Verbindung sendet PassReach nichts.
conn-tls-old-body = Der Server bietet nur veraltete Verschlüsselung an. Auf dem Server muss TLS 1.3 eingeschaltet werden.

## Server-Identität

conn-identity-title = Der Server antwortet, aber er ist nicht deiner.
conn-identity-body = Sein Fingerabdruck stimmt nicht mit dem überein, den du bei der Einrichtung bestätigt hast. PassReach lehnt seine Antworten ab.
# $fingerprint – vier Wortgruppen.
conn-identity-expected = Erwartet: { $fingerprint }
# $fingerprint – vier Wortgruppen.
conn-identity-received = Erhalten: { $fingerprint }
conn-identity-help = Wenn du den Server neu aufgesetzt hast, füge dieses Gerät neu hinzu. Sonst ändere nichts und sprich mit der Person, die den Server betreibt.
conn-signature-body = Eine Antwort des Servers trägt keine gültige Unterschrift. PassReach übernimmt nichts daraus.
conn-rollback-body = Der Server zeigt einen älteren Stand, als dieses Gerät schon kennt. Das darf nicht passieren. PassReach übernimmt nichts davon.
