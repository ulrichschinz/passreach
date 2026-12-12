# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Connection errors (docs/07 §2, item 6: VPN, DNS, TLS, server identity).
### Every message says what happened and what you can do.
### $host is the server name from setup, never a value sent by the server.

## General

conn-retry = Try again
conn-local-data-safe = Your items on this device stay as they are.

## Offline and VPN

conn-offline-title = This device is offline.
conn-offline-body = You can keep working with your vault. Changes will be sent as soon as you are online again.
conn-vpn-title = The server cannot be reached from here.
conn-vpn-body = Your server is probably only reachable at home. Connect to your VPN, then try again.
conn-captive-title = This network wants you to sign in.
conn-captive-body = This often happens in hotels or on trains. Sign in to the Wi-Fi in your browser, then try again.

## DNS

conn-dns-title = The server name cannot be found.
conn-dns-body = { $host } is not known on this network. Check the spelling. If the server is only reachable at home, connect to your VPN first.

## Reachability

conn-timeout-title = The server is not responding.
conn-timeout-body = The connection to { $host } could not be made. Perhaps the server is switched off, or a firewall is holding the connection up.
conn-refused-title = The server does not accept connections.
# $port (number) – the port from the server address.
conn-refused-body = There is no PassReach answering on { $host } at port { $port }. Check the address and whether the service is running.
conn-server-error-title = The server reported an error.
conn-server-error-body = Try again in a few minutes. If it stays this way, the server log says why.

## TLS

conn-tls-title = The connection is not secure.
# $date – expiry date of the certificate, already formatted for the language.
conn-tls-expired-body = The certificate of { $host } expired on { $date }. The server needs a new certificate. Until then, PassReach does not connect.
conn-tls-name-body = The certificate does not belong to { $host }. Check that the address is right.
conn-tls-untrusted-body = The certificate of { $host } is not signed by anyone this device trusts. If your server uses its own certificate, set it up on this device first.
conn-tls-intercepted-body = A program between this device and the server has inserted itself into the connection, such as a company proxy or a virus scanner. PassReach sends nothing over this connection.
conn-tls-old-body = The server offers only outdated encryption. TLS 1.3 needs to be switched on at the server.

## Server identity

conn-identity-title = The server responds, but it is not yours.
conn-identity-body = Its fingerprint does not match the one you confirmed during setup. PassReach rejects its responses.
# $fingerprint – four word groups.
conn-identity-expected = Expected: { $fingerprint }
# $fingerprint – four word groups.
conn-identity-received = Received: { $fingerprint }
conn-identity-help = If you have set the server up again, add this device again. Otherwise change nothing and talk to the person who runs the server.
conn-signature-body = A response from the server does not carry a valid signature. PassReach takes nothing from it.
conn-rollback-body = The server shows an older state than this device already knows. That must not happen. PassReach takes nothing from it.
