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
conn-offline-body = You can keep working with your vault. Your changes are sent as soon as you are back online.
conn-vpn-title = The server cannot be reached from here.
conn-vpn-body = Your server can probably only be reached from your home network. If you are away from home, turn on remote access to your home network (often called “VPN”), then try again. If you do not know how, tell the person who runs the server.
conn-captive-title = This network wants you to sign in.
conn-captive-body = This often happens in hotels or on trains. Sign in to the Wi-Fi in your browser, then try again.

## DNS

conn-dns-title = The server name cannot be found.
conn-dns-body = { $host } is not known on this network. If you are away from home, first turn on remote access to your home network (often called “VPN”). If it still does not work, tell the person who runs the server.

## Reachability

conn-timeout-title = The server is not responding.
conn-timeout-body = The connection to { $host } could not be made. The server may be switched off, or the network you are on may not let the connection through. Try again later. If it keeps happening, tell the person who runs the server.
conn-refused-title = The server does not accept connections.
# $port (string, not a number, so no digit grouping applies) – the number at the end of the server address.
conn-refused-body = { $host } can be reached, but { -brand-name } is not answering there. { -brand-name } may not be running on the server, or the number at the end of the address ({ $port }) may be wrong. Tell the person who runs the server.
conn-busy-title = The server asks for a pause.
conn-busy-body = It got too many requests in a short time, for example because you unlocked many times in a row. { -brand-name } tries again on its own. Your changes stay on this device until they are sent.
conn-server-error-title = The server reported an error.
conn-server-error-body = Try again in a few minutes. Your items on this device are kept. If it keeps happening, tell the person who runs the server.

## TLS

conn-tls-title = The connection is not secure.
# $date – expiry date of the certificate, already formatted for the language.
conn-tls-expired-body = A server proves who it is with a kind of ID card, called a certificate. The certificate of { $host } expired on { $date }. Until it is renewed, { -brand-name } does not connect. Tell the person who runs the server.
conn-tls-name-body = The server shows an ID card (a certificate) that was not issued for { $host }. { -brand-name } does not connect. Tell the person who runs the server.
conn-tls-untrusted-body = The ID card (certificate) of { $host } does not come from anyone this device trusts. Do not install anything or change any settings because of this message. Tell the person who runs the server.
conn-tls-intercepted-body = Another program or network has placed itself between this device and the server, such as a virus scanner or a company network. { -brand-name } sends nothing over this connection. Try another network, such as the one at home, or tell the person who runs the server.
conn-tls-old-body = The server only uses an outdated kind of encryption. This needs to be changed on the server. Tell the person who runs the server.

## Server identity

conn-identity-title = The server responds, but it is not yours.
conn-identity-body = Its fingerprint does not match the one you confirmed during setup. { -brand-name } rejects its responses.
# $fingerprint – four word groups.
conn-identity-expected = Expected: { $fingerprint }
# $fingerprint – four word groups.
conn-identity-received = Received: { $fingerprint }
conn-identity-help = Change nothing and tell the person who runs the server. Add this device again only if they tell you that the server was set up again.
conn-signature-body = A response from the server does not carry a genuine signature. Someone may have changed it. { -brand-name } does not use it, and your items on this device stay as they are. Tell the person who runs the server.
conn-rollback-body = The server shows a state of your vault that does not fit what this device already knows for certain. This is a warning sign: someone may have tampered with the server. { -brand-name } does not accept any of it, and your items on this device stay as they are. Tell the person who runs the server.
