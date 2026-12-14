# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

### Sperrbildschirm (docs/09 §6.1).

## Begrüßung nach Tageszeit, in Fraunces über dem Heimsiegel.

lock-greeting-morning = Guten Morgen.
lock-greeting-day = Guten Tag.
lock-greeting-evening = Guten Abend.
lock-greeting-night = Hallo.

## Entsperren

lock-title = Dein Tresor ist zu.
lock-by-idle = Gesperrt nach einer Weile ohne Aktivität. Dein Tresor bleibt verschlüsselt.
lock-by-restart = Gesperrt nach einem Neustart des Browsers oder von { -brand-name }.
lock-by-system = Mit dem Bildschirm gesperrt. Dein Tresor bleibt verschlüsselt.
lock-password-label = Master-Passwort
lock-password-placeholder = Master-Passwort eingeben
lock-unlock = Entsperren
lock-unlocking = Wird entsperrt …
lock-empty = Gib zuerst dein Master-Passwort ein.
lock-alt-pin = PIN
lock-alt-passkey = Passkey
lock-use-password = Mit Master-Passwort entsperren
lock-wrong = Das passt nicht.
# $count (Zahl) – bisherige Versuche seit dem letzten Entsperren.
lock-attempts =
    { $count ->
        [one] Bisher ein Versuch.
       *[other] Bisher { $count } Versuche.
    }
# $seconds (Zahl) – Wartezeit nach mehreren Versuchen.
lock-wait =
    Versuche es in { $seconds ->
        [one] einer Sekunde
       *[other] { $seconds } Sekunden
    } noch einmal.
lock-caps-lock = Die Feststelltaste ist an.
lock-pin-off = PIN-Entsperren ist gerade aus. Entsperre mit dem Master-Passwort.
lock-passkey-waiting = Bestätige jetzt mit deinem Passkey.
lock-passkey-cancelled = Der Passkey wurde nicht bestätigt. Du kannst es noch einmal versuchen.

## Heimsiegel

lock-home-seal-label = Dein Heimsiegel
lock-home-seal-hint = Das Heimsiegel gibt es nur auf diesem Gerät. Es ist ein Erkennungszeichen, kein Schutz.

## Extension-Schale (E-00)

lock-pin-wrong =
    { $remaining ->
        [one] Das passt nicht. Noch ein Versuch, danach geht nur noch dein Master-Passwort.
       *[other] Das passt nicht. Noch { $remaining } Versuche.
    }
