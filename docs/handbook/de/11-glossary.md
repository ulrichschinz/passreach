# 11. Glossar

Die englischen Begriffe stehen in Klammern, wo die CLI oder die englischen
Dokumente sie verwenden.

**Account ID.** Die Kennung deines Kontos (32 Hex-Zeichen). Nicht geheim. Die
Einrichtung der Erweiterung nennt sie „Konto“.

**Account Secret Key (ASK).** Ein Zufallsschlüssel mit 52 Zeichen (in
Vierergruppen angezeigt), der mit deinem Konto entsteht. Zusammen mit deinem
Master-Passwort ergibt er den Schlüssel, der deinen Tresor öffnet; eine
gestohlene Server-Datenbank nützt deshalb nichts, um dein Passwort zu raten.
Er ist Teil des Notfallkits. Die Einrichtung der Erweiterung nennt ihn
„Geheimer Schlüssel des Kontos“. Jedes Gerät hat eine Kopie: die CLI im
Anmelde-Schlüsselbund (macOS) oder als Datei in `<data-dir>/slots/` (Linux),
die Erweiterung im Browserprofil.

**Alpha.** Die Release-Stufe von PassReach 0.2.0-alpha.1: von Anfang bis Ende
benutzbar, aber ohne Audit und mit bekannten Lücken
([Kapitel 1](01-introduction.md#was-die-alpha-nicht-kann)).

**Argon2id.** Die Funktion zur Schlüsselableitung, die aus deinem
Master-Passwort Schlüsselmaterial macht. Sie ist absichtlich langsam und
speicherhungrig (256 MiB), damit das Raten von Passwörtern teuer wird.

**Code (TOTP).** Zeitbasierte Einmal-Codes (Codes für die
Zwei-Faktor-Anmeldung).

**Commit.** Eine signierte Aufzeichnung einer Änderung an einem Tresor. Commits
bilden eine Kette; der Server kann sie deshalb nicht unbemerkt weglassen,
umordnen oder erneut ausspielen.

**Datenverzeichnis (data directory).** Wo ein Programm seine Dateien ablegt:
für den Server das `--data`-Verzeichnis, für die CLI `--data-dir` (Standard
`~/.passreach`).

**Demo-Backend (fake backend).** Ein Demo-Client mit Beispieldaten
(`passreach --fake`, der Demo-Build der Erweiterung). Braucht keinen Server,
behält nichts.

**Eintrag (item).** Ein Element im Tresor, zum Beispiel ein Login mit Name,
Benutzername, Passwort, Adressen, Tags und Notizen.

**Einladungslink (invitation link).** `passreach:invite?u=…&f=…&t=…`:
Server-Adresse, Fingerabdruck des Servers und ein Token zur einmaligen
Nutzung. Legt genau ein Konto an.

**Entsperren / Sperren (unlock / lock).** Gesperrt: Das Gerät hat keinen
Schlüssel, der den Tresor öffnet. Beim Entsperren mit dem Master-Passwort
werden die Schlüssel neu abgeleitet.

**Füllen (fill).** Benutzername und Passwort aus der Erweiterung in ein
Anmeldeformular der aktuellen Webseite schreiben.

**Fingerabdruck (fingerprint, server fingerprint).** Eine Kurzform des
Identitätsschlüssels des Servers. Du bestätigst ihn beim Anlegen eines Kontos;
danach merken ihn sich deine Geräte und lehnen einen Server mit einem anderen
Schlüssel ab. Die Alpha zeigt ihn als Zeichenfolge mit 52 Zeichen; der Entwurf
zeigt vier Wortgruppen.

**Genesis.** Der erste Eintrag der Kontokette. Sein Hash verankert das Konto
und ist Teil des Kit-Links.

**Gerät (device).** Eine Installation eines PassReach-Clients, die zu deinem
Konto gehört: ein CLI-Datenverzeichnis oder eine Browser-Erweiterung. Jedes
Gerät hat eigene Schlüssel und einen Eintrag in der Kontokette.

**Heimsiegel (home seal).** Ein Bild, das für dein Konto auf einem Gerät
berechnet wird und auf dem Sperrbildschirm von PassReach erscheint, damit du
den echten Bildschirm erkennst. Selbst schützt es nichts.

**Hybride Kryptografie.** Ein klassisches und ein Post-Quanten-Verfahren
zusammen, sodass ein Angreifer beide brechen muss. Die Verfahren von
PassReach: ML-KEM-1024 mit ECDH P-384, um Schlüssel für Geräte zu verpacken,
und ML-DSA-87 mit ECDSA P-384 für Signaturen
([`docs/03`](../../03-sicherheitsarchitektur-krypto.md) §2).

**Kit-Link (kit link).** `passreach:kit?u=…&f=…&a=…&g=…&k=…`: das Notfallkit
in einer Zeile (Server, Fingerabdruck, Account ID, Genesis-Hash, Account
Secret Key). Du brauchst ihn, um dich ohne Pairing auf einem neuen Gerät anzumelden.

**Konflikt (conflict).** Zwei Geräte haben denselben Wert geändert, bevor
eines die Änderung des anderen gesehen hat. PassReach behält beide Werte; einer
bleibt im Eintrag, der andere in der Konfliktliste des Eintrags.

**Kontokette (account chain).** Ein signiertes Protokoll deines Kontos, an das
nur angehängt wird: sein erster Eintrag (die Genesis), jedes hinzugefügte oder
widerrufene Gerät, Passwortänderungen und die Sicherheitsstufe. Jedes Gerät
prüft die ganze Kette; ein Server kann deshalb kein eigenes Gerät und keinen
eigenen Schlüssel hinzufügen.

**Master-Passwort (master password).** Das Passwort, das du wählst und dir
merkst. Niemand kann es für dich zurücksetzen; nur dein eigener
Wiederherstellungs-Code kann es ersetzen.

**Notfallkit (emergency kit).** Die Aufzeichnung von Account ID,
Server-Adresse, Fingerabdruck des Servers, Account Secret Key und Kit-Link.
Dein Weg zurück, wenn alle Geräte weg sind.

**Pairing.** Ein neues Gerät von einem vorhandenen aus hinzufügen, indem man
eine Sicherheitsnummer vergleicht.

**Papierkorb (trash).** Wohin entfernte Einträge kommen, bevor sie endgültig
gelöscht werden.

**Post-Quanten (PQ).** Kryptografie, die Angriffen von Quantencomputern
widerstehen soll, hier die NIST-Standards ML-KEM und ML-DSA.

**Ratenbegrenzung (rate limit).** Die Grenze des Servers, wie viele Anfragen
eine Quelle oder ein Gerät pro Minute schicken darf; schützt gegen das Raten
von Passwörtern.

**Replik (replica).** Die verschlüsselte Kopie eines Tresors auf einem Gerät.
Sie ist dort gespeichert; der Tresor öffnet sich deshalb auch ohne Server.

**Rotation (Schlüsselrotation, key rotation).** Die Schlüssel des Kontos
ersetzen, zum Beispiel nach dem Verlust eines Geräts, damit ein entferntes
Gerät künftige Daten nicht lesen kann. Dabei entsteht ein neues Notfallkit.

**Seed-Schlüssel (seed key).** Eine Datei auf dem Server, die den
Signaturschlüssel des Servers verschlüsselt. Du brauchst sie zusammen mit dem
Sicherungsschlüssel, um eine Sicherung zurückzuspielen.

**Server-Identität (`server_id`).** Der Hash des öffentlichen
Signaturschlüssels des Servers, den `passreachd` beim Start ausgibt. Der
Fingerabdruck ist eine Kurzform davon.

**Shell.** `passreach shell`, eine interaktive CLI-Sitzung, die zwischen den
Befehlen entsperrt bleibt.

**Siegel (sigil).** Ein kleines Bild, das aus einem Hostnamen berechnet wird
und im Popup neben einer Website erscheint; derselbe Host bekommt immer
dasselbe Bild.

**Synchronisation (sync).** Commits mit dem Server austauschen: die
Änderungen anderer Geräte holen und die eigenen senden.

**Tag.** Eine Markierung, die du Einträgen gibst; `#tag` in einer Suche
findet sie.

**Treffer (match).** Ein Eintrag, dessen Adresse zur aktuellen Seite gehört,
sodass die Erweiterung ihn ohne Rückfrage füllt. Vorgabe: gleiches Schema,
gleicher Port und gleicher Host, ein führendes `www.` zählt nicht; je Adresse
lässt sich eine andere Regel wählen. Im Popup
stehen Treffer unter „Hier“.

**Tresor (vault).** Die verschlüsselte Sammlung deiner Einträge. Jedes Konto
hat einen persönlichen Tresor; geteilte Tresore sind geplant.

**Verwandte Seite (related site).** Eine Adresse derselben Domain wie die
Adresse des Eintrags, aber nicht derselbe Host. Vor dem Füllen wird gefragt.

**Widerrufen (revoke).** Ein Gerät aus dem Konto entfernen. Der Server weist es
dann ab.

**Wiederherstellungs-Code (recovery code).** Ein Code (`RC-…`), den du anlegen
kannst, um bei vergessenem Master-Passwort ein neues zu setzen. Eine
Schlüsselrotation macht ihn ungültig.
