# 7. Synchronisation und Geräte

## Wie die Synchronisation funktioniert

Jedes Gerät, das zu deinem Konto gehört, hält eine Kopie (eine „Replik“)
deiner Tresore. Änderst du einen Eintrag, verschlüsselt das Gerät den Eintrag,
hält die Änderung in einem signierten **Commit** fest und schickt den Commit an
den Server. Andere Geräte holen die Commits, die ihnen noch fehlen, prüfen jede
Signatur und jeden Hash, entschlüsseln die Einträge und führen sie in ihre
Kopie zusammen.

Der Server speichert und leitet nur weiter: Chiffrat, signierte Commits, die
signierte Kontokette und öffentliche Schlüssel. Er kann keine Einträge lesen,
und der Entwurf macht jede Änderung, die er auf eigene Faust versucht
(Commits ändern, vertauschen, weglassen oder auf einen alten Stand
zurücksetzen), für deine Geräte erkennbar. Das Protokoll ist in
[`spec/protocol.md`](../../../spec/protocol.md) (Englisch) spezifiziert; eine
Zusammenfassung zum Lesen ist
[`docs/architecture/protocol.md`](../../architecture/protocol.md) (Englisch).

### Synchronisation in der Alpha

Die Alpha hält die Repliken **nur im Arbeitsspeicher**:

- **Beim Entsperren werden** die Tresore vom Server **geholt**. Ohne
  laufenden Server kannst du nicht entsperren, und die CLI kann nicht einmal
  `status` anzeigen.
- **Die CLI sendet** jede Änderung direkt nach `add`, `edit` oder `rm`, und
  `sync` holt und sendet auf Wunsch.
- **Die Erweiterung sendet** ausstehende Änderungen, wenn du sperrst oder
  `> sync` im Popup ausführst, und holt beim Entsperren und bei `> sync`. Im
  Hintergrund synchronisiert sie nicht.
- Was beim Ende eines Prozesses oder des Browsers noch nicht gesendet ist,
  geht verloren.

Die CLI behält die abgerufenen Tresordaten auf dem Gerät, verschlüsselt so,
wie der Server sie schickt (in `client.sqlite3` in ihrem Datenverzeichnis).
Beim nächsten Entsperren liest sie diese Kopie und holt nur Neues; ist die
Kopie beschädigt, verwirft sie sie und holt den Tresor neu. Nicht gesendete
Änderungen werden noch nicht aufbewahrt, und Entsperren braucht weiterhin den
Server. Ausstehende Änderungen aufzubewahren und den Tresor offline zu öffnen,
ist geplant (ADR 0680).

## Ein zweites Gerät hinzufügen

Ein neues Gerät kommt entweder per **Pairing** von einem schon angemeldeten
Gerät aus dazu (CLI: `passreach pair start` / `passreach pair join`) oder mit
dem **Kit-Link** aus deinem Notfallkit und deinem Master-Passwort. Die
Erweiterung kann noch kein Pairing; ihr Popup-Befehl `> gerät hinzufügen`
antwortet „Das kann diese Vorabversion noch nicht.“ Ein QR-Code für den
Pairing-Link ist geplant.

### Ein CLI-Gerät per Pairing hinzufügen

Auf dem Gerät, das schon angemeldet ist:

```sh
passreach pair start
```

Es fragt nach dem Master-Passwort (außer eine Sitzung läuft), zeigt einen
**Pairing-Link** (`passreach:pair?…`) und wartet. Der Link ist 10 Minuten
lang ein Geheimnis: Bring ihn nur zum neuen Gerät (zum Beispiel als Datei).

Auf dem neuen Gerät:

```sh
passreach --data-dir ~/passreach-test/cli-2 pair join --device-name telefon
```

Füge den Link bei der Abfrage ein (die Eingabe bleibt verborgen) oder gib
ihn mit `--link-file PFAD` an. Beide Geräte zeigen jetzt dieselbe
**Sicherheitsnummer** (sechs Wörter). Vergleiche sie. Antworte auf dem neuen
Gerät mit `y`, dann auf dem vorhandenen mit `y` und dem Master-Passwort. Erst
nach **beiden** Bestätigungen übergibt das vorhandene Gerät die
Kontoschlüssel, versiegelt für das neue Gerät; ein „Nein“ auf einer Seite
bricht ab, und nichts wird übergeben.

Das neue Gerät prüft die Kontokette ab dem Genesis-Hash im Link, wartet, bis
es sich darin findet, und holt die Tresore. Später entsperrt es mit dem
Master-Passwort wie jedes Gerät.

### Ein zweites CLI-Gerät

Auf dem zweiten Gerät (oder in einem zweiten Datenverzeichnis auf demselben
Rechner):

```sh
passreach --data-dir ~/passreach-test/cli-2 login --device-name second-test
```

Füge bei `Emergency kit:` den Kit-Link ein (die Eingabe ist verdeckt), dann
das Master-Passwort. Oder lies den Kit-Link aus einer Datei:

```sh
passreach --data-dir ~/passreach-test/cli-2 login --kit-file ~/passreach-test/kit.txt
```

```
Signed in; this device has joined the account.
Account: de2025ec…3d4669  Device: 0879ea07…416e0c
```

Das neue Gerät holt den Tresor: `passreach --data-dir ~/passreach-test/cli-2 ls`
zeigt die Einträge des ersten Geräts.

Was beim Anmelden mit dem Kit passiert: Das Gerät weist dem Server nach, dass
es Master-Passwort und Account Secret Key kennt, lädt die signierte Kontokette
herunter und prüft sie gegen den Genesis-Hash im Kit-Link, trägt sich selbst
als neues Gerät in die Kette ein und holt die Tresore.

### Die Browser-Erweiterung als weiteres Gerät

Melde dich auf der Einrichtungsseite der Erweiterung mit
**Ich habe schon ein Konto**, der Server-Adresse, dem Kit-Link und dem
Master-Passwort an ([Kapitel 6](06-extension.md#anmelden)). Weil die
Alpha-Erweiterung das Konto bei jedem Neustart des Browsers vergisst, fügt
jede Anmeldung nach einem Neustart den Browser als **neues** Gerät zum Konto
hinzu.

### Deine Geräteliste

Die Seite **Geräte** der Erweiterung listet jedes Gerät in der Kontokette mit
Name und Plattform (Chromium-Browser, Firefox-Browser, Kommandozeile); die
CLI zeigt dieselbe Liste mit `passreach devices`. Namen und Status kommen aus
der signierten Kette; nur „zuletzt gesehen“ kommt vom Server (leer, wenn er
nicht erreichbar ist).

**Ein Gerät widerrufen** (Erweiterung: **Gerät widerrufen** auf der Karte des
Geräts; CLI: `passreach devices revoke <gerät>`) braucht das
Master-Passwort, keine PIN und keinen Passkey (ADR 0126). Es signiert ein
`device_revoke` in die Kontokette; der Server weist das Gerät danach ab, und
es verliert den Zugang bei seinem nächsten Sync. In dieser Version geht nur
**„es war sicher gesperrt“**: War das Gerät vielleicht entsperrt, müssen die
Schlüssel rotiert werden, und das kann der echte Client noch nicht; er
lehnt ab und ändert nichts. Ist ein Wiederherstellungscode eingerichtet und
wurde er je auf dem widerrufenen Gerät eingegeben, ersetze ihn (siehe
[Kapitel 8](08-security-guide.md#wenn-ein-gerät-verloren-geht)).

## Konflikte

Ein Konflikt entsteht, wenn zwei Geräte denselben Eintrag ändern, bevor eines
die Änderung des anderen gesehen hat. PassReach führt je Eintrag und je Feld
zusammen, nach diesen Regeln (aus
[`docs/08`](../../08-protokoll-praezisierung.md) §5):

- Ein Feld wurde nur auf einer Seite geändert: Die Änderung wird übernommen.
- Beide Seiten haben denselben Wert unterschiedlich geändert: Der Wert von der
  Server-Seite gewinnt, und **der andere Wert bleibt** in der Konfliktliste des
  Eintrags erhalten. Kein gleichzeitig geschriebener Wert geht verloren: Er
  landet im Eintrag, in seiner Konfliktliste oder (bei Passwörtern) in seinem
  Passwortverlauf.
- Tags und Adressen werden als Mengen zusammengeführt: Was auf beiden Seiten
  hinzukam, bleibt.
- Auf einer Seite gelöscht, auf der anderen geändert: Die Änderung gewinnt.

So zeigen sich Konflikte in der Alpha:

- `passreach ls` markiert einen Eintrag mit Konflikt mit `!`; `passreach get`
  gibt `Conflicts:   N (resolve in the app)` aus; `passreach status` (in der
  Shell) zeigt die Zahl der Konflikte; `sync` meldet `N new conflict(s)`.
- Die Tresor-Ansicht zeigt „Dieser Eintrag wurde auf zwei Geräten geändert.
  Beide Fassungen bleiben erhalten.“

Konflikte in der Oberfläche ansehen und auflösen ist geplant. Da die CLI nach
jeder Änderung synchronisiert, entstehen Konflikte in der Alpha vor allem,
wenn die Erweiterung nicht synchronisierte Änderungen hält, während ein
CLI-Gerät denselben Eintrag ändert.

## Offline

Der Entwurf lässt dich offline weiterarbeiten: deinen Tresor lesen, Einträge
ändern und die Änderungen senden lassen, sobald der Server wieder erreichbar
ist („offline — Änderungen werden nachgereicht“).

In der Alpha klappt das nur teilweise:

- **CLI**: Ohne Server scheitert jeder Befehl, auch `status`, mit
  `error: cannot load the stored account (is the server running?): Offline`.
- **Erweiterung**: Solange sie entsperrt bleibt, hält die Erweiterung ihre
  Einträge im Arbeitsspeicher, und Änderungen warten als „ausstehend“. Beim
  Sperren verwirft sie die entschlüsselten Einträge (vorher versucht sie,
  ausstehende Änderungen zu senden), und erneutes Entsperren braucht den
  Server. Ausstehende Änderungen, die nicht gesendet werden konnten, gehen
  verloren, wenn du ohne Server sperrst oder wenn der Browser schließt. Dieser
  Offline-Fall wurde im Alpha-Lauf nicht eigens getestet.

## Mehrere Server

Ein Konto ist an den Server gebunden, auf dem es angelegt wurde; dessen
Identität steht fest im Kit. Die Alpha kann ein Konto weder auf einen anderen
Server umziehen noch Ersatzserver nutzen. Beides ist geplant.
