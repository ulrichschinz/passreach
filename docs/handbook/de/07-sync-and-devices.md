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

- **Beim Entsperren** öffnet sich die auf dem Gerät gespeicherte Kopie; ist der
  Server erreichbar, kommt Neues dazu.
- **Die CLI sendet** jede Änderung direkt nach `add`, `edit` oder `rm`, und
  `sync` holt und sendet auf Wunsch.
- **Die Erweiterung sendet** jede Änderung direkt nach dem Speichern.
  **Jetzt synchronisieren** oder `> sync` sendet und holt sofort. Ist der
  Server nicht erreichbar, versucht sie es nach 1 s erneut und wartet dann
  jedes Mal länger (bis 60 s). Solange sie entsperrt ist, **folgt sie dem
  Server live**: Ändert ein anderes Gerät den Tresor, schickt der Server einen
  kurzen Hinweis, und die Erweiterung holt und prüft die Änderung binnen etwa
  einer Sekunde; offene Tresoransichten aktualisieren sich von selbst.
- **`passreach sync --watch`** tut dasselbe im Terminal, bis du Strg-C drückst
  (siehe [Kapitel 5](05-cli.md#sync)).
- Eine Änderung liegt auf dem Gerät (signiert und verschlüsselt, so wie sie
  gesendet wird), bevor sie als gespeichert gilt. Was beim Ende eines
  Prozesses noch nicht gesendet ist, geht bei der nächsten Synchronisation
  hinaus (ADR 0680).

Die CLI behält die abgerufenen Tresordaten auf dem Gerät, verschlüsselt so,
wie der Server sie schickt (in `client.sqlite3` in ihrem Datenverzeichnis).
Beim nächsten Entsperren liest sie diese Kopie und holt nur Neues; ist die
Kopie beschädigt, verwirft sie sie und holt den Tresor neu. Nicht gesendete
Änderungen liegen in derselben Datei und kommen beim Entsperren zurück; eine
gespeicherte Änderung, die sich mit dem Tresorschlüssel nicht öffnen lässt,
lässt das Entsperren scheitern, statt still zu verschwinden. Hat sich der
Tresor auf dem Server vor dem Neustart so geändert, dass die gespeicherte
Änderung nicht mehr darauf aufbaut, bleibt sie als neuer Eintrag erhalten und
überschreibt die neuere Fassung nie. Laden und Entsperren klappen auch ohne
Server (siehe Offline unten). Die Erweiterung nutzt denselben Code über ihre
Browser-Datenbank.

## Ein zweites Gerät hinzufügen

Ein neues Gerät kommt entweder per **Pairing** von einem schon angemeldeten
Gerät aus dazu oder mit dem **Kit-Link** aus deinem Notfallkit und deinem
Master-Passwort. Pairing gibt es in der CLI (`passreach pair start` /
`passreach pair join`) und in der Erweiterung. Ein QR-Code für den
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
**Sicherheitsnummer** (sechs englische Wörter, in jeder Sprache dieselben). Vergleiche sie. Antworte auf dem neuen
Gerät mit `y`, dann auf dem vorhandenen mit `y` und dem Master-Passwort. Erst
nach **beiden** Bestätigungen übergibt das vorhandene Gerät die
Kontoschlüssel, versiegelt für das neue Gerät; ein „Nein“ auf einer Seite
bricht ab, und nichts wird übergeben.

Das neue Gerät prüft die Kontokette ab dem Genesis-Hash im Link, wartet, bis
es sich darin findet, und holt die Tresore. Später entsperrt es mit dem
Master-Passwort wie jedes Gerät.

### Pairing mit der Erweiterung

- **Browser schon angemeldet, neues Gerät woanders:** Tresor → **Geräte** →
  **Gerät hinzufügen** (oder `> gerät hinzufügen` im Popup). Bring den gezeigten Link
  zum neuen Gerät, vergleiche die Sicherheitsnummer und bestätige mit deinem
  Master-Passwort.
- **Neuer Browser:** Wähle auf der Einrichtungsseite **Mit Code koppeln**, füge den
  Link vom angemeldeten Gerät ein, klicke auf **Koppeln**, erlaube den Zugriff
  auf den Server, wenn der Browser fragt, und vergleiche die Sicherheitsnummer.

Automatische Tests prüfen das Pairing in der CLI, das Beitreten mit der
Erweiterung in Chromium und Firefox und, in Chromium, das Hinzufügen eines
Geräts aus der Erweiterung. Klappt das Pairing nicht, nimm den Kit-Link.

### Ein zweites CLI-Gerät

Auf dem zweiten Gerät (oder in einem zweiten Datenverzeichnis auf demselben
Rechner):

```sh
passreach --data-dir ~/passreach-test/cli-2 login --device-name second-test
```

Füge bei `Kit link:` den Kit-Link ein (die Eingabe ist verdeckt), dann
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
Master-Passwort an ([Kapitel 6](06-extension.md#anmelden)). Der
Browser bleibt über Neustarts hinweg angemeldet und behält seinen Platz in der
Geräteliste. Entfernst du die Erweiterung und meldest dich neu an, kommt sie
als **neues** Gerät dazu; widerrufe dann den alten Eintrag.

### Deine Geräteliste

Die Seite **Geräte** der Erweiterung listet jedes Gerät in der Kontokette mit
Name und Plattform (Chromium-Browser, Firefox-Browser, Kommandozeile); die
CLI zeigt dieselbe Liste mit `passreach devices`. Namen und Status kommen aus
der signierten Kette; nur „zuletzt gesehen“ kommt vom Server (leer, wenn er
nicht erreichbar ist).

**Ein Gerät umbenennen** (Erweiterung: **Gerät umbenennen** auf der Karte
dieses Geräts; CLI: `passreach devices rename <name>`) ändert den Namen auf
jedem Gerät nach dessen nächstem Sync. Ein Gerät kann nur sich selbst
umbenennen, niemand kann also ein anderes deiner Geräte umetikettieren.
Aktualisiere PassReach auf allen deinen Geräten, bevor du eines umbenennst:
Eine ältere Version kennt den neuen Ketteneintrag nicht und verweigert den
Sync.

**Ein Gerät widerrufen** (Erweiterung: **Gerät widerrufen** auf der Karte des
Geräts; CLI: `passreach devices revoke <gerät>`) braucht das
Master-Passwort, keine PIN und keinen Passkey (ADR 0126). Es signiert ein
`device_revoke` in die Kontokette; der Server weist das Gerät danach ab.
War das Gerät **sicher gesperrt**, ist das alles: Die Schlüssel bleiben
dieselben, und wer sie schon von dem Gerät hat, kann weiter lesen, was er
kopiert hat. War es **vielleicht entsperrt**, werden zusätzlich
die Kontoschlüssel rotiert (siehe unten), damit das Gerät nichts mehr lesen
kann, was ab jetzt geschrieben wird; danach siehst du die Logins, deren
Passwörter es lesen konnte, um sie auf ihren Seiten zu ändern. Eine Schlüsselrotation macht auch einen
vorhandenen Wiederherstellungs-Code wertlos: Leg einen neuen an (siehe
[Kapitel 8](08-security-guide.md#wenn-ein-gerät-verloren-geht)).

Vor dem Bestätigen siehst du jedes Gerät, das bleibt, mit dem Tag, an dem es
hinzukam, und dem Gerät, das es hinzugefügt hat, und kannst weitere entfernen.
Geräte, die das widerrufene hinzugefügt hat, direkt oder über andere, haben von
Anfang an keinen Haken. Das gilt auch für eine Anmeldung mit dem Notfallkit
oder Wiederherstellungscode, die nach ihm kam: Das widerrufene Gerät könnte sie
selbst gemacht haben. Setz den Haken, wenn du es warst. Kommt ein Gerät hinzu,
während du die Liste ansiehst, wird nichts geändert und du siehst die neue
Liste. Geräte, die du von dem Gerät in deiner Hand aus gekoppelt hast, behalten
ihren Haken. Bricht die Verbindung unterwegs ab, öffne den Dialog noch einmal:
Er zeigt, wer noch übrig ist. Du kannst ein Gerät auch entfernen, solange eine
Schlüsselrotation offen ist, selbst das, das sie begonnen hat: Eine neue
Rotation tritt an ihre Stelle.

Schreibt ein Gerät Daten, die kein Gerät lesen kann, wird der Eintrag mit dem
Namen dieses Geräts als **Beschädigt** markiert, und seine letzte lesbare Fassung
bleibt. Die Daten deines Kontos selbst, etwa seine Einstellungen, werden von
selbst repariert; das Sicherheitsprotokoll zeigt es an und nennt das Gerät. Die
Tresorschlüssel kann kein Gerät durch das ändern, was es schreibt. Traust
du ihm nicht mehr, widerrufe es. Lässt ein Gerät bei einer Schlüsselrotation alte
Schlüssel weg, behalten deine anderen Geräte ihre und nennen es, aber ein danach
hinzugefügtes Gerät kann manche Einträge vielleicht weder lesen noch ändern oder
löschen. Rotiere die Schlüssel dann noch einmal auf einem älteren Gerät; danach
öffnen sie sich. Meldet eine Synchronisation, dass Änderungen nur
auf diesem Gerät sind, dann stimmt das: Exportiere dort den Tresor, bevor du
etwas entfernst.

### Schlüsselrotation

Eine Schlüsselrotation ersetzt die Kontoschlüssel: nach einem verlorenen
oder gestohlenen Gerät, das vielleicht entsperrt war (sie beginnt mit dem
Widerruf), oder wann immer du willst (Erweiterung: **Einstellungen →
Sicherheit → Schlüsselrotation → Schlüssel rotieren**; CLI:
`passreach rotate`). Sie zeigt wie oben die Geräte, die bleiben, braucht das
Master-Passwort und dann:

1. schreibt neue Kontoschlüssel, einen neuen Account Secret Key und die
   Liste der verbleibenden Geräte in die Kontokette, in einem Schritt auf
   dem Server;
2. verschlüsselt auf diesem Gerät jeden Eintrag unter den neuen Schlüsseln
   neu;
3. zeigt das **neue Notfallkit**. Drucke oder speichere es. Das alte Kit
   öffnet dein Konto nicht mehr, aber Sicherungen des Servers aus der Zeit vor
   der Rotation öffnen sich nur damit: Vernichte es, sobald eine neue Sicherung
   außerhalb des Servers liegt
   ([Kapitel 12](12-live-phase.md#8-wenn-ein-gerät-verloren-geht)). Auch ein
   Wiederherstellungscode wird ungültig.
4. Sobald du bestätigst, dass das neue Kit gedruckt oder gespeichert ist
   (**Neues Kit gedruckt oder gespeichert**; CLI: die Frage beantworten oder
   später `passreach rotate confirm-kit`), ist die Rotation abgeschlossen.
   Bis dahin erinnert die Erweiterung auf jeder Tresorseite daran, und
   `passreach status` sowie `passreach rotate status` melden sie als offen.
   Entfernst du inzwischen ein Gerät ohne neue Schlüssel, bleibt die Erinnerung und
   bittet dich, die Schlüssel noch einmal zu rotieren, denn das entfernte Gerät hat
   die neuen.

Deine verbleibenden Geräte erhalten die neuen Schlüssel bei ihrem nächsten
Sync, geprüft gegen die signierte Kette, und arbeiten ohne neues Koppeln
weiter. Ein Gerät, das gesperrt oder ausgeschaltet war, übernimmt sie beim
nächsten Entsperren. Hast du außerdem **das Master-Passwort geändert**,
während ein Gerät geschlossen war, entsperre dieses Gerät einmal mit dem
letzten Passwort, das es kannte; ab dem nächsten Sync gilt dort das neue. Das
widerrufene Gerät weist der Server ab der Rotation ab.

Ist das Gerät, das die Rotation begonnen hat, verloren oder meldet es sich nicht
mehr, bevor sie fertig war, wartet nichts auf es: Deine anderen Geräte lesen und
schreiben weiter, und du kannst neue hinzufügen. Schließe die Rotation auf einem
anderen Gerät ab, indem du dort das neue Kit druckst und bestätigst (`passreach
kit`, dann `passreach rotate confirm-kit`), oder entferne das verlorene Gerät
sofort mit neuen Schlüsseln.

Meldet ein Gerät `GrantRejected` („Die Schlüssel deines Kontos wurden gewechselt,
und dieses Gerät hat die neuen nicht bekommen“), hat ein anderes Gerät die
Schlüssel rotiert und dieses ausgelassen, durch einen Fehler oder mit Absicht. Was
darauf ist, bleibt lesbar. Exportiere dort den Tresor, melde dich dann mit dem
neuesten Notfallkit neu an und importiere die Datei. Hat niemand ein solches Kit,
bestimmt jemand anderes über das Konto: Lege ein neues an, importiere die Datei
dort und ändere die Passwörter, auf die es ankommt.

### Ein entferntes Gerät

Ein Gerät, das du entfernt hast, schließt den Tresor, sobald es das erfährt, wenn
die anderen Geräte alles haben, was darauf ist. War es nicht auf demselben Stand,
kann es nicht ausschließen, dass etwas verloren ginge, und bleibt mit dem
Master-Passwort dieses Geräts lesbar. Es sagt **Dieses Gerät wurde aus deinem Konto
entfernt**, sendet und empfängt nichts mehr und kann seinen Tresor exportieren.
Brauchst du davon nichts, lösche dort die Daten von PassReach.

Verlass dich bei einem gestohlenen Gerät deshalb nicht darauf, dass es schließt:
Ändere die Schlüssel und die Passwörter, die es lesen konnte.

### Das Master-Passwort wurde auf einem anderen Gerät geändert

Ein entsperrtes Gerät zeigt, **auf welchem Gerät und wann** das Master-Passwort
geändert wurde, bis hier jemand das neue eingegeben hat. So lange öffnet auch das
bisherige diesen Tresor, auch nach einem Neustart und ohne Server: zum Lesen und
Exportieren, um das Master-Passwort neu zu setzen und um das genannte Gerät zu
entfernen. Alles andere verlangt das neue, auch das Hinzufügen eines Geräts:
PassReach fragt dann nach dem neueren Passwort. Denselben Hinweis gibt es, wenn ein
anderes Gerät die **Schlüssel erneuert** hat, denn es kann dabei ein anderes
Master-Passwort gesetzt haben.

- **Das warst du:** Sperre das Gerät und entsperre es mit dem neuen Passwort. Hast du
  es geändert, weil jemand das alte kennt, tu das bald auf jedem Gerät: Ein Gerät nimmt
  das alte an, bis dort einmal das neue eingegeben wurde. Die Dateien eines Browsers
  öffnen sich auch danach noch mit dem alten, siehe
  [unten](#jemand-kennt-das-alte-master-passwort).
- **Das warst du nicht:** Setze das Master-Passwort hier neu (**Einstellungen →
  Sicherheit → Master-Passwort ändern** oder `passreach change-password`) und gib
  dein bisheriges als aktuelles ein. Entferne danach das genannte Gerät mit neuen
  Schlüsseln, denn es war entsperrt. Du kannst es auch sofort entfernen: Dafür genügt
  dein bisheriges Passwort, und danach ist es wieder das Master-Passwort.

### Jemand kennt das alte Master-Passwort

Das Master-Passwort zu ändern schützt allein nicht vor jemandem, der das alte kennt
**und** die Dateien eines deiner Geräte oder eine Kopie davon hat.

- **Eine Kopie von vor der Änderung** öffnet sich für immer mit dem alten Passwort,
  mit allem, was darauf war.
- **Ein Browser behält alte Daten in seinen Dateien.** Wer später an das Browserprofil
  kommt, etwa mit einem gestohlenen Rechner oder dessen Sicherung, kann den Tresor
  darin weiterhin mit dem alten Passwort öffnen. Neue Schlüssel ändern daran nichts.

Geh deshalb so vor:

1. Ändere das Master-Passwort und beantworte die Frage, ob jemand anders das alte
   kennen könnte, mit **Ja**. Dann werden direkt die Schlüssel erneuert: Was du ab
   jetzt änderst, bleibt einer früheren Kopie dieses Geräts verborgen. Bewahre das
   neue Notfallkit auf.
2. Gib das neue Master-Passwort bald auf jedem anderen Gerät ein.
3. Verschlüssele die Festplatten deiner Rechner und deine Sicherungen davon.
4. **Könnte jemand den Rechner oder eine Kopie seiner Dateien gehabt haben:** Ändere
   auch die Passwörter in deinem Tresor, die wichtigen zuerst. Entferne dann diesen
   Browser von einem anderen Gerät aus, mit neuen Schlüsseln (**Geräte → Gerät
   widerrufen**, Antwort „Ich weiß es nicht“). Richte PassReach dort in einem neuen
   Browserprofil neu ein und lösche das alte Profil. Hast du kein anderes Gerät, melde
   dich zuerst im neuen Browserprofil mit dem neuen Notfallkit an und entferne das alte
   von dort aus.

Wurde die Erneuerung der Schlüssel unterbrochen, erinnert PassReach daran, bis sie
erledigt ist.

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

Dieselben Regeln gelten für ein Bearbeiten-Formular, das offen war, während
eine Änderung von einem anderen Gerät oder Fenster ankam: Was du nicht
angefasst hast, behält den neueren Wert, und wo beide dasselbe geändert haben,
bleibt dein Wert als Konflikt erhalten. Hast du einen Wert geleert, ist der
andere Wert des Konflikts „leer“. Hast du ein Feld oder eine Adresse entfernt,
die anderswo geändert wurden, bleiben sie im Eintrag; beim Speichern steht dann
ein Hinweis darauf.

So zeigen sich Konflikte:

- `passreach ls` markiert einen Eintrag mit Konflikt mit `!`; `passreach get`
  gibt `Conflicts:   N (see: passreach conflicts)` aus; `passreach status` (in
  der Shell) zeigt die Zahl der Einträge mit Konflikt; `sync` meldet
  `N new conflict(s)`.
- Die Tresor-Ansicht nennt die Einträge mit Konflikt über der Liste. Ein
  geöffneter Eintrag zeigt jeden Konflikt mit beiden Werten: **Jetzigen Wert
  behalten** oder **Anderen Wert nehmen** löst ihn.
- `passreach conflicts` zeigt beide Werte, `passreach conflicts resolve` wählt
  (Kapitel 5).
- Bei einem Eintrag mit „erneut fragen“ verlangen das Zeigen eines verborgenen
  Konfliktwerts und die Auswahl das Master-Passwort.

Konflikte entstehen, wenn zwei Geräte denselben Eintrag ändern, während eines
davon offline oder gesperrt ist.

## Offline

Du kannst offline weiterarbeiten: deinen Tresor lesen, Einträge ändern und die
Änderungen senden lassen, sobald der Server wieder erreichbar
ist („offline — Änderungen werden nachgereicht“).

Das klappt in CLI und Erweiterung (ADR 0680):

- Ist der Server nicht erreichbar, lädt der Client das Konto aus der
  gespeicherten Kette (erneut geprüft ab dem Genesis-Hash aus deinem Kit;
  eine beschädigte Kopie wird abgelehnt), zeigt es **gesperrt** und
  **offline** und entsperrt mit dem Master-Passwort aus den gespeicherten
  Commit-Seiten und ungesendeten Änderungen. Einträge sind lesbar und
  änderbar; Änderungen gehen in den gespeicherten Postausgang und werden
  bei der nächsten Synchronisation mit erreichbarem Server gesendet.
- `status` (CLI) zeigt `Connection: offline`; `sync` scheitert mit
  `Offline` und ändert nichts.
- **Ein angehaltener Server gilt auch als offline**, selbst wenn `tailscale serve`
  noch an seiner Stelle antwortet.
- **Eine Antwort, die nicht echt ist, ändert auf dem Gerät nichts.** Es öffnet
  seine eigene Kopie, zeigt, was nicht stimmt, und übernimmt nichts.
- Nach dem Zurückspielen einer Server-Sicherung warten neue Änderungen auf dem
  Gerät, bis sich alle Geräte des Kontos verbunden haben und du bestätigst, dass keines
  fehlt
  ([Kapitel 3](03-server.md#was-ein-zurückspielen-für-die-clients-bedeutet)).

## Mehrere Server

Ein Konto ist an den Server gebunden, auf dem es angelegt wurde; dessen
Identität steht fest im Kit. Die Alpha kann ein Konto weder auf einen anderen
Server umziehen noch Ersatzserver nutzen. Beides ist geplant.
