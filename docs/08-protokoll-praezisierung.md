# 08 — Protokoll-Präzisierung (verbindliche Festlegungen für die Umsetzung)

Dieses Dokument schließt alle Stellen, die in `03` und `04` noch offen oder mehrdeutig waren. **Bei Widerspruch gilt dieses Dokument.** Es ist die Vorlage für `spec/protocol.md` und `spec/api.md` (Arbeitspaket F-02); dort kommen nur noch CDDL und Testvektoren hinzu.

Änderung gegenüber dem ersten Entwurf: Das Tresor-Log aus Einzel-Records mit je eigener Signatur ist durch eine **lineare Commit-Kette** ersetzt (§4). Gründe:
- Eine ML-DSA-87-Signatur ist rund 4,7 kB groß. Bei 10 000 Items wären das fast 50 MB Signaturen pro Gerät.
- Mit einer Hash-Kette signierter Commits werden Rollback, Fork, Weglassen und Einschleusen mit *einer* Prüfung erkannt.
- Der Server muss keine Mehrfach-Köpfe verwalten; Zusammenführen passiert nur im Client.

---

## 1. Allgemeine Regeln

| Thema | Festlegung |
|---|---|
| Kodierung | Deterministisches CBOR (RFC 8949 §4.2.1): kürzeste Ganzzahlform, Map-Schlüssel sind kleine Ganzzahlen in aufsteigender Reihenfolge (Ausnahme: ausdrücklich benannte Maps mit 16-Byte-IDs als Schlüssel, bytewise sortiert), keine Floats, keine unbestimmten Längen, keine Tags außer 24 (eingebettetes CBOR) |
| Äußere Strukturen | Alles, was signiert oder als AAD benutzt wird, hat ein **geschlossenes** Schema: unbekannte Schlüssel → Ablehnung |
| Innere Item-Inhalte | **Offenes** Schema: unbekannte Schlüssel und unbekannte Feldtypen werden unverändert erhalten und beim Speichern wieder geschrieben. Ein älterer Client darf Daten eines neueren nie verlieren (Tests in C-04) |
| IDs | 16 Byte Zufall (kein UUID-Zeitanteil): `account_id`, `device_id`, `vault_id`, `item_id`, `blob_id`, `invite_id`; `pairing_id` wird aus dem Pairing-Geheimnis abgeleitet (§7.1) |
| Hash | `H(x)` = SHA-512, auf 32 Byte gekürzt, wo „Hash“ in Strukturen steht |
| Labels | ASCII `passreach/v1/<zweck>`; vollständige Liste in §9 |
| Suite | `suite_id = 1` (PR1) ab Release 1.0. **Bis zum Abschluss des externen Audits gilt `suite_id = 0` (PR1-Entwurf).** Für jeden Wechsel der Entwurfsformate liefert derselbe Release ein Migrationswerkzeug (Entschlüsseln mit alt, neu anlegen mit neu, lokal auf dem Client); erst mit 1.0 entfallen die Entwurfs-Decryptoren. Jede äußere Struktur beginnt mit `[suite_id, struct_type]` |
| Zeit | `u64` Sekunden seit 1970 UTC, nur informativ. Keine Sicherheitsentscheidung hängt an Uhren, außer Sitzungs- und Einladungsablauf auf dem Server |
| Größenlimits | Item-Klartext ≤ 256 KiB · Commit ≤ 500 Records und ≤ 8 MiB · Anhang ≤ 100 MiB · Request-Body ≤ 9 MiB (Blob-Chunks 4 MiB) · Kontokette ≤ 10 000 Einträge |
| Mehrere Konten | v1-Clients verwalten genau ein Konto. Alle lokalen Speicher sind trotzdem nach `account_id` geschlüsselt abgelegt, damit Mehrkonten später ohne Migration möglich sind |

## 2. Krypto-Bausteine (API von `pr-crypto`)

```
aead_seal(key32, aad, plaintext) -> { commit: 32B, nonce: 24B, ct }
    k_enc    = HKDF-SHA-512(key32, info="passreach/v1/aead/enc", 32)
    commit   = HKDF-SHA-512(key32, info="passreach/v1/aead/commit", 32)   # Key-Commitment
    ct       = XChaCha20-Poly1305(k_enc, nonce, plaintext, aad' = H(aad) ‖ commit)
aead_open: prüft commit in konstanter Zeit VOR dem Entschlüsseln; jeder Fehler -> Error::Decrypt (ein Fehlertyp)

seal_to(recipient_kem_pub, info, plaintext) -> { kem_ct, sealed }        # Schlüssel an Gerät/Person
    Variante A (bevorzugt): HPKE Base, KEM MLKEM1024-P384, KDF HKDF-SHA-512, AEAD ChaCha20-Poly1305
    Variante B (Rückfall):  (ss, kem_ct) = HybridKEM.Encap(pub);  k = HKDF-SHA-512(ss, info, 32);  sealed = aead_seal(k, info, plaintext)
    HybridKEM = ML-KEM-1024 ‖ ECDH-P-384, Kombinierer nach draft-irtf-cfrg-hybrid-kems (Stand wird in Spike K-03 festgeschrieben)
    Entscheidungsregel K-03: Variante A nur, wenn die `hpke`-Crate die KEM mit Draft-Testvektoren besteht und für wasm32 baut; sonst B.

sign(sig_priv, label, msg) -> sig          # Composite ML-DSA-87 + ECDSA-P-384, Nachricht = label ‖ 0x00 ‖ msg
verify(sig_pub, label, msg, sig)           # beide Teilsignaturen müssen gelten
```
Schlüsselformate: private Schlüssel als Seeds (ML-KEM 64 B, ML-DSA 32 B, P-384 48 B). Öffentliche Schlüssel werden mit `key_id = H(pub)[0..16]` referenziert.

Padding für Item-Klartext: `len ≤ 512 → 512`, sonst nächste Zweierpotenz bis 16 KiB, darüber Vielfache von 16 KiB. Die Stufen gelten für die Gesamtlänge einschließlich eines 4-Byte-Längenpräfixes (big-endian); Füllbytes 0x00, beim Öffnen geprüft.

## 3. Konto

### 3.1 Passwort-Umschlag
Wie `03` §3.2. Festlegungen:
- Passwort-Normalisierung: NFKC, keine Trimmung, UTF-8.
- **Ein fester Parametersatz für alle Konten und Geräte**, bestimmt im Vorab-Test F-03d (Erwartung: m = 128 MiB, t = 3, p = 1). p = 1, weil Extension-Worker keine Threads haben. Feste Untergrenze im Client: m ≥ 64 MiB, t ≥ 3.
- Der Hash des Umschlags steht in der Kontokette (`pw_envelope_hash`). Ein Client benutzt einen Umschlag nur, wenn sein Hash dem **letzten solchen Ketteneintrag** entspricht. Parameteränderungen (auch nach unten, etwa für ein schwächeres Gerät) sind damit möglich, aber nur durch ein entsperrtes Gerät des Kontos. Einen lokal gemerkten „höchsten Wert“ gibt es nicht.
- Beim Notfallkit-Login prüft das Gerät zuerst die Kette ab dem Genesis-Hash aus dem Kit, dann den Umschlag, und rechnet erst danach Argon2id.

### 3.2 Schlüssel-Umschlag
Neben dem Passwort-Umschlag speichert der Server den **Schlüssel-Umschlag**: `aead_seal(HKDF(URK, "passreach/v1/identity"), aad = [account_id, epoch], {IK_sig_priv, IK_kem_priv})`. Sein Hash steht ebenfalls in der Kette. Damit kann ein Gerät, das nur Notfallkit und Passwort hat, den Identitätsschlüssel erlangen, ohne vorher einen Tresor laden zu müssen.

### 3.3 Kontokette
Eintrag = `[suite, "chain", account_id, seq, prev_hash, type, payload, time, signer]` + Signatur(en).
- `seq = 0` ist `genesis`: enthält `IK_sig_pub`, `IK_kem_pub`, das erste Gerät; signiert mit `IK_sig` **und** dem `DK_sig` des ersten Geräts.
- **Alle weiteren Einträge signiert ein Geräteschlüssel `DK_sig`**, der in der Kette steht und an dieser Stelle nicht widerrufen ist (`signer = device_id`). Ein widerrufenes Gerät kann die Kette damit nicht fortschreiben, auch nicht mit Hilfe des Servers.
- Ausnahmen mit `IK_sig`-Signatur: `device_add_recovery` (Notfallkit-Login eines Geräts, das noch nicht in der Kette steht; `signer = identity`) und `identity_rotate` (zusätzlich zur Gerätesignatur: alter **und** neuer `IK_sig`).
- `device_revoke.payload = { device_id, vault_heads: { vault_id: [counter, commit_hash] } }`. Der Server nimmt den Eintrag nur an, wenn `vault_heads` exakt den aktuellen Köpfen entspricht (sonst Fehler `HeadsStale`; Client aktualisiert und versucht erneut). Commits des widerrufenen Geräts sind nur gültig, wenn sie in der Kette bis zu genau diesem Kopf liegen.
- Der Server prüft Signatur, `seq`, `prev_hash` und die Signier-Regeln. Clients prüfen die ganze Kette ab Genesis beim ersten Mal, danach nur neue Einträge, und merken sich `(seq, hash)` des Kopfes.
- **Grenze, ehrlich benannt:** Ein widerrufenes Gerät kennt weiterhin URK und `IK_sig`. Zusammen mit einem bösartigen Server könnte es `device_add_recovery` fälschen oder neue Daten lesen. Das schließt erst die Schlüsselrotation (§4.8), die `IK`, URK, ASK und Vault Keys ersetzt. Der Widerruf-Assistent rotiert deshalb standardmäßig; „nur widerrufen“ ist die Ausnahme für Geräte, die sicher gesperrt waren.

## 4. Tresor als Commit-Kette

### 4.1 Strukturen
```
Record  = [suite, "record", vault_id, item_id, revision:u64, base_revision:u64|null, kind: 0=item|1=tombstone,
           epoch:u32, wrapped_item_key, sealed_body]            # Server sieht nur das
   RecordHeader     = [suite,"record",vault_id,item_id,revision,kind,epoch]
   wrapped_item_key = aead_seal(VK[epoch], aad=RecordHeader, item_key)
   sealed_body      = aead_seal(item_key,  aad=RecordHeader, pad(ItemBody))

Commit  = [1, "commit", vault_id, counter:u64, parent_hash, epoch:u32,
           author_account_id, author_device_id, author_chain_seq,
           ops: [ [item_id, revision, H(Record)] … ],            # geänderte/neue/gelöschte Items
           purged: [ item_id … ],                                # endgültig entfernte Tombstones
           state_root, time ]  + Signatur(DK_sig des Autors, label "passreach/v1/commit")
   state_root = H( CBOR-Array aller [item_id, revision, H(Record)] des Tresors nach diesem Commit, sortiert nach item_id )
```
- `counter = 0` ist der Gründungs-Commit (`parent_hash` = 32 Nullbytes).
- `revision` eines Items steigt mit jedem Commit, der es ändert, um mindestens 1; `base_revision` nennt die Revision, auf der die Änderung beruht.
- Tombstone: Record mit `kind = 1` und leerem Body. Er bleibt im Zustand, bis ein Client ihn per `purged` entfernt: frühestens 180 Tage nach dem Commit, der ihn erzeugt hat (Zeit des Commits). Trifft später eine Offline-Änderung auf ein bereinigtes Item, wird es als neues Item mit gleicher `item_id` und nächster Revision wieder angelegt (Ändern gewinnt).

### 4.2 Schreiben (Client)
1. Lokale Änderung → neuer Record lokal + Eintrag in der Outbox. Sofort sichtbar.
2. Sync: `pull` bis zum Server-Kopf. Wenn fremde Commits dieselben Items betreffen wie die Outbox: Drei-Wege-Merge je Item (§5) gegen die lokal aufbewahrte Basis-Revision.
3. Client baut **einen** Commit auf dem Kopf (bei > 500 Records mehrere nacheinander), lädt Records + Commit hoch.
4. Server nimmt nur an, wenn `parent_hash == aktueller Kopf` und `counter == Kopf + 1` (Compare-and-Swap). Sonst `409 HeadMoved` → zurück zu 2. Maximal 5 Versuche mit Jitter, dann Anzeige „später erneut“.

### 4.3 Prüfen (Client, bei jedem Pull)
Für jeden neuen Commit in Reihenfolge:
1. `parent_hash` und `counter` schließen lückenlos an den lokal bekannten Kopf an.
2. Signatur gültig; Autor-Gerät steht in der (bereits geprüften) Kontokette des Autors; Autor ist laut Mitglieder-Log schreibberechtigt (bei persönlichen Tresoren: gleiches Konto).
3. Die lokal geprüfte Kontokette des Autors reicht mindestens bis `author_chain_seq` (sonst zuerst Kette nachladen). Das Gerät ist an dieser Stelle nicht widerrufen; nach einem Widerruf gelten seine Commits nur bis zum dort festgehaltenen `[counter, commit_hash]`.
4. Jeder gelieferte Record passt zu `H(Record)` in `ops`.
5. Nach Anwenden stimmt der lokal berechnete `state_root`.

**Autorenfehler sind keine Serverfehler:** Lässt sich ein Record eines gültig signierten Commits nicht öffnen oder ist sein Inhalt kein gültiger `ItemBody`, wird nur dieses Item als „beschädigt (von Gerät X)“ markiert; die vorige Revision bleibt lokal nutzbar und kann als neue Revision zurückgeschrieben werden. Die Kette läuft weiter.

Fehler in 1–5 → der Tresor geht in den Zustand **„Server nicht vertrauenswürdig“**: keine weiteren Daten übernehmen, lokaler Stand bleibt nutzbar, deutliche Anzeige mit Fehlercode.

**Neues Gerät:** lädt Kopf-Commit + alle aktuellen Records (Snapshot, seitenweise zu je 500 Records), prüft Signatur und `state_root`. Die Kette davor braucht es nicht. Den erwarteten Mindestzähler bekommt es beim Pairing (`03` §7.3); beim Notfallkit-Login gilt Vertrauen beim ersten Mal mit sichtbarem Hinweis.

### 4.4 Server-Pflichten
- Prüft bei Annahme: Signatur, Gerät gültig, Berechtigung, CAS, Record-Hashes, `state_root` (er kennt alle Hashes), Limits, Kontingent.
- Vergibt nichts selbst: keine Sequenznummern, keine Zeitstempel im signierten Teil.
- **Aufräumen:** Records, die von einem neueren Record desselben Items abgelöst sind, hält der Server 90 Tage vor (für Clients, die eine Basis nachladen müssen), danach löscht er sie. Commits (ohne Records) bleiben 400 Tage. Ein Client, dessen bekannter Kopf älter ist als das Aufbewahrte, bekommt `410 SnapshotRequired` und lädt den Snapshot; seine Outbox-Änderungen werden als neue Revisionen auf den aktuellen Stand gesetzt (Merge ohne Basis: feldweise „beide behalten“).

### 4.5 Item-Historie
Der Client behält lokal die letzten 10 Revisionen je Item (konfigurierbar) für „Verlauf“ und „Wiederherstellen“. Der Server garantiert nur 90 Tage. Die Passwort-Historie liegt unabhängig davon im Item selbst.

### 4.6 Tresor-Arten
| Art | Inhalt | Schlüssel |
|---|---|---|
| **Kontotresor** (genau einer, unsichtbar) | gepinnte Kontakte, Schlüssel der eigenen Tresore (`VK` je Tresor und Epoche), kontoweite Einstellungen, Matching-Bestätigungen | `VK_account` = HKDF(URK, "passreach/v1/account-vault") |
| **Persönlicher Tresor** (einer in v1, „Privat“) | Items | zufälliger `VK`, abgelegt im Kontotresor |
| **Geteilter Tresor** (Phase 4) | Items | `VK_shared` je Epoche, per `seal_to` an Mitglieder, zusätzlich im Kontotresor jedes Mitglieds |

Gerätespezifische Einstellungen (Timeout, Theme) liegen nur lokal und werden nicht synchronisiert.

### 4.7 Server im Rückstand (Wiederherstellung aus Sicherung, Umschaltung auf Standby)
Clients bewahren ihre geprüften Commits (ohne alte Records) und Ketteneinträge 400 Tage lokal auf.
- Liefert der Server einen Kopf, der ein **Vorfahr** des lokal bekannten Kopfes ist (kleinerer Zähler, Hash stimmt mit dem lokal gespeicherten Commit dieses Zählers überein), ist das kein Angriff, sondern der Zustand **„Server im Rückstand“**. Der Client lädt die fehlenden Commits mit ihren aktuellen Records und die fehlenden Ketteneinträge in Originalform wieder hoch. Der Server nimmt sie an, weil sie gültig signiert sind und lückenlos anschließen. Fehlen dem Client ältere Records, die ein anderes Gerät noch hat, wartet der Tresor im Zustand „wird wiederhergestellt“, bis ein Gerät sie liefert.
- Ist der Server-Kopf **kein** Vorfahr (anderer Hash bei gleichem Zähler), bleibt es bei „Server nicht vertrauenswürdig“.
- **Bewusstes Neu-Ankern:** In der Diagnose gibt es „Server-Stand übernehmen“. Es verlangt das Master-Passwort, zeigt, wie viele lokale Änderungen dabei verloren gingen (sie werden vorher als verschlüsselter Export gesichert), und schreibt ein Audit-Ereignis. Nie automatisch.
- `passreach-admin restore` und `standby promote` weisen darauf hin, dass Clients fehlende Änderungen nachreichen.

### 4.8 Schlüsselrotation (wiederaufnehmbarer Ablauf, kein Einzel-Request)
1. Ketteneintrag `rotation_begin` (neue Epoche, Liste der verbleibenden Geräte).
2. `PUT /v1/account/rekey` atomar: neuer Passwort-Umschlag (neuer URK, optional neuer ASK), neuer Schlüssel-Umschlag (neue `IK`), `identity_rotate`, je verbleibendem Gerät ein `seal_to`-Grant mit `(URK_neu, ASK_neu)` an dessen `DK_kem`.
3. Je Tresor: neuer `VK[epoch+1]` im Kontotresor; alle Items werden mit neuen Item-Schlüsseln als nächste Revision neu verschlüsselt, in Commits zu höchstens 500 Records. Während des Ablaufs dürfen Records beider Epochen im Zustand stehen; Clients halten die Schlüssel beider Epochen.
4. Ketteneintrag `rotation_end`; danach werden alte Epochenschlüssel gelöscht.
Andere Geräte holen beim nächsten Sync ihren Grant und arbeiten weiter. Bricht der Ablauf ab, setzt jedes entsperrte Gerät des Kontos ihn fort (der Stand steht in der Kette und im Kontotresor). Ein neuer ASK erfordert ein neues Notfallkit; die Oberfläche verlangt die Bestätigung.

## 5. Item-Inhalt und Merge

```
ItemBody (CBOR-Map, offenes Schema) = {
  1: schema_version, 2: type, 3: name, 4: fields[], 5: uris[], 6: tags[], 7: notes,
  8: favorite, 9: reprompt, 10: created_at, 11: modified_at, 12: trashed_at|null, 13: archived,
  14: password_history[], 15: attachments[], 16: sigil_override|null, 17: app_links[], 18: passkeys[] }
Field = { 1: field_id (8 B Zufall), 2: kind, 3: label, 4: value, 5: sensitive: bool, 6: section|null }
  kind ∈ text | secret | username | password | totp | url | email | phone | date | month_year | boolean |
         multiline | card_number | cvv | iban | ssh_private | ssh_public | pin | linked(field_id) | <unbekannt: erhalten>
Uri  = { 1: uri, 2: match ∈ host(Standard) | domain | exact | prefix | regex | never }
```
- **Typen sind Vorlagen**, keine festen Strukturen: `type` wählt eine Vorlage (Login, Karte, Identität, Notiz, SSH-Schlüssel, WLAN, Software-Lizenz, Bankkonto, Ausweis, API-Zugang, eigene), die Standardfelder vorschlägt. Die Daten sind immer `fields[]`. Neue Typen brauchen damit keine Protokolländerung (`07` §5).
- **Merge je Item** (Basis B, lokal L, fern R). Regel je Schlüssel:

| Schlüssel | Regel |
|---|---|
| `name`, `notes`, `type`, `favorite`, `reprompt`, `archived`, `sigil_override` | nur eine Seite geändert → übernehmen; beide gleich → übernehmen; beide verschieden → R gewinnt, der L-Wert kommt nach `conflicts[]` |
| `created_at` | Minimum |
| `modified_at` | Maximum (nie ein Konflikt) |
| `trashed_at` | Löschen gegen inhaltliche Änderung: Änderung gewinnt, Wert wird `null`, Hinweis; sonst wie Skalar ohne Konflikteintrag (R gewinnt) |
| `fields[]` | nach `field_id`: neu auf einer Seite → übernehmen; gelöscht auf einer, unverändert auf der anderen → löschen; gelöscht gegen geändert → geändert bleibt; beide geändert → je Teilwert wie Skalar. Unterliegt ein `password`-Wert, kommt er zusätzlich in `password_history`. Reihenfolge: die von R, neue L-Felder ans Ende |
| `tags`, `uris`, `app_links` | Mengen (Schlüssel: Wert bzw. `uri` bzw. `package+cert`): Vereinigung der Hinzufügungen; Löschung gilt, wenn die andere Seite das Element nicht geändert hat |
| `password_history` | Vereinigung nach `(H(wert), zeit)`, höchstens die 20 neuesten |
| `attachments` | Menge nach Anhang-ID; Löschung gilt, wenn die andere Seite ihn nicht neu hinzugefügt hat |
| `passkeys` | Menge nach Credential-ID. Der Signaturzähler ist immer 0 und wird nie hochgezählt (zulässig nach WebAuthn für synchronisierte Passkeys) |
| `conflicts[]` (Schlüssel 99) | Einträge `{ref: Schlüssel oder field_id, value, device_id, time}`; Vereinigung nach `(ref, H(value))`; der Nutzer löst sie auf |
| unbekannte Schlüssel | als rohe CBOR-Werte wie Skalare behandelt |
| ohne Basis (`410 SnapshotRequired` oder bereinigt) | B = leer: alles gilt als beidseitig hinzugefügt, also Vereinigung und Konflikteinträge |

- Ein Item mit `conflicts[]` zeigt in der Oberfläche einen Marker; „Konflikt prüfen“ zeigt beide Werte und löst auf.
- Eigenschaften, die Property-Tests beweisen müssen:
  - **Konvergenz:** gleicher `state_root` auf allen Geräten nach vollständigem Sync.
  - **Kein gleichzeitig geschriebener Wert geht verloren:** Jeder Wert, den ein Gerät geschrieben hat, ohne den Wert der anderen Seite gekannt zu haben, steht danach im Item, in `conflicts[]` oder in der Passwort-Historie. (Bewusstes Überschreiben eines bekannten Werts ist kein Verlust; dafür gibt es den lokalen Verlauf.)
  - **Idempotenz** und **Kommutativität** des Merge.
  - Unbekannte Schlüssel überleben.

## 6. URL- und App-Zuordnung

Eingabe: der vom Browser gelieferte Frame-Origin `(schema, host, port)` bzw. die verifizierte App-Identität.

| Stufe | Bedingung | Verhalten in der UI |
|---|---|---|
| **Treffer** | Item-URI passt nach ihrem Modus. Standardmodus `host`: gleicher Host (ohne führendes `www.`), gleiches Schema, Port gleich oder beide Standard | Oben unter „Hier“, sofort füllbar |
| **Verwandt** | gleicher registrierbarer Domainname laut Public Suffix List inkl. privater Einträge, aber anderer Host | Eigener Abschnitt „Verwandte Seiten“. Füllen verlangt eine Bestätigung, die beide Hosts nennt; „Für diese Seite merken“ fügt den Host als URI hinzu |
| **Kein Bezug** | sonst | Nur über Suche. Füllen verlangt eine Warnbestätigung mit beiden Hosts in voller Länge; kein „Merken“ per Schnellklick |

- `http://` zählt nie als Treffer für ein `https`-Item. Füllen auf `http` nur mit Warnung.
- IP-Adressen und `localhost`: nur `exact`.
- Punycode: Vergleich in A-Label-Form; die UI zeigt bei Hosts mit Nicht-ASCII-Zeichen zusätzlich die A-Label-Form.
- Benutzerdefinierte **gleichwertige Domains** (z. B. `example.de` = `example.com`) liegen im Kontotresor. Eine mitgelieferte Liste gibt es in v1 nicht.
- Android (Welle B): `app_links[] = { package, cert_sha256, verified_by: assetlinks|user }`.

## 7. Geräte, Pairing, Anmeldung

### 7.1 Pairing (das vorhandene Gerät beginnt)
1. **Vorhandenes, entsperrtes Gerät:** „Gerät hinzufügen“ erzeugt ein **Pairing-Geheimnis** `ps` (20 Byte Zufall, verlässt nie den Server-Weg) und zeigt den **Pairing-Link** als Text und QR: `passreach:pair?u=<Server-URLs>&f=<Server-Fingerprint>&a=<account_id>&g=<Genesis-Hash>&s=<ps in Base32>`. Es legt per `POST /v1/pairing` ein Postfach `pairing_id = H("passreach/v1/pairing-id" ‖ ps)[0..16]` an (10 Minuten, einmalig) und wartet.
2. **Neues Gerät:** Nutzer fügt den Link ein oder scannt ihn. Das Gerät pinnt Server und Genesis-Hash, erzeugt `DK_sig`/`DK_kem` und legt `{dk_sig_pub, dk_kem_pub, name, platform, mac}` ins Postfach, mit `mac = HMAC-SHA-512(HKDF(ps, "passreach/v1/pairing/mac"), Schlüssel ‖ name ‖ platform)`.
3. **Vorhandenes Gerät** prüft den MAC (damit stammen die Schlüssel sicher vom Inhaber des Links). Beide Geräte zeigen die **Sicherheitsnummer**: 6 Wörter aus `H("passreach/v1/sas" ‖ ps ‖ beide Geräteschlüssel ‖ Genesis-Hash ‖ account_id)`. Der Nutzer bestätigt auf **beiden** Geräten.
4. **Übergabe:** `payload = (URK, ASK, Köpfe von Kette und Tresoren)`. Verschlüsselt wird doppelt gebunden: `k = HKDF(kem_shared_secret ‖ ps, "passreach/v1/seal/pairing")`, `aead_seal(k, aad = Transkript-Hash, payload)`. Nur wer `ps` **und** den privaten `DK_kem` hat, kann öffnen; nur wer `ps` hat, kann ein Paket erzeugen, das das neue Gerät annimmt. Ein bösartiger Server kann also weder mitlesen noch ein eigenes Konto unterschieben.
5. Das vorhandene Gerät schreibt `device_add`; das neue prüft die Kette ab dem Genesis-Hash aus dem Link und findet sich darin.
Der Link ist ein Geheimnis für 10 Minuten; die Oberfläche sagt das und verdeckt ihn nach dem Kopieren.

### 7.2 Notfallkit-Login (kein anderes Gerät vorhanden)
1. Gerät liest aus dem Kit: Server-URLs, Server-Fingerprint, `account_id`, Genesis-Hash, ASK.
2. `GET /v1/account/bootstrap?account_id=` (ohne Anmeldung, rate-limitiert) liefert Kontokette, Passwort-Umschlag, Schlüssel-Umschlag. Das Gerät prüft die Kette ab Genesis und die Umschlag-Hashes (§3.1), rechnet Argon2id, öffnet beide Umschläge.
3. `POST /v1/auth/emergency-kit {account_id, k_auth}` → `enroll_token` (5 Minuten), das genau ein `POST /v1/account/chain` mit `device_add_recovery` erlaubt (signiert mit `IK_sig`).
4. Danach normale Geräteanmeldung und Snapshot. Hinweis in der Oberfläche: Bei diesem Weg wird der Tresorstand des Servers ohne Vergleich übernommen.
Die Daten aus Schritt 2 sind ohne ASK wertlos (256 Bit); deshalb dürfen sie ohne Anmeldung abrufbar sein.

### 7.3 Sitzung
- `POST /v1/auth/challenge {device_id}` → `{nonce 32B}` (gültig 60 s, einmalig).
- `POST /v1/auth/device {device_id, nonce, sig}`; signiert wird `[server_id, device_id, nonce]` mit Label `passreach/v1/auth` (keine Zeit im signierten Teil). Antwort: `{token 32B, expires_in: 900}`.
- Token im Header `Authorization: PassReach <base64url>`. Der Server speichert nur `H(token)`.
- **Signierte Antworten:** Der Client sendet `PassReach-Nonce` (16 B). Der Server signiert mit Label `server-response`: `[methode, pfad+query, H(request-body), status, H(response-body), nonce]` und sendet `PassReach-Server-Sig`. Der Client prüft gegen den gepinnten `SRV_sig`; bei Fehler verwirft er die Antwort (Zustand `ServerIdentityMismatch`).
- Ausgenommen von der Antwort-Signatur: Blob-Downloads (durch AEAD und Hash im Item gesichert) und der Ereignisstrom (nur Hinweise; jede Folgeanfrage ist signiert). Snapshots kommen seitenweise, jede Seite ist signiert.
- **Grenze:** Das Sitzungstoken ist nicht an den TLS-Kanal gebunden. Wer TLS mit gültigem Zertifikat aufbricht, kann ein Token mitlesen und damit Chiffrat abrufen oder gültig signierte Commits des Opfers weiterreichen, aber nichts entschlüsseln und nichts fälschen.

## 8. API v1 (vollständig)

Bodies sind CBOR (`application/cbor`). Fehler: HTTP-Status + `{code: text, detail: text|null}`.

| Methode und Pfad | Auth | Anfrage → Antwort | Fehlercodes |
|---|---|---|---|
| `GET /v1/server` | — | → `{server_id, srv_sig_pub, version, min_client, capabilities[], limits{}}` + Signatur | — |
| `GET /v1/health` | — | → `{status, role}` | — |
| `POST /v1/accounts` | Einladung | `{invite_token, genesis_entry, first_device_entry, pw_envelope, auth_verifier, account_vault_genesis, personal_vault_genesis}` → `{account_id}` | `InviteInvalid`, `InviteUsed` |
| `POST /v1/pairing` | Token (Bestandsgerät) | `{pairing_id}` → `{}` | `RateLimited` |
| `PUT /v1/pairing/{id}/hello` | — (rate-limitiert) | `{dk_sig_pub, dk_kem_pub, name, platform, mac}` → `{}` (einmalig) | `NotFound`, `Expired`, `AlreadySet` |
| `GET /v1/pairing/{id}` | — | → `{hello\|null, sealed_payload\|null}` | `NotFound`, `Expired` |
| `PUT /v1/pairing/{id}/payload` | Token (Bestandsgerät) | `{kem_ct, sealed_payload}` → `{}` | `Expired` |
| `GET /v1/account/bootstrap?account_id=` | — (rate-limitiert) | → `{chain[], pw_envelope, key_envelope}` | `NotFound`, `RateLimited` |
| `POST /v1/auth/challenge` | — | siehe 7.2 | `UnknownDevice`, `RateLimited` |
| `POST /v1/auth/device` | — | siehe 7.2 | `BadSignature`, `DeviceRevoked` |
| `POST /v1/auth/emergency-kit` | — | `{account_id, k_auth}` → `{enroll_token (5 min)}`; damit genau ein `POST chain` (`device_add_recovery`) erlaubt | `BadCredentials`, `RateLimited` |
| `POST /v1/auth/logout` | Token | → `{}` | — |
| `GET /v1/account` | Token | → `{account_id, chain_head{seq,hash}, vaults[{vault_id, kind, head{counter,hash}, epoch}], quota}` | — |
| `GET /v1/account/chain?after=seq` | Token | → `{entries[]}` | — |
| `POST /v1/account/chain` | Token oder `enroll_token` | `{entry}` → `{seq}`; nimmt auch nachgereichte Einträge an (§4.7) | `ChainConflict`, `BadSignature`, `HeadsStale` |
| `PUT /v1/account/envelope` | Token | `{pw_envelope, auth_verifier, chain_entry(pw_envelope_hash)}` → `{}` (Passwort ändern) | `ChainConflict` |
| `PUT /v1/account/rekey` | Token | Schritt 2 der Rotation (§4.8), atomar | `ChainConflict` |
| `GET /v1/account/grants` | Token | → eigener Rotations-Grant, falls vorhanden | — |
| `GET /v1/devices` | Token | → `{devices[{device_id, name, platform, last_seen, revoked}]}` | — |
| `POST /v1/vaults` | Token | `{genesis_commit, records[]}` → `{}` | `QuotaExceeded` |
| `GET /v1/vaults/{id}/commits?after=counter&limit=` | Token | → `{commits[], records[], head}` | `SnapshotRequired` (410) |
| `GET /v1/vaults/{id}/snapshot?page=` | Token | → `{head_commit, records[≤500], next\|null}` | — |
| `POST /v1/vaults/{id}/commits` | Token | `{commit, records[]}` → `{head}`; nimmt auch nachgereichte Commits an (§4.7) | `HeadMoved` (409), `BadSignature`, `Forbidden`, `StateRootMismatch`, `TooLarge`, `QuotaExceeded` |
| `GET /v1/vaults/{id}/records/{item_id}/{revision}` | Token | → `{record}` (Basis nachladen) | `Gone` |
| `POST /v1/blobs` · `PUT /v1/blobs/{id}/chunks/{n}` · `POST /v1/blobs/{id}/complete` | Token | Upload in 4-MiB-Chunks, Abschluss mit SHA-512 | `TooLarge`, `HashMismatch` |
| `GET /v1/blobs/{id}` (Range) | Token | → Bytes | `NotFound` |
| `GET /v1/events` | Token | SSE: `event: vault` `data: {vault_id, counter}` · `event: chain` · `event: ping` alle 25 s | — |
| `GET /v1/audit?after=` | Token | → `{events[]}` | — |
| Phase 4: `GET/POST /v1/vaults/{id}/members`, `GET/POST /v1/vaults/{id}/grants`, `GET /v1/contacts/{account_id}` | Token | Mitglieder-Log, Schlüssel-Grants, Visitenkarte | — |

Rate-Limits (Standard, konfigurierbar): unauthentifiziert 30/min je Quelle; `auth/*` 10/min je **Paar (Gerät, Quelle)** mit exponentieller Sperre bis 15 min (so kann ein fremder Tailnet-Teilnehmer kein Gerät aussperren); authentifiziert 600/min je Gerät.
**Quelle** ist die Adresse der Gegenstelle. Hinter `tailscale serve` (Einstellung `trusted_proxy = "tailscale-serve"`, nur wirksam für Verbindungen über den Unix-Socket) wird sie aus `X-Forwarded-For` gelesen; in allen anderen Fällen wird dieser Header ignoriert.

## 9. Label-Register

`aead/enc` · `aead/commit` · `pw-root` · `unlock` · `server-auth` · `account-vault` · `chain` · `commit` · `auth` · `sas` · `pairing-id` · `pairing/mac` · `identity` · `seal/pairing` · `seal/rekey` · `seal/vault-key` · `seal/recovery` · `server-response` · `sigil` · `home-seal` · `export` · `release` · `pin-unlock` · `local-index`

Jedes Label ist mit `passreach/v1/` präfixiert. Ein neues Label erfordert einen Eintrag in `spec/labels.md`; CI prüft, dass kein Label doppelt vergeben ist.

## 10. Lokale Speicher und Plattform-Schnittstellen

`pr-client` ist plattformneutral und bekommt beim Start drei Schnittstellen:

| Trait | Nativ (CLI, später Android) | WASM (Extension) |
|---|---|---|
| `Store` (async Key-Value mit Transaktionen: Tabellen `meta`, `records`, `commits`, `outbox`, `bases`, `blobs`) | SQLite (`rusqlite`), Datei `~/.local/share/passreach/<account>/store.db` bzw. plattformüblich | IndexedDB über `wasm-bindgen`-Adapter |
| `Transport` (`request(method, path, headers, body) -> response`, `events() -> Stream`) | `reqwest` + `rustls` ≥ 0.23.48 + `aws-lc-rs`, eigene Vertrauensanker/Pins möglich | `fetch` und `EventSource` des Browsers |
| `Platform` (`random`, `now`, `secure_slot_get/put/delete`, `argon2_hint`) | OS-Keychain optional | `storage.session` / Offscreen-Anteil (Ergebnis Vorab-Test BX-1) |

Der lokale Suchindex wird beim Entsperren im Speicher aufgebaut und nicht persistiert (10 000 Items in < 300 ms als Ziel; sonst verschlüsselt persistieren unter Label `local-index`).

### 10.1 Entsperren in der Extension
| Weg | Mechanik | Gilt bis |
|---|---|---|
| Master-Passwort | Argon2id → Umschlag → URK | immer möglich |
| **PIN** (mindestens 6 Ziffern oder ein Wort) | URK liegt mit `aead_seal(Argon2id(PIN, m=64 MiB), …)` **nur in `storage.session`**, nie auf der Platte; 5 Fehlversuche löschen den Eintrag. Schützt vor Zugriff am laufenden Browser, nicht vor jemandem, der den Arbeitsspeicher auslesen kann (das ist Nicht-Ziel N1) | Browser-Neustart oder Update; danach Master-Passwort |
| **Passkey/Touch ID (PRF)** | WebAuthn-PRF mit Server-Hostname als RP-ID; PRF-Ausgabe wrappt den URK in `storage.local` | bis zum Entfernen des Passkeys; alle 14 Tage zusätzlich Master-Passwort |
| Automatisch gesperrt | nach Leerlauf (Standard 15 min), bei Systemsperre, beim Browser-Start | — |

## 11. Notfallkit
Erzeugt als **druckbare HTML-Seite** (Extension: eigener Tab mit Druckdialog; CLI: Datei `passreach-notfallkit.html` und Textausgabe). Keine PDF-Bibliothek. Inhalt: Server-Adressen, Server-Fingerprint, Account-ID, Account Secret Key (als QR und in 13 Vierergruppen Base32 mit Prüfsumme), Genesis-Hash, Linien zum handschriftlichen Eintragen des Master-Passworts, Kurzanleitung. Die Datei wird nie automatisch gespeichert; der Nutzer bestätigt „gedruckt/sicher verwahrt“.
