# 08 — Protokoll-Präzisierung (verbindliche Festlegungen für die Umsetzung)

Dieses Dokument schließt alle Stellen, die in `03` und `04` noch offen oder mehrdeutig waren. **Bei Widerspruch gilt dieses Dokument.** Es ist die Vorlage für `spec/protocol.md` und `spec/api.md` (Arbeitspaket F-02); dort kommen nur noch CDDL und Testvektoren hinzu.

> **Änderungen durch SCR-10, SCR-11 und SCR-12** (2026-12-22): §3.3 neuer Ketteneintrag `device_rename` (ein Gerät benennt nur sich selbst um); Textform des Recovery-Codes in `spec/protocol.md` §4.4; die vorläufigen Punkte sind für G0 geklärt. Entscheidungen des Eigentümers: In dieser Version entsperrt nur das Master-Passwort (keine PIN, kein Passkey/PRF); die Speichern-Abfrage öffnet sich nie von selbst (Option B); ein zweiter Passkey für dieselbe Website warnt, bevor er den ersten ersetzt; die Vorgaben zur Feldmarke (SCR-04) bleiben. Anhänge, PRF-Eintrag und Freigaben sind „reserviert, nicht Teil des G0-Einfrierens“.
>
> **Änderungen durch SCR-08** (2026-12-14, `docs/scr/SCR-08-spec-job-2.md`, ADRs 0124–0128): zweiter Spezifikationsauftrag vor G0. §1 Grenzen für Seiten und Items je Tresor; §2 AAD-Grenze und Präfixregel; §3.1 Argon2id m = 256 MiB; §6 kein Hinweis in der Seite (SCR-04, Vorgabe); §7.1 Entscheidung des neuen Geräts (`PairingConfirm`), Freigabe nur mit Master-Passwort; §8 Endpunkt `PUT /v1/pairing/{id}/confirm`; §9 Label `hold-check`; §10 Schlüsselhaltung der Extension (SCR-06); §10.1 PIN in der Extension bis zur Entscheidung des Eigentümers nicht angeboten; §11 Notfallkit nur mit Master-Passwort und mit Eintrag im Sicherheitsprotokoll. SCR-05 ist bewusst nicht eingearbeitet.
>
> **Änderungen durch SCR-02** (2026-12-12, `docs/scr/SCR-02-matching-and-fill-rules.md`, ADRs 0202–0207): §6 präzisiert — gleicher Host mit anderem Port und `http`-Seite auf dem Host eines `https`-Items sind „Kein Bezug“; auf Lookalike- und anderen „Kein Bezug“-Hosts ergibt Absenden gespeicherter Zugangsdaten nur eine Speichern-Abfrage für diesen Origin, nie ein Aktualisieren. Die Füllregeln stehen in `04` §6.2 und `07` §4.2–4.3.
>
> **Änderungen durch SCR-03** (2026-12-12, `docs/scr/SCR-03-api-edge-cases.md`, ADR 0123): API-Randfälle (Reihenfolge der Prüfungen, Nonce, Größengrenzen, exklusive Cursor `after`, Wiederholungen, Fehlerzuordnung) in `spec/api.md` §1.7–§1.9; in §8 heißt der Snapshot-Parameter `after`. Korrekturrunde 1: §6 „Verwandt“ nur bei gleichem Schema und Port, Aktualisieren nur bei Treffer. Korrekturrunde 2: §6 Regel „Kein Orakel für gespeicherte Passwörter“, §4.1 neue `item_id` beim Wiederanlegen bereinigter Items, §4.4 Snapshot nur nach `SnapshotRequired`, §8 Rate-Limits. Korrekturrunde 3: §6 dieselbe Regel als Option B „nur Badge“ (eine Abfrage öffnet sich nie von selbst; Vergleiche erst im vom Nutzer geöffneten Popup), §4.1 Wiederanlegen im Detail, §4.4 unerwartetes `SnapshotRequired`, §4.7 Lücke nach einem Snapshot, §7.3 Signierbudget, §8 neue Anmeldung nach `429`.

> **Änderungen durch SCR-01** (2026-12-12, `docs/scr/SCR-01-spike-and-spec-results.md`): Ergebnisse der Vorab-Tests F-03b/c/e und des Spezifikationsentwurfs F-02 sind eingearbeitet. Kurz: Hashes auf signierte Objekte ohne Signatur; gelabelte Hashes mit `0x00`; AEAD-Info bindet Nonce und AAD (ADR 0305); Signatur nach RFC 10073 mit ctx `"passreach/v1"` (ADR 0302); `seal_to` = HPKE Base, KEM-Schlüssel als ein 32-Byte-Seed, jeder Grant authentisiert (ADR 0303, 0111); jedes AAD beginnt mit `[suite, struct_type]`, getrennte AADs für Item-Schlüssel und Body; `Commit` trägt `suite`; ASK im Schlüssel-Umschlag; Rotation mit Pflicht-ASK-Wechsel und Ausschluss nicht gelisteter Geräte (ADR 0113); Pairing-Eingaben als CBOR-Strukturen mit `device_id`; Recovery-Ablauf als Entwurf (ADR 0116), Identitäts-Login nur mit Recovery-Code; `rotation_begin` und `identity_rotate` atomar in einem Schritt (ADR 0118); Tiefe ≤ 32; unsignierte 503 nur bei unauthentifizierten Endpunkten. Maßgeblich im Detail ist `spec/`.

Änderung gegenüber dem ersten Entwurf: Das Tresor-Log aus Einzel-Records mit je eigener Signatur ist durch eine **lineare Commit-Kette** ersetzt (§4). Gründe:
- Eine ML-DSA-87-Signatur ist rund 4,7 kB groß. Bei 10 000 Items wären das fast 50 MB Signaturen pro Gerät.
- Mit einer Hash-Kette signierter Commits werden Rollback, Fork, Weglassen und Einschleusen mit *einer* Prüfung erkannt.
- Der Server muss keine Mehrfach-Köpfe verwalten; Zusammenführen passiert nur im Client.

---

## 1. Allgemeine Regeln

| Thema | Festlegung |
|---|---|
| Kodierung | Deterministisches CBOR (RFC 8949 §4.2.1): kürzeste Ganzzahlform, Map-Schlüssel sind kleine Ganzzahlen in aufsteigender Reihenfolge (Ausnahme: ausdrücklich benannte Maps mit 16-Byte-IDs als Schlüssel, bytewise sortiert), keine Floats, keine unbestimmten Längen, keine Tags außer 24 (eingebettetes CBOR); Schachtelungstiefe ≤ 32 (oberstes Element Tiefe 1, Container-Elemente +1, Tag 24 zählt genau eine Ebene; SCR-01) |
| Äußere Strukturen | Alles, was signiert oder als AAD benutzt wird, hat ein **geschlossenes** Schema: unbekannte Schlüssel → Ablehnung |
| Innere Item-Inhalte | **Offenes** Schema: unbekannte Schlüssel und unbekannte Feldtypen werden unverändert erhalten und beim Speichern wieder geschrieben. Ein älterer Client darf Daten eines neueren nie verlieren (Tests in C-04) |
| IDs | 16 Byte Zufall (kein UUID-Zeitanteil): `account_id`, `device_id`, `vault_id`, `item_id`, `blob_id`, `invite_id`; `pairing_id` wird aus dem Pairing-Geheimnis abgeleitet (§7.1) |
| Hash | `H(x)` = SHA-512, auf 32 Byte gekürzt, wo „Hash“ in Strukturen steht |
| Labels | ASCII `passreach/v1/<zweck>`; vollständige Liste in §9. Gelabelter Hash = `H(label ‖ 0x00 ‖ daten)`; mehrere Werte als geschlossene CBOR-Struktur (ADR 0102) |
| Signierte Objekte | `[#6.24(bstr .cbor Inhalt), Signatur(en)]`. **Jeder Hash, der auf ein signiertes Objekt verweist** (`prev_hash`, Kettenkopf, Genesis-Hash, `parent_hash`, `commit_hash`, `vault_heads`, Köpfe in der API), **geht über die eingebetteten Bytes ohne Signatur**; Signaturbytes sind nie Kennung oder Hash-Eingabe (ADR 0101, 0302) |
| Suite | `suite_id = 1` (PR1) ab Release 1.0. **Bis zum Abschluss des externen Audits gilt `suite_id = 0` (PR1-Entwurf).** Für jeden Wechsel der Entwurfsformate liefert derselbe Release ein Migrationswerkzeug (Entschlüsseln mit alt, neu anlegen mit neu, lokal auf dem Client); erst mit 1.0 entfallen die Entwurfs-Decryptoren. Jede äußere Struktur beginnt mit `[suite_id, struct_type]` |
| Zeit | `u64` Sekunden seit 1970 UTC, nur informativ. Keine Sicherheitsentscheidung hängt an Uhren, außer Sitzungs- und Einladungsablauf auf dem Server |
| Größenlimits | Item-Klartext ≤ 256 KiB · Commit ≤ 500 Records und ≤ 8 MiB · Anhang ≤ 100 MiB · Request-Body ≤ 9 MiB (Blob-Chunks 4 MiB) · Kontokette ≤ 10 000 Einträge · Items je Tresor ≤ 100 000 (mit Tombstones) · Commit- und Snapshot-Seite ≤ 16 MiB (SCR-08; Einzelheiten `spec/protocol.md` §2.4) |
| Mehrere Konten | v1-Clients verwalten genau ein Konto. Alle lokalen Speicher sind trotzdem nach `account_id` geschlüsselt abgelegt, damit Mehrkonten später ohne Migration möglich sind |

## 2. Krypto-Bausteine (API von `pr-crypto`)

```
aead_seal(key32, aad, plaintext) -> { commit: 32B, nonce: 24B, ct }          # SCR-01, ADR 0305
    nonce    = 24 Byte Zufall, in aead_seal erzeugt
    h_aad    = SHA-512(aad)[0..32]
    k_enc    = HKDF-SHA-512(key32, info="passreach/v1/aead/enc"    ‖ 0x00 ‖ nonce ‖ h_aad, 32)
    commit   = HKDF-SHA-512(key32, info="passreach/v1/aead/commit" ‖ 0x00 ‖ nonce ‖ h_aad, 32)
    ct       = XChaCha20-Poly1305(k_enc, nonce, plaintext, aad' = h_aad ‖ commit)
aead_open: prüft commit in konstanter Zeit VOR dem Entschlüsseln; jeder Fehler -> Error::Decrypt (ein Fehlertyp)
    AAD ≤ 64 KiB (vor dem Hashen geprüft); Klartext ≤ 64 MiB als Grenze des Bausteins, jede Struktur hat ihre eigene, kleinere Grenze (spec/protocol.md §2.4; SCR-08)
AAD-Regel: jedes AAD ist eine geschlossene CBOR-Struktur, die mit [suite, struct_type] beginnt, und enthält nie commit, nonce oder ct;
    aead_seal lehnt ein AAD ohne registrierten Präfix ab, aead_open prüft ihn nicht (die Bindung leistet commit; SCR-08)

seal_to(recipient_kem_pub, info, plaintext) -> { kem_ct, sealed }        # Schlüssel an Gerät/Person
    Entschieden (K-03, ADR 0303): HPKE Base, KEM MLKEM1024-P384 (0x0051), KDF HKDF-SHA-512, AEAD ChaCha20-Poly1305
    info = SealInfo [suite, "seal-info", label, H(empfänger_kem_pub), scope, epoch] – nur Felder, die die Authentisierung des Grants abdeckt
    HPKE Base authentisiert den Absender nicht: jeder Grant braucht eine eigene Authentisierung (Kette oder Signatur, ADR 0111)

sign(sig_priv, label, msg) -> sig          # RFC 10073 id-MLDSA87-ECDSA-P384-SHA512, ctx "passreach/v1", Nachricht = label ‖ 0x00 ‖ msg
verify(sig_pub, label, msg, sig)           # beide Teilsignaturen müssen gelten; nur low-S, striktes DER; Länge 4635–4730 Byte (ADR 0302, 0107)
```
Schlüsselformate: private Schlüssel als Seeds (ML-DSA 32 B ‖ P-384 48 B für Signaturen; **KEM MLKEM1024-P384: ein 32-Byte-Seed**, ADR 0303). Öffentliche Schlüssel werden in Oberflächen mit `key_id = H(pub)[0..16]` referenziert; kryptografisch gebunden wird der volle `H(pub)`. Server-Fingerprint = `server_id = H(srv_sig_pub)`.

Padding für Item-Klartext: `len ≤ 512 → 512`, sonst nächste Zweierpotenz bis 16 KiB, darüber Vielfache von 16 KiB. Die Stufen gelten für die Gesamtlänge einschließlich eines 4-Byte-Längenpräfixes (big-endian); Füllbytes 0x00, beim Öffnen geprüft.

## 3. Konto

### 3.1 Passwort-Umschlag
Wie `03` §3.2. Festlegungen:
- Passwort-Normalisierung: NFKC, keine Trimmung, UTF-8.
- **Ein fester Parametersatz für alle Konten und Geräte**, bestimmt im Vorab-Test F-03d (ADR 0304, SCR-08): **m = 256 MiB, t = 3, p = 1**; PIN-Einträge (§10.1) m = 64 MiB, t = 3, p = 1. Scheitert die Android-Prüfung aus ADR 0304, nutzen neue Konten m = 128 MiB. p = 1, weil Extension-Worker keine Threads haben. Feste Untergrenze im Client: m ≥ 64 MiB, t ≥ 3.
- Der Hash des Umschlags steht in der Kontokette (`pw_envelope_hash`). Ein Client benutzt einen Umschlag nur, wenn sein Hash dem **letzten solchen Ketteneintrag** entspricht. Parameteränderungen (auch nach unten, etwa für ein schwächeres Gerät) sind damit möglich, aber nur durch ein entsperrtes Gerät des Kontos. Einen lokal gemerkten „höchsten Wert“ gibt es nicht.
- **Umschlag von einem anderen Gerät** (SCR-22, ADR 0808): Jedes Gerät des Kontos kann einen Umschlag verankern, dessen Passwort nur es selbst kennt, auch mit einer Rotation. Auf einem Gerät zählt der neue Umschlag deshalb erst, wenn er dort einmal mit einem eingegebenen Passwort geöffnet wurde. Bis dahin öffnet das dort bekannte Passwort das Gerät, auch ohne Server, und genügt zum Lesen, zum Export, zum Neusetzen des Passworts und zum Entfernen des Geräts, das den Umschlag verankert hat, nicht aber zum Koppeln eines neuen. Ein Umschlag gilt nur als geöffnet, wenn seine URK auch den verankerten Schlüsselumschlag öffnet (ADR 0816). Das gilt auch nach einer ehrlichen Änderung (`spec/protocol.md` §5.6).
- Beim Notfallkit-Login prüft das Gerät zuerst die Kette ab dem Genesis-Hash aus dem Kit, dann den Umschlag, und rechnet erst danach Argon2id.

### 3.2 Schlüssel-Umschlag
Neben dem Passwort-Umschlag speichert der Server den **Schlüssel-Umschlag**: `aead_seal(HKDF(URK, "passreach/v1/identity"), aad = [suite, "key-envelope", account_id, epoch], [suite, "identity-keys", IK_sig_priv, IK_kem_priv, ASK])` (SCR-01). Der ASK steht darin, damit ein Gerät einen Rotations-Grant gegen den in der Kette verankerten Umschlag prüfen kann (ADR 0111). Sein Hash steht ebenfalls in der Kette. Damit kann ein Gerät, das nur Notfallkit und Passwort hat, den Identitätsschlüssel erlangen, ohne vorher einen Tresor laden zu müssen.

### 3.3 Kontokette
Eintrag = `[suite, "chain", account_id, seq, prev_hash, type, payload, time, signer]` + Signatur(en). `prev_hash` und Genesis-Hash gehen über die eingebetteten Eintragsbytes ohne Signatur (SCR-01).
- `seq = 0` ist `genesis`: enthält `IK_sig_pub`, `IK_kem_pub`, das erste Gerät; signiert mit `IK_sig` **und** dem `DK_sig` des ersten Geräts.
- **Alle weiteren Einträge signiert ein Geräteschlüssel `DK_sig`**, der in der Kette steht und an dieser Stelle nicht widerrufen ist (`signer = device_id`). Ein widerrufenes Gerät kann die Kette damit nicht fortschreiben, auch nicht mit Hilfe des Servers.
- Ausnahmen mit `IK_sig`-Signatur: `device_add_recovery` (Notfallkit-Login eines Geräts, das noch nicht in der Kette steht; `signer = null`) und `identity_rotate` (zusätzlich zur Gerätesignatur: alter **und** neuer `IK_sig`). **Aktueller `IK_sig`** ist der aus dem letzten früheren `identity_rotate`, sonst aus Genesis; nur er signiert diese Einträge (SCR-01, ADR 0113).
- `rotation_begin.payload = { epoch, remaining[], vault_heads }`. **Jedes Gerät, das nicht in `remaining` steht, gilt ab diesem Eintrag als widerrufen** und kann weder Ketteneinträge noch Commits signieren; seine Commits gelten nur bis zu den dort festgehaltenen Köpfen. **`rotation_begin` und `identity_rotate` werden in einem atomaren Schritt angehängt** (`PUT /v1/account/rekey`, direkt aufeinander folgend, gleicher Unterzeichner); ein Kettenkopf `rotation_begin` ist ungültig. Folgt eine Rotation auf einen Widerruf, ist `rotation_begin` selbst der Widerruf; der Assistent schreibt vorher kein `device_revoke` (ADR 0118). `device_id`s sind eindeutig; eine widerrufene ID kommt nie wieder hinzu (ADR 0113).
- `device_rename.payload = { device_id, name }` (SCR-10): neuer Anzeigename. **Ein Gerät benennt nur sich selbst um** (`device_id = signer`); ändert keine Schlüssel, Epochen oder Tresorköpfe. Es gilt der letzte Name. Ältere Clients lehnen den unbekannten Eintragstyp ab: vor dem ersten Umbenennen alle Geräte aktualisieren.
- `device_revoke.payload = { device_id, vault_heads: { vault_id: [counter, commit_hash] } }`. Der Server nimmt den Eintrag nur an, wenn `vault_heads` exakt den aktuellen Köpfen entspricht (sonst Fehler `HeadsStale`; Client aktualisiert und versucht erneut). Commits des widerrufenen Geräts sind nur gültig, wenn sie in der Kette bis zu genau diesem Kopf liegen.
- Der Server prüft Signatur, `seq`, `prev_hash` und die Signier-Regeln. Clients prüfen die ganze Kette ab Genesis beim ersten Mal, danach nur neue Einträge, und merken sich `(seq, hash)` des Kopfes.
- **Grenze, ehrlich benannt:** Ein widerrufenes Gerät kennt weiterhin URK, ASK und den aktuellen `IK_sig`, bis `identity_rotate` ihn ersetzt (**`IK_sig`-Fenster**). Zusammen mit einem bösartigen Server könnte es in diesem Fenster `device_add_recovery` fälschen oder neue Daten lesen. Das schließt erst die Schlüsselrotation (§4.8), die `IK`, URK, ASK und Vault Keys ersetzt; der Identitäts-Login (Recovery) verlangt zusätzlich den Recovery-Code, damit das Gerät über den ehrlichen Server keinen Helfer einschreiben kann (ADR 0118). Der Widerruf-Assistent rotiert deshalb standardmäßig; „nur widerrufen“ ist die Ausnahme für Geräte, die sicher gesperrt waren, und hält ein Gerät, das den URK kennt, **nicht** auf.

## 4. Tresor als Commit-Kette

### 4.1 Strukturen
```
Record  = [suite, "record", vault_id, item_id, revision:u64, base_revision:u64|null, kind: 0=item|1=tombstone,
           epoch:u32, wrapped_item_key, sealed_body]            # Server sieht nur das
   RecordKeyAad     = [suite,"record-key", vault_id,item_id,revision,kind,epoch]      # SCR-01: getrennte AADs
   RecordBodyAad    = [suite,"record-body",vault_id,item_id,revision,kind,epoch]
   wrapped_item_key = aead_seal(VK[epoch], aad=RecordKeyAad,  item_key)
   sealed_body      = aead_seal(item_key,  aad=RecordBodyAad, pad(ItemBody))

Commit  = [suite, "commit", vault_id, counter:u64, parent_hash, epoch:u32,             # SCR-01: suite statt 1
           author_account_id, author_device_id, author_chain_seq,
           ops: [ [item_id, revision, H(Record)] … ],            # geänderte/neue/gelöschte Items
           purged: [ item_id … ],                                # endgültig entfernte Tombstones
           state_root, time ]  + Signatur(DK_sig des Autors, label "passreach/v1/commit")
   state_root = H( CBOR-Array aller [item_id, revision, H(Record)] des Tresors nach diesem Commit, sortiert nach item_id )
   commit_hash / parent_hash = H(eingebettete Commit-Bytes ohne Signatur)
```
- `counter = 0` ist der Gründungs-Commit (`parent_hash` = 32 Nullbytes).
- `revision` eines Items steigt mit jedem Commit, der es ändert, um mindestens 1; `base_revision` nennt die Revision, auf der die Änderung beruht.
- Tombstone: Record mit `kind = 1` und leerem Body. Er bleibt im Zustand, bis ein Client ihn per `purged` entfernt: frühestens 180 Tage nach dem Commit, der ihn erzeugt hat (Zeit des Commits). Trifft später eine Offline-Änderung auf ein bereinigtes Item (die Änderung hat eine Basis-Revision, das Item steht aber nicht mehr im Zustand), legt der Client es als **neues Item mit neuer, zufälliger `item_id`** und seinem lokalen Inhalt wieder an (Ändern gewinnt; `base_revision` = null). Eine bereinigte `item_id` wird nie wieder beschrieben; ein Paar `(item_id, revision)` bezeichnet nie zwei Records (SCR-03, Korrekturrunde 2). Im Einzelnen (SCR-03, Korrekturrunde 3; `spec/protocol.md` §6.1): Ein Outbox-Tombstone eines bereinigten Items entfällt; alle Outbox-Änderungen einer bereinigten `item_id` gehen an **eine** neue `item_id`; Anhänge behalten ihre `blob_id`s, ein Bereinigen löscht nie einen Blob (C-12 hält Blobs mindestens 400 Tage nach dem Bereinigen des letzten Items, das sie nennt); Einzel-Items des Kontotresors (`AccountSettingsBody`, `ContactBody` je `account_id`) bekommen nie eine zweite Kopie, eine Änderung wird in das vorhandene Item gleicher Art gemergt; der Server lehnt eine Op mit einer bereinigten `item_id` oder einem gehaltenen `(item_id, revision)` mit anderem Hash mit `BadRequest` ab.

### 4.2 Schreiben (Client)
1. Lokale Änderung → neuer Record lokal + Eintrag in der Outbox. Sofort sichtbar.
2. Sync: `pull` bis zum Server-Kopf. Wenn fremde Commits dieselben Items betreffen wie die Outbox: Drei-Wege-Merge je Item (§5) gegen die lokal aufbewahrte Basis-Revision.
3. Client baut **einen** Commit auf dem Kopf (bei > 500 Records mehrere nacheinander), lädt Records + Commit hoch.
4. Server nimmt nur an, wenn `parent_hash == aktueller Kopf` und `counter == Kopf + 1` (Compare-and-Swap). Sonst `409 HeadMoved` → zurück zu 2. Maximal 5 Versuche mit Jitter, dann Anzeige „später erneut“.

### 4.3 Prüfen (Client, bei jedem Pull)
Für jeden neuen Commit in Reihenfolge:
1. `parent_hash` und `counter` schließen lückenlos an den lokal bekannten Kopf an.
2. Signatur gültig; Autor-Gerät steht in der (bereits geprüften) Kontokette des Autors; Autor ist laut Mitglieder-Log schreibberechtigt (bei persönlichen Tresoren: gleiches Konto).
3. Die lokal geprüfte Kontokette des Autors reicht mindestens bis `author_chain_seq` (sonst zuerst Kette nachladen). Das Gerät ist an dieser Stelle nicht widerrufen und nicht durch `rotation_begin` ausgeschlossen; danach gelten seine Commits nur bis zum in `device_revoke` bzw. `rotation_begin` festgehaltenen `[counter, commit_hash]` dieses Tresors. **Fehlt dort ein Kopf für den Tresor, nimmt der Tresor von diesem Gerät keine Commits mehr an** (SCR-01).
4. Jeder gelieferte Record passt zu `H(Record)` in `ops`.
5. Nach Anwenden stimmt der lokal berechnete `state_root`.

**Autorenfehler sind keine Serverfehler:** Lässt sich ein Record eines gültig signierten Commits nicht öffnen oder ist sein Inhalt kein gültiger `ItemBody`, wird nur dieses Item als „beschädigt (von Gerät X)“ markiert; die vorige Revision bleibt lokal nutzbar und kann als neue Revision zurückgeschrieben werden. Die Kette läuft weiter.

Fehler in 1–5 → der Tresor geht in den Zustand **„Server nicht vertrauenswürdig“**: keine weiteren Daten übernehmen, lokaler Stand bleibt nutzbar, deutliche Anzeige mit Fehlercode.

**Neues Gerät:** lädt Kopf-Commit + alle aktuellen Records (Snapshot, seitenweise zu je 500 Records), prüft Signatur, die Autorenprüfungen 2–3 oben am Kopf-Commit (SCR-01) und `state_root`. Die Kette davor braucht es nicht. Den erwarteten Mindestzähler bekommt es beim Pairing (`03` §7.3); beim Notfallkit-Login gilt Vertrauen beim ersten Mal mit sichtbarem Hinweis.

### 4.4 Server-Pflichten
- Prüft bei Annahme: Signatur, Gerät gültig, Berechtigung, CAS, Record-Hashes, `state_root` (er kennt alle Hashes), Limits, Kontingent.
- Vergibt nichts selbst: keine Sequenznummern, keine Zeitstempel im signierten Teil.
- **Aufräumen:** Records, die von einem neueren Record desselben Items abgelöst sind, hält der Server 90 Tage vor (für Clients, die eine Basis nachladen müssen), danach löscht er sie. Commits (ohne Records) bleiben 400 Tage. Ein Client, dessen bekannter Kopf älter ist als das Aufbewahrte, bekommt `410 SnapshotRequired` und lädt den Snapshot. Er blättert Commits wie immer, auch nach mehr als 90 Tagen offline, und lädt den Snapshot **nur** nach `SnapshotRequired` (SCR-03, Korrekturrunden 2 und 3). Ein ehrlicher Server braucht innerhalb von 90 Tagen nie einen Snapshot. Der Client merkt sich je Tresor nach eigener Uhr die Zeit seines letzten Pulls, der den Server-Kopf erreicht hat: Ist sie **weniger als 89 Tage** her, ist `SnapshotRequired` ein Verstoß → „Server nicht vertrauenswürdig“ (`SnapshotUnexpected`), kein Snapshot. Dieser Untercode wird bei jedem Sync neu geprüft und erlischt von selbst, sobald der letzte Pull, der den Kopf erreicht hat, mindestens 89 Tage her ist; dann geht es wie im nächsten Satz weiter. Eine Client-Uhr, die nachgeht oder beim letzten Pull vorging, verzögert einen ehrlichen Snapshot um den Fehler; eine, die vorgeht, lässt einen Server eine Abspaltung entsprechend früher zusammenführen (Restrisiko 18, `spec/threat-model.md` §7). Ein Client ohne aufgezeichnete Zeit des letzten Pulls behandelt sie als mindestens 89 Tage her (SCR-03, Korrekturrunde 4). Sonst muss der Kopf-Commit des Snapshots einen Zähler **über** dem bekannten Kopf `[k, h]` des Clients haben; ein Kopf gleich `[k, h]` ist ein Verstoß (`SnapshotUnexpected`); Zähler `k` mit anderem Hash → `CommitFork`; ein kleinerer Zähler → Vorfahr-Prüfung (§4.7: „Server im Rückstand“ oder „nicht vertrauenswürdig“). Ob ein Kopf über `k` von `[k, h]` abstammt, lässt sich ohne die fehlenden Commits nicht prüfen; der Client übernimmt ihn **auf Vertrauen** — kein Vertrauen beim ersten Mal, sondern ein Restrisiko (`spec/threat-model.md` §7). Bewegt sich der Kopf beim Blättern des Snapshots, beginnt der Client neu, höchstens 5-mal hintereinander mit Jitter; dann hört er auf, behält seinen lokalen Stand und versucht es beim nächsten Sync wieder. Die Outbox-Änderungen werden je Item in den Snapshot-Stand gemergt: **drei-Wege gegen die lokal aufbewahrte Basis-Revision**, wenn der Client sie noch hat (§4.5), **sonst ohne Basis** (feldweise „beide behalten“); trifft eine Änderung ein bereinigtes Item, gilt §4.1 (neue `item_id`).

### 4.5 Item-Historie
Der Client behält lokal die letzten 10 Revisionen je Item (konfigurierbar) für „Verlauf“ und „Wiederherstellen“. Der Server garantiert nur 90 Tage. Die Passwort-Historie liegt unabhängig davon im Item selbst.

### 4.6 Tresor-Arten
| Art | Inhalt | Schlüssel |
|---|---|---|
| **Kontotresor** (genau einer, unsichtbar) | gepinnte Kontakte, kontoweite Einstellungen, Matching-Bestätigungen | `VK` = HKDF(`VR` der Epoche, "passreach/v1/vault-key" ‖ `vault_id`), `VR` = HKDF(URK der Epoche, "passreach/v1/vault-root" ‖ `account_id` ‖ Epoche) (SCR-22) |
| **Persönlicher Tresor** (einer in v1, „Privat“) | Items | wie der Kontotresor, mit seiner eigenen `vault_id`; die Wurzeln `VR` früherer Epochen stehen im Schlüssel-Umschlag (SCR-22) |
| **Geteilter Tresor** (Phase 4) | Items | `VK_shared` je Epoche, per `seal_to` an Mitglieder; wo ein Mitglied ihn aufbewahrt, entscheidet Phase 4 (SCR-22) |

Gerätespezifische Einstellungen (Timeout, Theme) liegen nur lokal und werden nicht synchronisiert.

### 4.7 Server im Rückstand (Wiederherstellung aus Sicherung, Umschaltung auf Standby)
Clients bewahren ihre geprüften Commits (ohne alte Records) und Ketteneinträge 400 Tage lokal auf.
- Liefert der Server einen Kopf, der ein **Vorfahr** des lokal bekannten Kopfes ist (kleinerer Zähler, Hash stimmt mit dem lokal gespeicherten Commit dieses Zählers überein), ist das kein Angriff, sondern der Zustand **„Server im Rückstand“**. Der Client lädt die fehlenden Commits mit ihren aktuellen Records und die fehlenden Ketteneinträge in Originalform wieder hoch. Der Server nimmt sie an, weil sie gültig signiert sind und lückenlos anschließen. Fehlen dem Client ältere Records, die ein anderes Gerät noch hat, wartet der Tresor im Zustand „wird wiederhergestellt“, bis ein Gerät sie liefert.
- **Kette und Umschläge (SCR-01, ADR 0120):** Clients bewahren zusätzlich die aktuellen Passwort-, Schlüssel- und Recovery-Umschläge lokal auf (Chiffrat, über die Ketten-Hashes verankert). Liegt die Kette des Servers zurück, lädt der Client die fehlenden Einträge per `POST /v1/account/restore` hoch: lückenlos, in Originalform, ein Paar `rotation_begin` + `identity_rotate` nie getrennt, dazu genau die Umschläge, die die neuesten hochgeladenen Einträge benennen. Der Server nimmt nur an, was an seinen Kopf anschließt, für jeden Eintrag alle Signierregeln erfüllt und dessen Hashes stimmen.
- **Authentisierung von `/restore` (ADR 0122):** Das eigene `device_add` des Geräts kann mit der Sicherung verloren sein; dann kennt der wiederhergestellte Server das Gerät nicht. `POST /v1/account/restore` braucht deshalb **kein Sitzungstoken**: Die signierten Einträge authentisieren sich selbst; rate-limitiert je (Konto, Quelle). **Ausnahme (SCR-14, ADR 0740):** `device_add_recovery` ist nur mit `IK_sig` signiert, das auch ein widerrufenes Gerät behält; ein Upload mit so einem Eintrag braucht das Sitzungstoken eines aktiven Geräts oder ein `enroll_token` aus dem Kit- oder Recovery-Login. Der Upload enthält keine Geheimnisse und keine Verifier. Danach ist das Gerät auf dem Server aktiv, meldet sich normal an und setzt mit `PUT /v1/account/verifiers` (Token) ein frisches `k_auth` (nach erneuter Abfrage des Master-Passworts) und `recovery_auth` nur, wenn der Nutzer den Recovery-Code erneut eingibt.
- **Neu-Ankern darf keine widerrufenen Geräte zurückholen:** „Server-Stand übernehmen“ MUSS einen Server-Zweig ablehnen, der Ketteneinträge oder Commits eines Geräts enthält, das die lokal geprüfte Kette widerrufen oder ausgeschlossen hat; die Oberfläche nennt das Gerät.
- **Empfehlung für S-xx/A-02:** `passreach-admin restore` hält jedes wiederhergestellte Konto schreibgeschützt (außer Nachreichungen), bis ein Client abgeglichen hat.
- Ist der Server-Kopf **kein** Vorfahr (anderer Hash bei gleichem Zähler), bleibt es bei „Server nicht vertrauenswürdig“.
- **Lücke nach einem Snapshot (SCR-03, Korrekturrunde 3):** Nach dem Laden eines Snapshots mit Kopf `H` über dem bekannten Kopf `k` fehlen dem Client die Commits `k + 1 … H − 1`. Meldet der Server später einen Kopf mit Zähler `c` in dieser Lücke (`k < c < H`), kann der Client die Vorfahr-Prüfung nicht machen: Der Tresor ist im Zustand „wird wiederhergestellt“ und wartet, bis ein Gerät, das Commit `c` und die folgenden hat, sie nachreicht — nie „nicht vertrauenswürdig“ allein aus diesem Grund.
- **Bewusstes Neu-Ankern:** In der Diagnose gibt es „Server-Stand übernehmen“. Es verlangt das Master-Passwort, zeigt, wie viele lokale Änderungen dabei verloren gingen (sie werden vorher als verschlüsselter Export gesichert), und schreibt ein Audit-Ereignis. Nie automatisch.
- `passreach-admin restore` und `standby promote` weisen darauf hin, dass Clients fehlende Änderungen nachreichen.

### 4.8 Schlüsselrotation (wiederaufnehmbarer Ablauf, kein Einzel-Request)
1. `PUT /v1/account/rekey` als **ein atomarer Schritt** (ADR 0118): Ketteneintrag `rotation_begin` (neue Epoche, Liste der verbleibenden Geräte, aktuelle Tresorköpfe; nicht gelistete Geräte gelten ab hier als widerrufen), direkt danach `identity_rotate`, dazu neuer Passwort-Umschlag (neuer URK, **immer neuer ASK**, SCR-01), neuer Schlüssel-Umschlag (neue `IK`, neuer ASK), neues `k_auth`, je verbleibendem Gerät außer dem Unterzeichner ein `seal_to`-Grant mit `(URK_neu, ASK_neu)` an dessen `DK_kem`. Ein Gerät nimmt den Grant nur an, wenn `URK_neu` den in `identity_rotate` verankerten Schlüssel-Umschlag öffnet, `ASK_neu` dem ASK darin entspricht und die Epoche die des letzten `identity_rotate` und höher als die eigene ist (ADR 0111, 0113). Eine Rotation macht den Recovery-Code beim ehrlichen Server ungültig (ADR 0116); der Assistent fordert auf, alten Recovery-Code und altes Kit zu vernichten. Der Server hängt beide Einträge zusammen an oder keinen, damit keine Rotation halb offen bleibt. **Write-ahead (ADR 0121):** Vor dem Senden speichert der Client `URK_neu`, `ASK_neu`, die neuen `IK` und die Anfrage dauerhaft mit Vermerk „Rekey ausstehend“; nach einem Absturz prüft er die Kette und sendet sonst dieselbe Anfrage erneut. Der Server vergleicht die **ganze** Anfrage byteweise (einschließlich `k_auth` und Grants): gleich → `{}`, verschieden → `ChainConflict`; eine Wiederholung ändert nie den Zustand. Der Vermerk liegt lokal als `LocalSealed` mit Zweck `rekey-pending`, versiegelt unter dem **alten** URK (Label `rekey-pending`), und wird nach `rotation_end` gelöscht; je Anfrage gibt es einen eigenen, keiner wird überschrieben (SCR-22, ADR 0803); besteht er 7 Tage nach `identity_rotate` noch, erinnert der Client bei jedem Entsperren. Alter ASK und Vermerk werden erst gelöscht, wenn der Nutzer bestätigt hat, dass das neue Kit gedruckt ist (Ablauf in R-02).
2. Je Tresor, in beliebiger Reihenfolge: Der neue `VK` folgt aus dem neuen URK, die Wurzeln aller früheren Epochen stehen im neuen Schlüssel-Umschlag (SCR-22); alle Items werden mit neuen Item-Schlüsseln als nächste Revision neu verschlüsselt, in Commits zu höchstens 500 Records. Während des Ablaufs dürfen Records beider Epochen im Zustand stehen; Clients halten die Schlüssel beider Epochen.
3. Ketteneintrag `rotation_end` nach einem vollständigen, angenommenen Durchgang. Die Wurzeln bleiben. Zwischen 1 und 3 dürfen Geräte hinzugefügt werden. Ein `rotation_begin` bei offener Rotation ersetzt diese (SCR-22, ADR 0803).
Andere Geräte holen beim nächsten Sync ihren Grant und arbeiten weiter. Bricht der Ablauf ab, setzt jedes entsperrte Gerät des Kontos ihn fort (der Stand steht in der Kette). Der neue ASK erfordert ein neues Notfallkit; die Oberfläche verlangt die Bestätigung und den Hinweis, das alte Kit zu vernichten. Grund für den Pflichtwechsel: Mit gleichem ASK könnte ein Server einem Notfallkit-Gerät einen Kettenanfang vor `identity_rotate` liefern, dessen alte Umschläge sich noch öffnen ließen.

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
| ohne Basis (Basis-Revision weder lokal aufbewahrt noch vom Server lieferbar: `Gone`) | B = leer: alles gilt als beidseitig hinzugefügt, also Vereinigung und Konflikteinträge |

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
| **Verwandt** | gleicher registrierbarer Domainname laut Public Suffix List inkl. privater Einträge, aber anderer Host; **gleiches Schema und gleicher Port (oder beide Standard)** | Eigener Abschnitt „Verwandte Seiten“. Füllen verlangt eine Bestätigung, die beide Hosts nennt; „Für diese Seite merken“ fügt den Host als URI hinzu |
| **Kein Bezug** | sonst | Nur über Suche. Füllen verlangt eine Warnbestätigung mit beiden Hosts in voller Länge; kein „Merken“ per Schnellklick |

- **Gleicher Host, anderer Port** ist **Kein Bezug**, nicht Verwandt: verschiedene Ports sind verschiedene Origins und oft verschiedene Dienste. Weil die Hosts gleich sind, nennt die Warnung auf beiden Seiten `host:port`. Speichern dort legt einen neuen Login an, nie eine Aktualisierung (SCR-02, ADR 0202). Ebenso ist ein anderer Host derselben registrierbaren Domain mit anderem Schema oder Port **Kein Bezug** (Item `https://a.example.com`, Seite `https://b.example.com:8443`): „Verwandt“ verlangt gleiches Schema und gleichen Port oder beide Standard (SCR-03, Korrekturrunde 1).
- `http://` zählt nie als Treffer für ein `https`-Item. Füllen auf `http` nur mit Warnung. Eine `http://`-Seite auf dem Host eines `https`-Items ist **Kein Bezug**: nur über die Suche, kein Eintrag unter „Verwandte Seiten“, kein „Merken“; Füllen nur nach der Warnbestätigung `insecure-scheme`, die beide Origins mit Schema nennt und sagt, dass die Verbindung nicht verschlüsselt ist. Ein Absenden dort wird behandelt wie auf jeder anderen Seite (Regel „Kein Orakel für gespeicherte Passwörter“ unten): nur das Symbol-Badge, gleich was abgeschickt wurde; im Popup ein Speichern für den `http`-Origin (mit der Wiederverwendungs-Warnung, wenn das Passwort dem des `https`-Items gleicht), nie eine Aktualisierung des `https`-Items; eine `http`-URI kommt nie per Schnellklick ins Item (SCR-02 Regel 2, ADR 0206, geändert durch SCR-03, Korrekturrunden 2 und 3). Die Warnung gilt auch für das Ziel des Formulars, nicht nur für die Seite (`04` §6.2 Regel 3a).
- **Aktualisieren nur bei Treffer** (SCR-02 Regel 7, ergänzt durch SCR-03, Korrekturrunden 1–3; Ziel Z7): Ein **Aktualisieren** gibt es nur für ein Item, das für den absendenden Origin ein **Treffer** ist. Auf jedem „Verwandt“- oder „Kein Bezug“-Origin (Lookalike, anderer Host der Site, anderer Port oder anderes Schema) ergibt ein Absenden höchstens ein **Speichern** für diesen Origin, nie eine Aktualisierung eines anderen Items — auch wenn der Benutzername mit einem gespeicherten übereinstimmt und das Passwort abweicht.
- **Kein Orakel für gespeicherte Passwörter** (Regel `prompt-no-oracle`, SCR-02 Regel 8; in SCR-03 Korrekturrunde 3 neu gefasst als Option B „nur Badge“; vom Eigentümer am 2026-12-22 entschieden, SCR-12; Ziel Z7). Eine Seite kann den Fokus (Fokusverlust, `document.hasFocus()`), das Zeitverhalten, ihr DOM und ihren eigenen Netzverkehr beobachten und Formulare per Skript füllen und absenden; ein Netzangreifer beherrscht jede `http`-Seite. Deshalb verraten Speichern- und Aktualisieren-Abfrage nichts über gespeicherte Passwörter:
  1. **Öffnet sich nie von selbst.** Eine Speichern- oder Aktualisieren-Abfrage öffnet sich nie automatisch, in keinem Browser, auf keiner Seite. Nach einem Login-Absenden (Punkt 5), das keine Ausnahme aus Punkt 2 deckt, setzt die Extension nur ihr Symbol-Badge. Die Regel braucht kein Element in der Seite; **einen Hinweis in der Seite gibt es nicht** (SCR-04 Regel 6; entschieden, SCR-12). Die folgenden Sätze über einen „Hinweis in der Seite“ gelten nur, falls eine spätere Version ihn einführt: dann ist er in Text und Größe immer gleich, erscheint genau dann, wenn das Badge gesetzt wird, und sein Inhalt hängt nie vom Tresorinhalt ab. Abgesehen von den Ausnahmen aus Punkt 2 sind Badge und Hinweis gleich, was auch abgeschickt wurde, was auch der Tresor enthält und ob der Tresor gesperrt ist oder nicht (einzige Ausnahme: 2 (b) vor dem ersten Entsperren nach einem Browserstart).
  2. **Ausnahmen (kein Badge).**
     (a) **Gefüllte Werte:** Das abgeschickte Passwort ist unverändert das Passwort, das PassReach für ein Item X in diesen Frame im selben Login-Ablauf gefüllt hat (das Füllen war in diesem Schritt oder im vorigen Schritt eines mehrstufigen Logins, `07` §4.2), und der Benutzername — in diesem Schritt abgeschickt oder aus dem vorigen Schritt übernommen — wurde von PassReach für X gefüllt oder gleicht dem Benutzernamen von X; ein Absenden ganz ohne Benutzernamen (Punkt 5) braucht nur die Passwort-Bedingung. Geprüft werden der Füll-Vermerk und Benutzernamen, nie gespeicherte Passwörter. Der Füll-Vermerk (Tab, Frame, Origin, X sowie Prüfwerte des gefüllten Passworts und des Benutzernamens von X unter einem Zufallsschlüssel, der den Speicher nie verlässt) lebt nur im Speicher des Hintergrunds, endet mit dem Login-Ablauf und spätestens 5 Minuten nach dem Füllen und gilt auch, wenn sich der Tresor seit dem Füllen gesperrt hat. Mit einem Hinweis in der Seite verrät das der Seite, ob ein abgeschickter Benutzername dem von X gleicht (hingenommen: die Seite hat das Passwort von X bereits). Ein Füll-Vermerk ist mit dem ersten Login-Absenden, das er abdeckt, verbraucht (SCR-03, Korrekturrunde 4).
     (b) **„Nie für diese Seite“:** Der Origin steht auf der Liste „Nie für diese Seite“ des Kontos. Geprüft wird immer gegen eine auch gesperrt lesbare Kopie dieser Liste, die gehashten Origins (der Label-Hash mit `passreach/v1/never-origin`, `spec/protocol.md` §3.1, über den serialisierten Origin `scheme://A-Label-Host:Port`, Port immer ausgeschrieben), in `storage.session` (nur im Speicher, nie auf der Platte, damit ein gestohlenes gesperrtes Gerät die Liste nicht verrät, Z8), geschrieben bei jedem Entsperren und jeder Änderung der Liste; so gilt die Ausnahme bei gesperrtem Tresor genauso. Gegen jemanden, der den Speicher des laufenden Browsers lesen kann, bringt der Hash nichts; der Schutz besteht darin, dass `storage.session` nie auf die Platte kommt. `storage.session` behält seinen voreingestellten Zugriff nur aus vertrauenswürdigen Kontexten, sodass Content-Skripte es nicht lesen können (SCR-03, Korrekturrunde 4). Nach einem Browserstart gibt es die Kopie bis zum ersten Entsperren noch nicht: dann bekommt ein „Nie“-Origin das Badge wie jeder andere (kein Orakel für gespeicherte Passwörter; mit einem Hinweis in der Seite könnte ein solcher Origin erkennen, dass der Tresor seit dem Browserstart nicht entsperrt wurde — hingenommen).
  3. **Vergleiche ohne Nebenwirkungen.** Nichts, was eine Seite beobachten kann — Badge, Hinweis in der Seite, Fokus, Zeitverhalten, DOM, Netz —, und nichts sonst, was die Extension tut — Schreiben in Speicher, Sync, Audit-Ereignisse, Zähler für „zuletzt benutzt“ oder Passwort-Gesundheit —, hängt von einem Vergleich eines abgeschickten Passworts mit gespeicherten Passwörtern ab. Ein solcher Vergleich läuft erst, wenn der Nutzer das Popup öffnet (Symbol, Tastenkürzel oder Klick auf einen Hinweis in der Seite, falls es ihn gibt); sein Ergebnis wird nur dort gezeigt, und geschrieben wird erst, wenn der Nutzer eine Aktion wählt.
  4. **Was das Popup zeigt** für ein offenes Absenden (die erfassten Werte bleiben höchstens 5 Minuten im Speicher, dann wird das Badge entfernt). „Das abgeschickte Passwort“ ist im Passwort-ändern-Formular das neue, sonst das Passwort.
     - **Gesperrter Tresor:** Das Popup bittet zuerst ums Entsperren und zeigt dann, was unten zutrifft.
     - **Schon gespeichert:** Benutzername und Passwort gleichen denen eines Items, das für diesen Origin ein Treffer ist (ohne Benutzernamen: das Passwort gleicht dem eines Treffer-Items) → es sagt, dass der Login schon gespeichert ist, und bietet weder Speichern noch Aktualisieren an.
     - **Aktualisieren:** nur für ein Item, das für diesen Origin ein Treffer ist, erkannt am abgeschickten Benutzernamen oder, im Passwort-ändern-Formular, am abgeschickten aktuellen Passwort, wenn das abgeschickte Passwort vom gespeicherten abweicht; nie für ein „Verwandt“- oder „Kein Bezug“-Item.
     - **Speichern:** sonst, für diesen Origin.
     - **Wiederverwendungs-Warnung:** Gleicht das abgeschickte Passwort dem eines gespeicherten Items, von dessen URIs keine für diesen Origin ein Treffer ist, nennt das Popup dieses Item und seinen Host und sagt, dass diese Seite nicht diese Site ist und eine Kopie sein kann, bevor irgendetwas geschrieben werden kann; das Speichern- oder Aktualisieren-Angebot hat dann **keine Standard-Aktion** (`Enter` speichert nicht; es braucht eine ausdrückliche Wahl).
  5. **Login-Absenden** (`07` §4.3, SCR-02 Regel 3): ein Absenden mit einem Passwort- oder Neues-Passwort-Wert zusammen mit einem Benutzernamen (aus diesem oder dem vorigen Schritt); außerdem, mit oder ohne Benutzernamen, das Absenden eines Formulars mit genau einem als aktuelles Passwort klassifizierten Feld (beliebig viele Neues-Passwort-Felder; nie ein als `card-cvv` oder als Einmalcode klassifiziertes Feld), mit einem Wert darin — ein Formular zur erneuten Anmeldung („sudo“), das nur das aktuelle Passwort verlangt, ein Profilformular, das das aktuelle Passwort verlangt, oder ein Passwort-ändern-Formular (dann mit Neues-Passwort-Werten). Ohne Benutzernamen erkennt das Popup Items nur am Passwort: das abgeschickte Passwort gleicht dem eines Treffer-Items → „schon gespeichert“; dem eines Items, das kein Treffer ist → Wiederverwendungs-Warnung; ein Aktualisieren nur im Passwort-ändern-Formular, für das Treffer-Item, dessen Passwort dem abgeschickten aktuellen Passwort gleicht; sonst ein Speichern, dessen Benutzernamen der Nutzer einträgt.
  6. **Tests.** E-06, T-03/T-03b und T-04 prüfen diese Regel: Auf einer gegebenen Seite ergeben per Skript gesetzte und abgeschickte Kandidaten (das gespeicherte Passwort eines anderen Items, das eines Treffer-Items, ein zufälliges Passwort) und dieselben Werte mit vertrauenswürdiger Eingabe dasselbe Badge, denselben Hinweis in der Seite (falls es ihn gibt) und dasselbe Verhalten bei Fokus, Zeit, DOM, Netz und Speicher; nur der Inhalt des Popups, nachdem der Nutzer es geöffnet hat, darf sich unterscheiden (Beobachtungsgrößen und Toleranz: SCR-03, T-04).
- IP-Adressen und `localhost`: nur `exact`.
- Punycode: Vergleich in A-Label-Form; die UI zeigt bei Hosts mit Nicht-ASCII-Zeichen zusätzlich die A-Label-Form.
- Benutzerdefinierte **gleichwertige Domains** (z. B. `example.de` = `example.com`) liegen im Kontotresor. Eine mitgelieferte Liste gibt es in v1 nicht.
- Android (Welle B): `app_links[] = { package, cert_sha256, verified_by: assetlinks|user }`.

## 7. Geräte, Pairing, Anmeldung

### 7.1 Pairing (das vorhandene Gerät beginnt)
1. **Vorhandenes, entsperrtes Gerät:** „Gerät hinzufügen“ erzeugt ein **Pairing-Geheimnis** `ps` (20 Byte Zufall, verlässt nie den Server-Weg) und zeigt den **Pairing-Link** als Text und QR: `passreach:pair?u=<Server-URLs>&f=<Server-Fingerprint>&a=<account_id>&g=<Genesis-Hash>&s=<ps in Base32>`. Es legt per `POST /v1/pairing` ein Postfach `pairing_id = H("passreach/v1/pairing-id" ‖ 0x00 ‖ ps)[0..16]` an (10 Minuten, einmalig) und wartet.
2. **Neues Gerät:** Nutzer fügt den Link ein oder scannt ihn. Das Gerät pinnt Server und Genesis-Hash, erzeugt `DK_sig`/`DK_kem` und legt `{device_id, dk_sig_pub, dk_kem_pub, name, platform, mac}` ins Postfach, mit `mac = HMAC-SHA-512(HKDF(ps, "passreach/v1/pairing/mac", 64), [suite, "pairing-mac", device_id, dk_sig_pub, dk_kem_pub, name, platform])` (SCR-01: `device_id` ist mit-authentisiert, ADR 0114).
3. **Vorhandenes Gerät** prüft den MAC (damit stammen die Schlüssel sicher vom Inhaber des Links). Beide Geräte zeigen die **Sicherheitsnummer**: 6 Wörter aus `H("passreach/v1/sas" ‖ 0x00 ‖ [suite, "sas", ps, dk_sig_pub, dk_kem_pub, Genesis-Hash, account_id])`. Der Nutzer bestätigt auf **beiden** Geräten, und beide Bestätigungen wirken (SCR-08, ADR 0124): Das neue Gerät legt seine Entscheidung als `PairingConfirm {accept, mac}` per `PUT /v1/pairing/{id}/confirm` ins Postfach (`mac` = HMAC mit demselben Schlüssel über `[suite, "pairing-confirm", pairing_id, hello_mac, accept]`). Das vorhandene Gerät verlangt für die Freigabe das **Master-Passwort** (SCR-08, ADR 0126; strenger als die frühere Fassung, die nur ein entsperrtes Gerät verlangte), wartet danach auf die Entscheidung des neuen Geräts, prüft deren MAC und übergibt nur bei `accept = true`; ein „Nein“, ein falscher MAC oder der Ablauf des Postfachs brechen ab, ohne dass etwas übergeben wurde.
4. **Übergabe** (erst nach Schritt 3 auf beiden Geräten): `payload = (URK, ASK, Köpfe von Kette und Tresoren)`. Verschlüsselt wird doppelt gebunden: `k = HKDF(kem_shared_secret ‖ ps, "passreach/v1/seal/pairing")`, `aead_seal(k, aad = PairingTranscript, payload)`; das AAD ist die Transkript-Struktur selbst (`[suite, "pairing-transcript", …, existing_device_id, kem_ct]`), nicht ihr Hash (SCR-01, ADR 0103). Hochgeladen wird `{existing_device_id, kem_ct, sealed}`. Nur wer `ps` **und** den privaten `DK_kem` hat, kann öffnen; nur wer `ps` hat, kann ein Paket erzeugen, das das neue Gerät annimmt. Ein bösartiger Server kann also weder mitlesen noch ein eigenes Konto unterschieben.
5. Das vorhandene Gerät schreibt `device_add`; das neue prüft die Kette ab dem Genesis-Hash aus dem Link und findet sich darin.
Der Link ist ein Geheimnis für 10 Minuten; die Oberfläche sagt das und verdeckt ihn nach dem Kopieren.

### 7.2 Notfallkit-Login (kein anderes Gerät vorhanden)
1. Gerät liest aus dem Kit: Server-URLs, Server-Fingerprint, `account_id`, Genesis-Hash, ASK.
2. `GET /v1/account/bootstrap?account_id=` (ohne Anmeldung, rate-limitiert) liefert Kontokette, Passwort-Umschlag, Schlüssel-Umschlag. Das Gerät prüft die Kette ab Genesis und die Umschlag-Hashes (§3.1), rechnet Argon2id, öffnet beide Umschläge.
3. `POST /v1/auth/emergency-kit {account_id, k_auth}` → `enroll_token` (5 Minuten), das genau ein `POST /v1/account/chain` mit `device_add_recovery` erlaubt (signiert mit dem aktuellen `IK_sig`). Vergleich des Verifiers in konstanter Zeit; unbekannte `account_id` ergibt dieselbe Antwort `BadCredentials` (kein Konto-Orakel).
4. Danach normale Geräteanmeldung und Snapshot. Hinweis in der Oberfläche: Bei diesem Weg wird der Tresorstand des Servers ohne Vergleich übernommen.
Die Daten aus Schritt 2 sind ohne ASK wertlos (256 Bit); deshalb dürfen sie ohne Anmeldung abrufbar sein.

### 7.3 Sitzung
- `POST /v1/auth/challenge {device_id}` → `{nonce 32B}` (gültig 60 s, einmalig).
- `POST /v1/auth/device {device_id, nonce, sig}`; signiert wird `[suite, "auth", server_id, device_id, nonce]` (SCR-01) mit Label `passreach/v1/auth` (keine Zeit im signierten Teil). Antwort: `{token 32B, expires_in: 900}`.
- Token im Header `Authorization: PassReach <base64url>`. Der Server speichert nur `H(token)`.
- **Signierte Antworten:** Der Client sendet `PassReach-Nonce` (16 B). Der Server signiert mit Label `passreach/v1/server-response` (SCR-01): `[suite, "server-response", methode, pfad+query, H(request-body), status, H(response-body), nonce]` und sendet `PassReach-Server-Sig`. Auch Fehlerantworten und `GET /v1/server` sind signiert (ADR 0106). Der Client prüft gegen den gepinnten `SRV_sig`; bei Fehler verwirft er die Antwort (Zustand `ServerIdentityMismatch`).
- Ausgenommen von der Antwort-Signatur: Blob-Downloads (durch AEAD und Hash im Item gesichert) und der Ereignisstrom (nur Hinweise; jede Folgeanfrage ist signiert). Snapshots kommen seitenweise, jede Seite ist signiert.
- **Unsignierte 503:** Der Server soll ein globales Signierbudget haben (SCR-03, Korrekturrunden 3 und 4; `spec/api.md` §1.3). Es umfasst jede Antwort, die signiert wird, bevor ein Token authentisiert ist: jede Anfrage an einen unauthentifizierten Endpunkt und jede Anfrage an einen Token- oder Enroll-Endpunkt, die in `spec/api.md` §1.7 Schritt 2–4 beantwortet wird. Darüber beantwortet der Server unauthentifizierte Endpunkte mit unsigniertem `503` und schließt bei jeder anderen solchen Anfrage die Verbindung ohne Antwort. Der Client akzeptiert eine unsignierte Antwort nur, wenn sie `503` ist **und** die Anfrage ohne `Authorization` an einen unauthentifizierten Endpunkt ging; er wertet nichts daraus aus (weder Body noch `Retry-After` über die eigene Wartegrenze hinaus) und versucht es nur später erneut. Jede andere unsignierte Antwort ergibt `ServerIdentityMismatch` (SCR-01).
- **Grenze:** Das Sitzungstoken ist nicht an den TLS-Kanal gebunden. Wer TLS mit gültigem Zertifikat aufbricht, kann ein Token mitlesen und damit Chiffrat abrufen oder gültig signierte Commits des Opfers weiterreichen, aber nichts entschlüsseln und nichts fälschen.

## 8. API v1 (vollständig)

Bodies sind CBOR (`application/cbor`). Fehler: HTTP-Status + `{code: text, detail: text|null}`. Randfälle (Reihenfolge der Prüfungen, Nonce, Größengrenzen, Blättern, Wiederholungen, Fehlerzuordnung) regelt `spec/api.md` §1.7–§1.9 (SCR-03).

| Methode und Pfad | Auth | Anfrage → Antwort | Fehlercodes |
|---|---|---|---|
| `GET /v1/server` | — | → `{server_id, srv_sig_pub, version, min_client, capabilities[], limits{}}` + Signatur | — |
| `GET /v1/health` | — | → `{status, role}` | — |
| `POST /v1/accounts` | Einladung | `{invite_token, genesis_entry, pw_envelope, key_envelope, k_auth, account_vault_genesis, personal_vault_genesis}` → `{account_id}` (SCR-01: erstes Gerät steht im Genesis-Eintrag; Server speichert nur HMAC von `k_auth`) | `InviteInvalid`, `InviteUsed` |
| `POST /v1/pairing` | Token (Bestandsgerät) | `{pairing_id}` → `{}`; höchstens 10 je Stunde und Gerät (ADR 0115) | `RateLimited` |
| `PUT /v1/pairing/{id}/hello` | — (rate-limitiert) | `{device_id, dk_sig_pub, dk_kem_pub, name, platform, mac}` → `{}` (einmalig) | `NotFound`, `Expired`, `AlreadySet` |
| `PUT /v1/pairing/{id}/confirm` | — (rate-limitiert) | `{accept, mac}` → `{}` (einmalig; SCR-08) | `NotFound`, `Expired`, `BadRequest`, `AlreadySet` |
| `GET /v1/pairing/{id}` | — | → `{hello\|null, sealed_payload\|null, confirm?}` | `NotFound`, `Expired` |
| `PUT /v1/pairing/{id}/payload` | Token (Bestandsgerät) | `{existing_device_id, kem_ct, sealed_payload}` → `{}` | `Expired` |
| `GET /v1/account/bootstrap?account_id=&after=` | — (rate-limitiert) | → `{chain[≤500], pw_envelope, key_envelope, head_seq, recovery_envelope\|null}`; Kette seitenweise, der Client blättert bis `head_seq` (SCR-01) | `NotFound`, `RateLimited` |
| `POST /v1/auth/challenge` | — | siehe 7.3 | `UnknownDevice`, `RateLimited` |
| `POST /v1/auth/device` | — | siehe 7.3 | `BadSignature`, `DeviceRevoked`, `ChallengeExpired` |
| `POST /v1/auth/identity-challenge` · `POST /v1/auth/identity` | — | Recovery-Login ohne `k_auth`: Nonce, signiert mit dem aktuellen `IK_sig` (Label `recovery-login`), **plus `recovery_auth` aus dem Recovery-Code**; nur solange ein gültiger Recovery-Umschlag existiert → `enroll_token` (Entwurf, ADR 0116, 0118) | `BadCredentials`, `ChallengeExpired`, `RateLimited` |
| `POST /v1/auth/emergency-kit` | — | `{account_id, k_auth}` → `{enroll_token (5 min)}`; damit genau ein `POST chain` (`device_add_recovery`) erlaubt | `BadCredentials`, `RateLimited` |
| `POST /v1/auth/logout` | Token | → `{}` | — |
| `GET /v1/account` | Token | → `{account_id, chain_head{seq,hash}, vaults[{vault_id, kind, head{counter,hash}, epoch}], quota}` | — |
| `GET /v1/account/chain?after=seq` | Token | → `{entries[]}` | — |
| `POST /v1/account/chain` | Token oder `enroll_token` | `{entry}` → `{seq}`; nimmt auch nachgereichte Einträge an (§4.7) | `ChainConflict`, `BadSignature`, `HeadsStale` |
| `PUT /v1/account/envelope` | Token | `{pw_envelope, k_auth, chain_entry(pw_envelope_hash)}` → `{}` (Passwort ändern; Server speichert nur HMAC von `k_auth`, SCR-01) | `ChainConflict` |
| `PUT /v1/account/rekey` | Token | Rotationsbeginn (§4.8), atomar: `{rotation_begin, identity_rotate, pw_envelope, key_envelope, k_auth, grants[]}` → `{}` (ADR 0118) | `ChainConflict`, `BadSignature`, `HeadsStale` |
| `POST /v1/account/restore` | — (rate-limitiert je Konto und Quelle) | Nachreichen nach Server-Wiederherstellung: `{entries[], pw_envelope?, key_envelope?, recovery_envelope?}` → `{seq}`; die signierten Einträge authentisieren sich selbst (ADR 0120, 0122); mit `device_add_recovery` nur mit Token (SCR-14) | `ChainConflict`, `BadSignature`, `RateLimited` |
| `PUT /v1/account/verifiers` | Token | `{k_auth?, recovery_auth?, pw_envelope_hash?, recovery_envelope_hash?}` → `{}` nach einer Wiederherstellung (ADR 0122); jeder Verifier nennt seinen Umschlag, ein anderer als der gespeicherte wird abgelehnt (SCR-23) | `BadRequest`, `Forbidden`, `ChainConflict` |
| `PUT /v1/account/recovery` | Token | `{recovery_envelope, recovery_set-Eintrag, recovery_auth}` → `{}` (Entwurf, ADR 0116, 0118) | `ChainConflict`, `BadSignature` |
| `GET /v1/account/grants` | Token | → eigener Rotations-Grant, falls vorhanden | — |
| `GET /v1/devices` | Token | → `{devices[{device_id, name, platform, last_seen, revoked}]}` | — |
| `POST /v1/vaults` | Token | `{kind: personal\|shared, genesis_commit, records[]}` → `{}` (SCR-01) | `QuotaExceeded` |
| `GET /v1/vaults/{id}/commits?after=counter&limit=` | Token | → `{commits[], records[≤500], head}`; `records` = je berührtem Item der Record der letzten Op der Seite (SCR-01) | `SnapshotRequired` (410) |
| `GET /v1/vaults/{id}/snapshot?after=` | Token | → `{head_commit, records[≤500], next\|null}`; Cursor exklusiv wie alle anderen, `next` = letzte gelieferte Item-ID (SCR-03) | — |
| `POST /v1/vaults/{id}/commits` | Token | `{commit, records[]}` → `{head}`; nimmt auch nachgereichte Commits an (§4.7) | `HeadMoved` (409), `BadSignature`, `Forbidden`, `StateRootMismatch`, `TooLarge`, `QuotaExceeded` |
| `GET /v1/vaults/{id}/records/{item_id}/{revision}` | Token | → `{record}` (Basis nachladen) | `Gone` |
| `POST /v1/blobs` · `PUT /v1/blobs/{id}/chunks/{n}` · `POST /v1/blobs/{id}/complete` | Token | Upload in 4-MiB-Chunks, Abschluss mit SHA-512 | `TooLarge`, `HashMismatch` |
| `GET /v1/blobs/{id}` (Range) | Token | → Bytes | `NotFound` |
| `GET /v1/events` | Token | SSE: `event: vault` `data: {vault_id, counter}` · `event: chain` · `event: ping` alle 25 s | — |
| `GET /v1/audit?after=` | Token | → `{events[]}` | — |
| Phase 4: `GET/POST /v1/vaults/{id}/members`, `GET/POST /v1/vaults/{id}/grants`, `GET /v1/contacts/{account_id}` | Token | Mitglieder-Log, Schlüssel-Grants, Visitenkarte | — |

Rate-Limits (Standard, konfigurierbar): unauthentifiziert 30/min je Quelle, ausgenommen die unauthentifizierten `auth/*`-Endpunkte und `POST /v1/account/restore`: sie sind **nur** je **Paar (Gerät bzw. Konto, Quelle)** begrenzt, 10/min mit exponentieller Sperre bis 15 min (so kann allein das Teilen einer Quelle — Subnet-Router, derselbe Rechner, Reverse-Proxy — niemandem erlauben, ein Gerät auszusperren; wer die Quelle teilt und die `device_id` bzw. `account_id` kennt — die Kette ist über Bootstrap lesbar —, kann es: Restrisiko, `spec/threat-model.md` §7); der Zustand der Paar-Limits ist begrenzt, und Verdrängen hebt nie eine Sperre auf; authentifiziert 600/min je Gerät. Anfragen, deren Token die Authentisierung nicht besteht, zählen in einen eigenen Fehlschlag-Topf je Quelle (30/min); solange eine Quelle darüber liegt, bekommen nur solche Anfragen `429` statt `401`; eine Anfrage mit gültigem Token trifft nie ein Limit je Quelle. Bekommt ein Client an einem Token-Endpunkt `429`, obwohl er unter seinem eigenen Limit je Gerät liegt, verwirft er sein Sitzungstoken und meldet sich neu an (`auth/challenge`, `auth/device`; nur je Paar begrenzt), bevor er wiederholt, höchstens einmal je Episode: Bekommt die Anfrage mit dem frischen Token wieder `429`, wartet der Client `Retry-After` mit Back-off und meldet sich erst wieder neu an, nachdem eine Token-Anfrage gelungen ist; dasselbe Back-off gilt nach Transportfehlern (SCR-03, Korrekturrunden 2 bis 4; `spec/api.md` §1.6). Die Rate-Limits begrenzen die Signierlast nicht, denn auch jede `429` ist signiert; das tut nur ein globales Signierbudget, das der Server haben SOLL (`spec/api.md` §1.3); ist es erschöpft, bekommt jede Anmeldung `503` (Restrisiko, G5).
**Quelle** ist die Adresse der Gegenstelle. Hinter `tailscale serve` (Einstellung `trusted_proxy = "tailscale-serve"`, nur wirksam für Verbindungen über den Unix-Socket) wird sie aus `X-Forwarded-For` gelesen; in allen anderen Fällen wird dieser Header ignoriert.

## 9. Label-Register

`aead/enc` · `aead/commit` · `pw-root` · `unlock` · `server-auth` · `account-vault` · `chain` · `commit` · `auth` · `sas` · `pairing-id` · `pairing/mac` · `identity` · `seal/pairing` · `seal/rekey` · `seal/vault-key` · `seal/recovery` · `server-response` · `sigil` · `home-seal` · `export` · `release` · `pin-unlock` · `local-index`

Ergänzt durch SCR-01 (ADR 0108): `device-keys` · `prf-unlock` · `kit-check` · `member-log` · `vault-grant` · `contact-card`. Ergänzt durch SCR-06/SCR-08: `hold-check`. SCR-22: `vault-root` · `vault-key` · `vault-commitment` statt `account-vault`. `seal/recovery` ist ein HKDF-Label für den symmetrischen Recovery-Umschlag, kein `seal_to` (ADR 0111).

Jedes Label ist mit `passreach/v1/` präfixiert. Ein neues Label erfordert einen Eintrag in `spec/labels.md`; CI prüft, dass kein Label doppelt vergeben ist.

## 10. Lokale Speicher und Plattform-Schnittstellen

`pr-client` ist plattformneutral und bekommt beim Start drei Schnittstellen:

| Trait | Nativ (CLI, später Android) | WASM (Extension) |
|---|---|---|
| `Store` (async Key-Value mit Transaktionen: Tabellen `meta`, `records`, `commits`, `outbox`, `bases`, `blobs`) | SQLite (`rusqlite`), Datei `~/.local/share/passreach/<account>/store.db` bzw. plattformüblich | IndexedDB über `wasm-bindgen`-Adapter |
| `Transport` (`request(method, path, headers, body) -> response`, `events() -> Stream`) | `reqwest` + `rustls` ≥ 0.23.48 + `aws-lc-rs`, eigene Vertrauensanker/Pins möglich | `fetch` und `EventSource` des Browsers |
| `Platform` (`random`, `now`, `secure_slot_get/put/delete`, `session_get/put/delete`, `hold_*`, `pepper_*`, `hold_kind`, `argon2_hint`) | OS-Keychain optional; `session_*` = Prozessspeicher; kein `hold_*`/`pepper_*` | `secure_slot_*` = `storage.local` (ASK, `PrfSlot`; ohne Plattformschutz, SCR-06 Nr. 7); `session_*` = `storage.session` (nur Standard-Zugriffsebene); Chrome: `hold_*`/`pepper_*` = Offscreen-Dokument über `Client.postMessage`/`MessagePort`; Firefox: keine (`KeepaliveOnly`) |

**Schlüsselhaltung in der Extension (F-03g, ADR 0310, SCR-06; eingearbeitet durch SCR-08).** Neue Trait-Methoden: `session_get/put/delete(name)` (flüchtig, überlebt Hintergrund-Neustarts), `hold_get/put/delete(name)` (zweite Hälfte außerhalb des Hintergrunds; nur Chrome), `pepper_new() -> id`, `pepper_derive(id, ikm) -> K_pin`, `pepper_confirm()`, `pepper_wipe()` (nur Chrome), `hold_kind() -> Offscreen | KeepaliveOnly | Process`. Der Kern teilt (`B` zufällig, `A = URK ⊕ B`, `hold_id`, `check` mit Label `hold-check`), stellt nur bei passendem `hold_id`, Dokument-ID und `check` wieder her und meldet sonst *gesperrt* (löscht A und B). Bei `KeepaliveOnly` (Firefox, Chrome-Fallback) hält er den URK nur im Speicher; die Plattform ruft während entsperrt alle 20 s eine Extension-API auf. Ein Wächter-Takt (20 s) sperrt bei Lücke > 60 s oder Uhrenabweichung > 10 s (Schlaf). Einzelheiten: `spec/protocol.md` §11.2–§11.5.

Der lokale Suchindex wird beim Entsperren im Speicher aufgebaut und nicht persistiert (10 000 Items in < 300 ms als Ziel; sonst verschlüsselt persistieren unter Label `local-index`, höchstens 64 MiB Klartext; SCR-01).

### 10.1 Entsperren in der Extension
| Weg | Mechanik | Gilt bis |
|---|---|---|
| Master-Passwort | Argon2id → Umschlag → URK | immer möglich |
| **PIN** — **wird in dieser Version nicht angeboten** (Entscheidung des Eigentümers 2026-12-22, SCR-12; Abweichung von Ziel Z8, SCR-06 offener Punkt 2). Falls angeboten: mindestens 8 Ziffern oder eine Passphrase aus mindestens 4 Wörtern; Einrichten und Ändern verlangt das Master-Passwort | URK liegt mit `aead_seal(K_pin, …)` **nur in `storage.session`**, nie auf der Platte; `K_pin = HKDF(Argon2id(PIN, m=64 MiB), salt = Pepper \| leer, "passreach/v1/pin-unlock")`. Chrome: Pepper nur im Offscreen-Dokument; Firefox: ohne Pepper. Fehlversuchszähler im Eintrag, vor jedem Versuch geschrieben; ein Versuch zugleich; 5 Fehlversuche löschen den Eintrag. Schützt vor Zugriff am laufenden Browser; nicht vor Auslesen des Arbeitsspeichers am entsperrten Gerät (N1), nicht vor Skript in einer Extension-Seite und nicht vor einem Speicherabbild des Geräts, solange der Tresor mit PIN-Eintrag gesperrt ist (etwa bei Bildschirmsperre; A7, Ziel Z8): Das Abbild enthält den Eintrag und in Chrome auch den Pepper; die PIN ist dann offline zu raten (8 Ziffern: ≈ 115–230 Kern-Tage) | Browser-Neustart, Update, volle Sperre, „PIN vergessen“ oder 5 Fehlversuche; danach Master-Passwort |
| **Passkey/Touch ID (PRF)** (**wird in dieser Version nicht angeboten**, Entscheidung des Eigentümers 2026-12-22, SCR-12; Format reserviert; Einrichten verlangt das Master-Passwort) | WebAuthn-PRF mit Server-Hostname als RP-ID; `HKDF(PRF-Ausgabe, "passreach/v1/prf-unlock")` wrappt den URK in einer `PrfSlot`-Struktur in `storage.local` (SCR-01, ADR 0109) | bis zum Entfernen des Passkeys; alle 14 Tage zusätzlich Master-Passwort |
| Automatisch gesperrt | nach Leerlauf (Standard 15 min; Erkennung über `idle`-API, Mindestwert 15 s), bei Systemsperre (Firefox meldet sie nicht: Lücke bis zur Leerlaufschwelle), nach Ruhezustand (Wächter-Takt), beim Browser-Start | — |

## 11. Notfallkit
Anzeigen, Drucken oder Exportieren des Notfallkits verlangt das Master-Passwort und schreibt einen Eintrag `EmergencyKitShown` ins Sicherheitsprotokoll des Nutzers (SCR-08, ADR 0126). Erzeugt als **druckbare HTML-Seite** (Extension: eigener Tab mit Druckdialog; CLI: Datei `passreach-notfallkit.html` und Textausgabe). Keine PDF-Bibliothek. Inhalt: Server-Adressen, Server-Fingerprint, Account-ID, Account Secret Key (als QR und in 13 Vierergruppen Base32 mit Prüfsumme), Genesis-Hash, Linien zum handschriftlichen Eintragen des Master-Passworts, Kurzanleitung. Die Datei wird nie automatisch gespeichert; der Nutzer bestätigt „gedruckt/sicher verwahrt“.
