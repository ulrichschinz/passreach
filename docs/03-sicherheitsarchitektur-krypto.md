# 03 — Sicherheitsarchitektur und Kryptografie

> **Hinweis:** `08-protokoll-praezisierung.md` konkretisiert dieses Dokument und hat bei Widerspruch Vorrang. Dort neu oder geändert: Commit-Kette statt Einzel-Signaturen (§5/§6), Kontokette mit Gerätesignaturen und Schlüssel-Umschlag, Pairing mit Pairing-Geheimnis, Notfallkit-Login, Rotation als wiederaufnehmbarer Ablauf, „Server im Rückstand“, feste Argon2id-Parameter mit p = 1, Entsperrwege der Extension, signierte Antworten.

Dieses Dokument ist die **normative Grundlage** für die spätere Protokollspezifikation (`spec/`, Arbeitspaket F-02). Es legt die Konstruktionen fest; Byte-Formate, CDDL-Schemas und Testvektoren entstehen in der Spezifikationsphase. Verweise in eckigen Klammern beziehen sich auf das Bedrohungsmodell (`02`) und die Recherche (`research/02`, `research/05`).

---

## 1. Leitprinzipien

1. **Der Server ist ein untrusted Speicher.** Der Client übernimmt nichts, was er nicht kryptografisch prüfen kann. [Z2, Z3]
2. **Hybrid überall, wo Daten länger als eine Sitzung leben.** Klassisch + PQ, jeweils so kombiniert, dass das Ergebnis nicht schwächer ist als die stärkere Komponente. [Z5]
3. **Eine Suite pro Version, kein Legacy.** Jede Chiffrat- und Signaturstruktur trägt eine Suite-ID, die im AAD bzw. in der signierten Nachricht gebunden ist. Ausgemusterte Suiten haben keinen Decryptor mehr, außer in einem expliziten, signierten Migrationspfad. [Z12, BW10–12]
4. **Fail closed.** Jeder Entschlüsselungs- oder Signaturfehler ist ein sichtbarer Fehler, nie ein leeres Feld. [research/02 Regel 7]
5. **Domänentrennung.** Jeder abgeleitete Schlüssel, jede Signatur und jedes AEAD trägt ein festes Label `passreach/v1/<zweck>`.
6. **Schlüssel verlassen den Rust-Kern nicht.** UI-Schichten arbeiten mit Handles und IDs; Klartext geht nur für Anzeige und Ausfüllen hinaus.
7. **Kein selbst erfundenes Primitive.** Nur standardisierte Primitive (FIPS, RFC). Eigener „Klebe-Code“ (Kombinierer, Commitment) wird minimal gehalten, gegen Drafts mit Testvektoren gebaut und extern begutachtet.

---

## 2. Krypto-Suite `PR1` (Version 1)

Gewählt ist **NIST-Stufe 5** mit **P-384** als klassischem Bein. Begründung (research/05 §12):
- Größe und Rechenzeit spielen für einen privaten Tresor kaum eine Rolle.
- Laut CNSA 2.0 und CIRG-Empfehlung (nach den Gitterpapieren vom 30.11.2026) soll man die höchste unterstützte Stufe wählen.
- Das NSA-Advisory vom 02.12.2026 lässt offen, ob 256-Bit-Kurven geschwächt sind; P-384 erhält die klassische Absicherung.

| Zweck | Konstruktion | Rust-Crate (Kandidat) | Fallback / Test-Orakel |
|---|---|---|---|
| Passwort-KDF | **Argon2id v1.3**; kalibriert, ein Parametersatz je Konto, m zwischen 64 und 256 MiB, t ≥ 3, **p = 1** (Extension-Worker haben keine Threads; Details `08` §3.1); 32 B Zufalls-Salt | `argon2` 0.6 | — (kein PBKDF2) |
| Schlüsselableitung | **HKDF-SHA-512** mit festen Labels | `hkdf`, `sha2` | — |
| Symmetrische Verschlüsselung, Key-Wrap | **XChaCha20-Poly1305** (192-Bit-Nonce zufällig) + **Key-Commitment** (HKDF-abgeleiteter Commitment-Tag im Header, geprüft vor dem Entschlüsseln) | `chacha20poly1305` 0.11 | AES-256-GCM-SIV (`aes-gcm-siv`), falls BSI-Konformität gefordert wird (siehe Entscheidung D-07) |
| Hybrider KEM (Schlüssel an Geräte/Personen) | **ML-KEM-1024 + ECDH-P-384**, kombiniert nach `draft-irtf-cfrg-hybrid-kems` (Konstruktion MLKEM1024-P384), eingebettet in **HPKE Base Mode** (KDF HKDF-SHA-512, AEAD **ChaCha20-Poly1305** (HPKE-ID 0x0003), denn HPKE kennt kein XChaCha20); `info` bindet Suite, Empfänger-Key-ID und Zweck | `ml-kem` 0.3.7 **oder** `libcrux-ml-kem` (Vorab-Test K-01), `p384`, `hpke` 0.15 | X-Wing (ML-KEM-768 + X25519) für Interop |
| Hybride Signatur | **Composite ML-DSA-87 + ECDSA-P-384 (SHA-512)** nach RFC 10073; beide müssen gültig sein; ML-DSA „hedged“ | `ml-dsa` 0.1.3, `p384`/`ecdsa` ≥ 0.17.1; Composite-Glue selbst (K-02) | Fallback MLDSA87-ECDSA-P521; `libcrux-ml-dsa` als Differential-Orakel |
| Langlebige Wurzel (Release-Root) | **SLH-DSA-SHA2-256s** (zustandslos, hashbasiert), offline | `slh-dsa` 0.2 | — |
| Hash | **SHA-512** (gekürzt auf 32 Byte, wo Strukturen einen Hash tragen); SHA3/SHAKE nur innerhalb der PQ-Primitive | `sha2`, `sha3` | — |
| Zufall | OS-CSPRNG (`getrandom`); im Browser `crypto.getRandomValues` über `getrandom/wasm_js` | `rand_core`, `getrandom` | — |
| Transport | TLS 1.3 mit **X25519MLKEM768** (RFC 10024), klassischer Fallback abgelehnt, wo kontrollierbar; innerhalb des Tailnets zusätzlich WireGuard mit ML-KEM-768 (Tailscale ≥ 1.106.3, nur wenn beide Peers ≥ 1.106) | `rustls` **≥ 0.23.48** + `aws-lc-rs` (Server, CLI, Android; erst ab 0.23.48 ist PQ immer bevorzugt) | Browser: dessen eigenes TLS. SecP384r1MLKEM1024 gibt es in rustls 0.23 noch nicht |

**Krypto-Agilität:**
- Jede Struktur beginnt mit `suite_id` (z. B. `PR1`) und `struct_type`.
- Schlüssel sind mit Algorithmus und Key-ID getaggt.
- Eine Migration bedeutet *Re-Wrap* der Schlüssel, nicht Neuverschlüsselung aller Daten.
- Im KEM-Format ist ein **optionaler zweiter PQ-Anteil aus anderer Mathematik** vorgesehen, etwa HQC nach FIPS-207-Veröffentlichung oder FrodoKEM-1344. Damit wird eine Gitter-Monokultur vermeidbar, ohne das Format zu brechen.

**Reifevorbehalte (research/05 §12) und Umgang damit:**

| Vorbehalt | Maßnahme |
|---|---|
| Keine auditierte Pure-Rust-ML-KEM/ML-DSA; Timing-Fixes am 08./09.12.2026 | Hybrid; Crate hinter Trait `pr_crypto::Kem`/`Sig`; Differentialtests gegen zweite Implementierung; `dudect`-artige Timing-Tests in CI |
| libcrux-Verifikation hat reale ML-DSA-Bugs nicht verhindert (RUSTSEC-2026-0077, -0125) | Nicht blind auf „formal verifiziert“ verlassen; Wycheproof-/ACVP-Vektoren |
| HPKE-PQ und Hybrid-KEM-Drafts noch keine RFCs | Draft-Version in `suite_id` festschreiben (`PR1` = konkreter Draft-Stand); bei RFC-Änderung neue Suite `PR2` |
| Keine Rust-Crate für RFC-10073-Composites | Eigener, kleiner Glue-Code mit RFC-Testvektoren; extern prüfen lassen |
| `p384` (RustCrypto) ist laut eigenem README **nicht auditiert** | P-384 ist nur das klassische Absicherungsbein; die Hauptlast tragen ML-KEM-1024/ML-DSA-87. Differentialtests gegen `aws-lc-rs` (nativ; AWS-LC 4 ist seit 2026-11-19 FIPS-validiert inkl. ML-DSA) |
| `aws-lc-rs` baut nicht für `wasm32-unknown-unknown` | Kern-Krypto ausschließlich mit Pure-Rust-Crates, die überall bauen; `aws-lc-rs` nur für TLS |

---

## 3. Passwort, Account Secret Key und Anmeldung

### 3.1 Zwei Faktoren für die Schlüsselableitung (2SKD)

Jedes Konto hat neben dem Master-Passwort einen **Account Secret Key (ASK)**: 256 Bit Zufall, erzeugt auf dem ersten Gerät. Er liegt auf jedem gepairten Gerät und im ausgedruckten **Notfallkit**, **nie** auf dem Server. Das Konzept ähnelt dem Secret Key von 1Password.

```
argon_out = Argon2id(password_nfkc, salt_32B, params)            # params aus authentisiertem Umschlag (3.2)
root_pw   = HKDF-SHA-512(ikm = argon_out, salt = ASK,
                         info = "passreach/v1/pw-root" ‖ account_id)
K_unlock  = HKDF-Expand(root_pw, "passreach/v1/unlock", 32)        # öffnet den Passwort-Umschlag
K_auth    = HKDF-Expand(root_pw, "passreach/v1/server-auth", 32)   # nur für Geräte-Neuanmeldung (3.3)
```

**Wirkung:**
- Ein gestohlener Server-Datenbestand erlaubt **keinen** Offline-Angriff auf das Passwort, denn ohne die 256 Bit des ASK ist jede Rateprobe wertlos. [Z4, BW07]
- Das Passwort schützt zusätzlich gegen Gerätediebstahl, wenn der ASK lokal liegt.
- Preis: Ein neues Gerät braucht den ASK, entweder über Pairing mit einem vorhandenen Gerät (§7.3) oder durch Abtippen/Scannen aus dem Notfallkit. Entschieden am 2026-12-10: ASK wird eingeführt (D-03).

### 3.2 Authentisierter Passwort-Umschlag

Der **User Root Key (URK)** wird mit `K_unlock` gewrappt. Der Kopf des Umschlags ist vollständig im AAD gebunden:

```
PasswordEnvelope = {
  suite_id, struct_type = "pw-envelope", account_id,
  kdf = { alg: "argon2id-v13", m_kib, t, p }, salt, created_at, envelope_version,
  commit_tag,                                       # Key-Commitment
  nonce, ciphertext = AEAD(K_unlock, URK, aad = canonical(header))
}
```

Der Client prüft **vor** jedem Netzwerkschritt, der aus dem Passwort Abgeleitetes verlässt:
1. Die Parameter liegen über der fest einkompilierten Untergrenze.
2. Die Parameter liegen über dem **höchsten bisher lokal gesehenen Wert** für dieses Konto.
3. Der Umschlag lässt sich öffnen.

Erst dann wird `K_auth` überhaupt verwendet. Ein Server, der Parameter manipuliert, erzeugt nur einen Entschlüsselungsfehler. [BW07]

Der Hash des Umschlag-Kopfs steht zusätzlich in der signierten Kontokette (§7.1). Eine Passwortänderung ist damit ein signiertes Ereignis.

### 3.3 Anmeldung am Server

| Situation | Verfahren |
|---|---|
| **Bekanntes Gerät** (Normalfall) | Challenge-Response mit dem hybriden Geräteschlüssel `DK_sig`: Der Server sendet eine Nonce; das Gerät signiert `("passreach/v1/auth", server_id, device_id, nonce)`. Ergebnis ist ein opakes Sitzungstoken (256 Bit, 15 min, an das Gerät gebunden), erneuert durch erneute Signatur. Keine Passwortübertragung. |
| **Neues Gerät per Pairing** | Ein vorhandenes Gerät bestätigt das neue Gerät (§7.3) und trägt es in die Kontokette ein. Kein Passwort geht an den Server. |
| **Neues Gerät per Notfallkit** (kein anderes Gerät verfügbar) | Das Gerät leitet `K_auth` ab (benötigt ASK + Passwort) und sendet `K_auth`. Der Server speichert nur `verifier = HMAC-SHA-512(server_pepper, K_auth)`, denn `K_auth` hat bereits 256 Bit Entropie. Danach registriert sich das Gerät mit eigenem Schlüssel; die Kette verlangt eine Signatur mit dem Identitätsschlüssel, den das Gerät erst nach Öffnen des Umschlags besitzt. |

**Alternative OPAQUE** (aPAKE, Crate `opaque-ke`, RFC 9807): Der Server sähe nie einen vom Passwort abgeleiteten Wert. Wegen des ASK bringt das hier wenig Zusatznutzen, kostet aber Komplexität, und die OPRF-Gruppe ist klassisch. Deshalb nicht in v1; als Option in D-04 festgehalten.

### 3.4 Kein serverseitiges 2FA im klassischen Sinn
Die Gerätebindung (Geräteschlüssel), der ASK und das Passwort bilden zusammen bereits mehrere Faktoren. Es gibt daher **keine serverseitig gespeicherten TOTP-Seeds** für das PassReach-Login selbst; Bitwarden speichert diese im Klartext. Optional später: WebAuthn/Passkey-PRF zum Entsperren (§11).

---

## 4. Schlüsselhierarchie

```
             Master-Passwort ─┐            ┌─ Account Secret Key (ASK, 256 Bit, Notfallkit + Geräte)
                              ▼            ▼
                Argon2id ──► HKDF(ASK) ──► K_unlock ──AEAD──┐            K_auth ──► Server-Verifier
                                                             ▼
                                              ┌── User Root Key (URK, 256 Bit Zufall) ──┐
                                              │  (zusätzlich gewrappt: pro Gerät lokal  │
                                              │   via Keystore/WASM-Speicher; optional  │
                                              │   via Recovery-Code)                    │
            ┌─────────────────────────────────┼──────────────────────────┬──────────────┘
            ▼                                 ▼                          ▼
  Identitätsschlüssel (gewrappt mit URK)   Persönliche Vault Keys    Kontakt-Pins, lokale
  IK_sig: ML-DSA-87+ECDSA-P384             VK_personal (aus URK)     Einstellungen (verschl.)
  IK_kem: ML-KEM-1024+P-384                       │
            │                                     ▼
            │ signiert Kontokette          Item Key (pro Item, 256 Bit, einmalig je Revision)
            │ (Geräte, Umschlag-Hash,             │
            │  Sicherheitsstand)                  ├──► Item-Objekt (AEAD, alle Felder + Metadaten)
            ▼                                     └──► Attachment Key ──► Anhang (STREAM-AEAD)
  Geräteschlüssel pro Gerät
  DK_sig (Composite), DK_kem (Hybrid-KEM)
  ← zertifiziert durch IK_sig in der Kontokette

  Geteilte Tresore: VK_shared wird per hybridem KEM an IK_kem jedes Mitglieds gewrappt
                    und vom Einladenden mit IK_sig signiert (§8)
```

**Regeln:**
- Key-Wrapping-Keys (URK, VK) verschlüsseln nur Schlüssel, Inhaltsschlüssel (Item Keys) nur Inhalte. [Regel 19]
- Item Keys werden pro Revision neu erzeugt. Eine Nonce-Wiederverwendung über Revisionen ist damit ausgeschlossen, und alte Revisionen bleiben unabhängig.
- Wenn Sender und Empfänger derselbe Nutzer sind (Gerät ↔ eigenes Konto), wird **symmetrisch** gewrappt; asymmetrisch nur über Personen- oder Gerätegrenzen. [Regel 13]

---

## 5. Item-Verschlüsselung

Verbindliche Strukturen: `08` §4.1 und §5. Zusammenfassung:

- Jedes Item ist **ein** AEAD-Objekt (`Record`). Der Server sieht nur: Tresor-ID, Item-ID, Revision, Art (Item oder Löschmarke), Epoche, gepolsterte Größe.
- Der Item-Schlüssel wird je Revision neu erzeugt und mit dem Vault Key gewrappt. Das AAD bindet Suite, Tresor, Item, Revision, Art und Epoche. Damit gibt es kein Feldvertauschen, kein Verschieben zwischen Items oder Tresoren und keinen Revisionstausch. [BW05]
- Typ, Name, Adressen, Tags, Favorit, Re-Prompt, Zeitstempel, Anhangsliste: alles liegt verschlüsselt und authentisiert im Objekt. [BW04]
- **Padding** auf feste Größenstufen (`08` §2), damit Typ und Feldzahl nicht an der Länge erkennbar sind.
- **Keine Netzwerkzugriffe aus Inhalten:** keine Favicon-Abfragen. Stattdessen berechnete Siegel (`09` §5). [BW06]
- Das innere Schema ist offen: unbekannte Felder bleiben erhalten, damit ältere Clients nichts zerstören.
- **Anhänge:** eigener 256-Bit-Schlüssel je Anhang, Verschlüsselung in 64-KiB-Chunks (STREAM: Zähler und Schluss-Markierung in der Nonce). Abschneiden und Umsortieren werden erkannt. Name und Größe liegen im Item.

---

## 6. Commit-Kette und Rollback-Schutz

Verbindliche Regeln: `08` §4. Zusammenfassung:

- Jeder Tresor ist eine **lineare Hash-Kette signierter Commits**. Ein Commit nennt Vorgänger-Hash, Zähler, die geänderten Items mit dem Hash ihres Records und den `state_root` über den gesamten Tresorzustand. Signiert wird er vom schreibenden Gerät.
- Der Server nimmt einen Commit nur an, wenn er auf dem aktuellen Kopf aufsetzt. Gleichzeitige Schreiber führen im Client zusammen und versuchen es erneut.
- Clients merken sich Zähler und Hash des letzten Kopfes. Sie erkennen damit:
  - **Rollback** (Kopf mit kleinerem Zähler),
  - **Fork** (anderer Hash bei gleichem Zähler),
  - **Weglassen und Einschleusen** (Kette lückenhaft oder `state_root` passt nicht),
  - **Commits widerrufener Geräte** (Zähler über dem beim Widerruf festgehaltenen Stand).
- Einzelne Records tragen keine eigene Signatur. Ihre Echtheit folgt aus dem AEAD unter dem Vault Key (nur Mitglieder können Records erzeugen) und aus ihrem Hash im signierten Commit.
- Jeder Verstoß führt zum Zustand „Server nicht vertrauenswürdig“: Es wird nichts mehr übernommen, der lokale Stand bleibt nutzbar.
- **Neues Gerät ohne lokalen Zustand:** Laut ETH-Studie ist vollständiger Rollback-Schutz ohne Dritte oder lokalen Zustand unmöglich. Deshalb überträgt das Pairing (§7.3) die bekannten Köpfe aller Tresore. Nur beim Notfallkit-Login ohne Zweitgerät vertraut das Gerät beim ersten Sync dem Server und zeigt das an.
- **Grenze:** Der Server kann alle neuen Daten zurückhalten (Einfrieren). Mehrere eigene Geräte bemerken das, weil jedes seinen letzten Kopf kennt; die Oberfläche zeigt „zuletzt bestätigt von Gerät X“.

---

## 7. Identität, Geräte und Server

### 7.1 Kontokette (signiertes Append-only-Log)

```
Eintrag n = { suite_id, account_id, seq = n, prev_hash = H(Eintrag n-1), type, payload, time, signer } + Signatur eines gültigen Geräts (Regeln: 08 §3.3)
Typen: genesis (IK_sig_pub, IK_kem_pub, suite) | device_add (Gerätezertifikat: device_id, DK_sig_pub,
       DK_kem_pub, Name, Plattform) | device_revoke | pw_envelope_hash | security_state (min_suite,
       Flags) | identity_rotate (neuer IK, signiert von altem UND neuem) | recovery_set | recovery_revoke
```

- Der **Genesis-Hash** ist der Anker. Er steht im Notfallkit und im Pairing-QR-Code und wird bei jeder Verifikation geprüft.
- **Kontoanlage:** Der Genesis-Eintrag und die ersten Schlüssel werden vom Client erzeugt und signiert, bevor der Server sie sieht. Hintergrund: Die ETH-Studie zeigt bei 1Password, dass ein Secret Key allein nur die Klasse „Passwort raten“ beseitigt. Gegen untergeschobene Schlüssel bei neuen Konten und geteilten Tresoren hilft nur Schlüssel-Authentisierung (research/02 §7.2.1).
- Clients akzeptieren nur Geräte, Umschlag-Hashes und Sicherheitsstände, die in der Kette stehen. Der **Server kann keine Geräte hinzufügen** und keine Sicherheitsfunktionen abschalten. [Z3, BW10]
- `security_state` ersetzt servergesteuerte Feature-Flags. Ein Client weigert sich, unterhalb des dort signierten Mindeststands zu arbeiten.
- Später möglich: Key-Transparency-Log für Fremdprüfung, etwa ein von Familienmitgliedern gegengezeichneter Kettenkopf.

### 7.2 Server-Identität
- Der Server hat einen eigenen hybriden Signaturschlüssel `SRV_sig`, erzeugt bei der Installation.
- Clients **pinnen** dessen Fingerprint beim ersten Kontakt (Einladungs-QR-Code oder manueller Fingerprint-Vergleich).
- Der Server signiert jede Sync-Antwort (Kettenkopf, Tresor-Sequenzen, Zeit, Request-Nonce). So erkennt der Client einen falschen Server, auch wenn TLS gültig aussieht, etwa bei einem missbräuchlich ausgestellten `ts.net`-Zertifikat. [Z6, A3]
- Hinweis: Selbst ein falscher Server kann ohnehin nichts entschlüsseln. Die Pinnung verhindert Verwirrung, Phishing nach Gerätecodes und Denial-of-Service-Tricks.

### 7.3 Pairing eines neuen Geräts
Verbindlich: `08` §7.1. Kurzfassung: Das **vorhandene** Gerät erzeugt einen Pairing-Link mit Server-Adresse, Server-Fingerprint, Genesis-Hash und einem Pairing-Geheimnis, das der Server nie sieht. Das neue Gerät weist damit seine Schlüssel aus; beide zeigen eine Sicherheitsnummer, die auf beiden bestätigt wird. Das Übergabepaket (URK, ASK, bekannte Köpfe) ist an das Geheimnis **und** den Geräteschlüssel gebunden. Ein bösartiger Server kann weder mitlesen noch ein fremdes Konto unterschieben.

### 7.4 Geräte widerrufen und Rotation
Verbindlich: `08` §3.3 und §4.8.
- `device_revoke` steht in der Kette und hält die Köpfe aller Tresore fest. Das widerrufene Gerät kann danach weder Kette noch Tresore fortschreiben; der Server verweigert seine Sitzungen sofort.
- Das Gerät **kennt** aber weiterhin die Schlüssel, die es hatte. Der Assistent rotiert deshalb standardmäßig: neue Identitätsschlüssel, neuer URK, neuer ASK, neue Vault Keys (aus dem neuen URK abgeleitet, SCR-22), Neuverschlüsselung aller Items. Die Rotation ist ein wiederaufnehmbarer Ablauf, den jedes verbleibende Gerät fortsetzen kann.
- **Ehrlicher Hinweis in der Oberfläche:** Was ein gestohlenes entsperrtes Gerät gesehen hat, bleibt kompromittiert. Die Rotation schützt die Zukunft; betroffene Passwörter müssen geändert werden. Der Assistent listet sie auf.

---

## 8. Teilen (Familie, kleine Gruppen)

- **Kontakte:** Jede Person hat eine Kontokette. Beim Hinzufügen eines Kontakts wird dessen Genesis-Hash und aktueller IK **gepinnt**, per QR-Code persönlich oder per Vergleich einer Sicherheitsnummer. Änderungen am IK eines Kontakts (`identity_rotate`) werden angezeigt und müssen bestätigt werden. [Z3, BW01/02]
- **Geteilter Tresor:** Er hat einen eigenen `VK_shared` mit `epoch`. Die Mitgliederliste ist ein eigenes signiertes Log: `member_add` / `member_remove` / `role_change`, jeweils signiert von einem Mitglied mit Admin-Rolle.
- **Einladen:** Der Einladende kapselt `VK_shared` per Hybrid-KEM an den gepinnten `IK_kem` des Eingeladenen und **signiert** Grant und Mitgliedseintrag mit seinem `IK_sig`. Der Eingeladene akzeptiert nur Grants von gepinnten Kontakten. [BW08/09, Regel 12]
- **Entfernen:** neue Epoche, neuer `VK_shared`, Neuverschlüsselung der Items wie bei der Rotation (`08` §4.8), Verteilung an die verbleibenden Mitglieder. Bereits gesehene Daten kann der Entfernte behalten; die UI sagt das.
- **Rechte** (lesen/schreiben/verwalten) sind kryptografisch nur so weit durchsetzbar:
  - Lesen ist durch den Schlüsselbesitz begrenzt.
  - Schreiben prüft jeder Client anhand der Rolle des Geräts, das den Commit signiert hat; Commits von Nur-Lesern sind ungültig.
  - Der Server setzt dieselben Regeln zusätzlich durch.
- **Kein Organisations-Escrow, keine Admin-Wiederherstellung von Fremdkonten.** [BW01, BW03]

---

## 9. Wiederherstellung

| Mechanismus | Funktionsweise | Status |
|---|---|---|
| **Notfallkit** (druckbare Seite, `08` §11) | Server-URL(s), Server-Fingerprint, Account-ID, ASK, Genesis-Hash als QR + Text; das Master-Passwort steht nie darauf, auch nicht von Hand | v1 Pflicht beim Einrichten |
| **Recovery-Code** | 256 Bit Zufall; wrappt den URK in einem zweiten Umschlag; erlaubt ein neues Master-Passwort, wenn es vergessen wurde; Setzen und Widerrufen stehen als Ereignisse in der Kette | v1 optional (D-05) |
| **Notfallzugriff** für Vertrauensperson | `URK` per Hybrid-KEM an den gepinnten Kontakt, freigegeben nach Wartezeit | Ausbaustufe. Ehrlich: Die Wartezeit erzwingt nur der Server (A1 kann sie umgehen). Deshalb wird ein **eigener widerrufbarer Notfallschlüssel** hinterlegt, nicht der URK selbst |
| **Verschlüsselter Export** | eigenes Format (§13), zusätzlich `age -pq` | v1 |

---

## 10. Transport und Sitzungen

- **Schichten** (von außen nach innen):
  1. Tailscale WireGuard mit ML-KEM-768 (≥ 1.106);
  2. TLS 1.3 mit X25519MLKEM768;
  3. App-Ebene: Server-Signaturen, Record-Signaturen, Ende-zu-Ende-Chiffrat.

  Die Vertraulichkeit hängt **nur** von Schicht 3 ab; 1 und 2 schützen Metadaten und Sitzungstoken. [Z5, Z6]
- **Grenzen der äußeren Schichten** (verifiziert 2026-12-10):
  - Ob Peers hybrid verhandeln, entscheidet bei Tailscale auch die Kontrollebene. Sie könnte also unbemerkt auf klassisch herabstufen (Inferenz). `passreach-admin status` zeigt deshalb das Feld `Protocol` (`hybrid-pq`, ab Tailscale 1.106.4) pro Peer an.
  - Kontrollebene (Noise/X25519), Tailnet Lock (Ed25519) und `ts.net`-Zertifikate (ECDSA P-256) bleiben klassisch.
  - Dass `tailscale serve` X25519MLKEM768 aushandelt, ist aus dem Quellcode abgeleitet (Go-Fork 1.27.4, keine `CurvePreferences`-Einschränkung), aber nicht getestet. Das wird in Arbeitspaket O-01 gemessen.
- Sitzungstoken: opak, 15 Minuten, gerätegebunden, serverseitig widerrufbar, gespeichert als SHA-512-Hash.
- **Serverseitige Kontrollen:**
  - Rate-Limits pro Gerät, IP und Konto, auch im Self-Host (bei Bitwarden fehlen sie dort);
  - exponentielle Verzögerung bei Fehlschlägen;
  - Audit-Log der Sicherheitsereignisse, das der Nutzer in der App sieht;
  - Request-Größenlimits;
  - strikte Schema-Validierung (CBOR mit CDDL).
- **Kein Server-Feature-Flag beeinflusst die Krypto.** Der Server meldet Fähigkeiten (z. B. „Anhänge aktiviert“), der Client entscheidet über die Sicherheit.

---

## 11. Lokale Speicherung und Entsperren

| Plattform | Persistenter Zustand | Entsperren | Gesperrt-Zustand |
|---|---|---|---|
| **Android** | Lokale SQLite-Replik: nur Server-Chiffrat-Records (bereits E2E) + verschlüsselter Suchindex. URK gewrappt durch Keystore-AES-256-GCM-Schlüssel (StrongBox bevorzugt, `setUnlockedDeviceRequired`, bei Biometrie `setUserAuthenticationRequired` + `BIOMETRIC_STRONG` mit CryptoObject, Invalidierung bei neuer Biometrie) | Passwort (+ lokaler ASK), Biometrie (Klasse 3), PIN: Argon2id(PIN) + Keystore-Key, App-Zähler mit Löschung nach N Fehlversuchen | URK und entschlüsselte Daten nur im Speicher des Prozesses; Prozess-Tod = gesperrt, aber schnelle Biometrie-Entsperrung ohne Neu-Login |
| **Browser-Extension** | `storage.local`: Chiffrat-Replik + Passwort-Umschlag + Geräteschlüssel (gewrappt mit URK) | Passwort; optional WebAuthn-PRF mit dem **Server-Hostnamen als RP-ID** (schmale Host-Berechtigung; Chrome ≥ 122, Firefox ≥ 150; in Firefox in eigenem Tab, weil sich das Popup schließt; **in Safari nicht möglich**); Native Messaging zu Desktop-Biometrie erst mit Desktop-App | URK im WASM-Speicher. **Beide** Hintergrundmodelle werden nach 30 s Leerlauf entladen: Chrome-Service-Worker und Firefox-Event-Page. Einziger Speicher, der das übersteht, ist `storage.session` (im RAM; gelöscht bei Neustart, Update, Reload; für Content-Scripts standardmäßig gesperrt; Firefox hat kein `setAccessLevel`). Chrome: URK **geteilt** in `storage.session` + Offscreen-Dokument (ADR 0310; Web-Store-Akzeptanz offen, Fallback wie Firefox). Firefox: URK nur im Speicher der Event-Page, Keepalive solange entsperrt; Neustart der Event-Page sperrt (SCR-06, eingearbeitet durch SCR-08). PIN-Entsperrung in der Extension: bis zur Entscheidung des Eigentümers nicht angeboten (Ziel Z8) |
| **CLI** | Datei mit Chiffrat-Replik; Geräteschlüssel gewrappt mit URK | Passwort; optional OS-Keychain für den lokalen Wrap-Key | Sitzung als kurzlebiger Agent-Prozess (wie `ssh-agent`), Unix-Socket mit Peer-Credential-Prüfung |
| **Server** | DB + Blobs + `SRV_sig` (gewrappt, Schlüsseldatei mit Rechten 0600, optional TPM/systemd-creds) | — | — |

- **Vault-Timeout:**
  - Standardwerte: Android 5 min Hintergrund, Extension 15 min Leerlauf.
  - „Nie sperren“ existiert nur als ausdrücklich gewarnte Option und **nie** mit Klartext-URK auf der Platte.
  - Bei Bildschirmsperre des Geräts wird sofort gesperrt (konfigurierbar). (Firefox-Extension: Firefox meldet keine Bildschirmsperre; dort sperrt die Leerlaufschwelle, SCR-06 Nr. 3.)
- **Zwischenablage:**
  - Android: Kopieren mit `EXTRA_IS_SENSITIVE`, Löschen nach 30 s.
  - Extension: Löschen über einen Offscreen-Clipboard-Timer.

---

## 12. Speicherhygiene und Implementierungsregeln (Kern)

- `#![forbid(unsafe_code)]` in allen Kern-Crates außer klar abgegrenzten FFI-Crates.
- Geheimnisse in `secrecy`/`zeroize`-Typen; `Debug` gibt `[REDACTED]` aus; kein `Clone` auf Schlüsseltypen.
- Konstantzeit-Vergleiche (`subtle`) für Tags, Verifier und Tokens.
- Kanonische Kodierung: **deterministisches CBOR** (RFC 8949 §4.2), Schemas in CDDL. Signaturen und AAD laufen immer über die kanonischen Bytes. Strikter Parser: unbekannte Felder werden abgelehnt.
- Fuzzing (`cargo-fuzz`) für jeden Parser; Property-Tests (`proptest`) für Sync/Merge.
- Testvektoren für jede Struktur, veröffentlicht in `spec/vectors/`. Die WASM-, Android- und CLI-Builds müssen identische Ergebnisse liefern.
- Memory-Tests nach dem Vorbild von Bitwardens `memory-testing`: Nach dem Sperren werden Speicherabbilder auf Schlüsselrückstände durchsucht.
- Logs enthalten nie Klartext, Schlüssel, Tokens oder Item-Namen. Crash-Reports bleiben lokal und sind opt-in.

---

## 13. Export-, Backup- und Release-Integrität

- **Export:**
  - Eigenes Format `PRX1`: Header mit Suite, Argon2id-Parametern bzw. Empfänger-Wraps, STREAM-AEAD, signiertes Manifest.
  - Zusätzlich Klartext-Export (JSON/CXF) nur mit doppelter Bestätigung.
  - Import aus Bitwarden (JSON, auch verschlüsselt), KeePass (KDBX), CSV und **CXF** (Credential Exchange Format).
- **Server-Backups:** Die DB enthält ohnehin nur Chiffrat. Trotzdem werden Backups mit `age` (v1.4: post-quantensichere Schlüssel als Standard) an einen Offline-Schlüssel verschlüsselt, damit Metadaten und Server-Schlüssel geschützt sind. Die `age`-Crate wird ohne Feature `legacy` gebaut. In Skripten gilt `AGE_PQC_REQUIRED=ALLOW_ONLY_DECRYPT`, nicht `YES`, sonst lassen sich alte Sicherungen nicht mehr öffnen.
- **Releases:**
  - Offline-Wurzel aus **SLH-DSA-SHA2-256s**; sie zertifiziert einen Release-Schlüssel (Composite ML-DSA-87 + Ed25519, alternativ P-384).
  - Jedes Release-Manifest (Hashes aller Artefakte) ist signiert.
  - Zusätzlich Sigstore/Cosign (klassisch) für die Werkzeugkompatibilität.
  - **minisign 2.0** (2026-12-05) signiert standardmäßig mit SLH-DSA. Das ist eine einfache Prüfmöglichkeit für Nutzer, und Vorab-Test K-02 bewertet, ob es die eigene Release-Signatur ergänzt oder ersetzt.
- **Plattformsignaturen bleiben klassisch.** APK-Signatur, Chrome Web Store (Verified CRX Uploads mit eigenem Offline-Schlüssel) und Mozilla-Signatur können wir nicht ändern; das ist dokumentiert.
- **Reproduzierbare Builds** für Server, CLI, WASM-Kern und APK: `cargo --locked`, festgelegte Toolchain, `SOURCE_DATE_EPOCH`. CI vergleicht zwei unabhängige Builds.

---

## 14. Krypto-Vorab-Tests (vor der Implementierung zu klären; Entscheidungsregeln in `05` §4)

| ID | Frage | Ergebnis bestimmt |
|---|---|---|
| K-01 | `ml-kem` (RustCrypto) vs. `libcrux-ml-kem`: Build für wasm32, Android-ABIs und x86_64/aarch64; Timing-Tests; Codegröße; Wycheproof/ACVP | Primär- und Orakel-Implementierung |
| K-02 | Composite-Signatur nach RFC 10073 mit `ml-dsa` + `p384`: Testvektoren aus dem RFC, Hedged-Modus | eigene Glue-Implementierung |
| K-03 | Hybrid-KEM-Kombinierer + HPKE: welche Draft-Version, Testvektoren, Verhalten der `hpke`-Crate | konkreter `PR1`-Draft-Stand |
| K-04 | Argon2id-Kalibrierung: Laufzeit auf Referenz-Android (Mittelklasse 2023), WASM im MV3-Worker (Speichergrenzen; **keine Threads in Extension-Workern**, also p = 1 effektiv sequenziell), Desktop | Untergrenzen, Standardwerte |
| K-05 | Key-Commitment für XChaCha20-Poly1305: Konstruktion festlegen (HKDF-Commit-Tag vs. CTX) und begutachten lassen; alternativ AES-256-GCM-SIV | AEAD-Format |
| K-06 | Deterministisches CBOR: Crate-Wahl (`ciborium` + eigene Kanonisierung vs. `minicbor`) | Kodierungsschicht |
