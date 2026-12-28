# PassReach label register

Status: **frozen** at checkpoint G0 on 2026-12-28 (suite 0). Source: `docs/08-protokoll-praezisierung.md` §9.

Every derived key, signature, MAC and labelled hash in PassReach carries exactly one
label from this register (domain separation, `protocol.md` §3.1). A label is the ASCII
string `passreach/v1/<purpose>`.

Rules:

1. A new label needs a row in the table below **before** it is used anywhere.
2. No label may occur twice, and no label may be a prefix of another label.
3. A label is used with exactly one primitive and one purpose (column "Used as").
4. CI runs `python3 spec/tools/check_labels.py`. It fails if a label is duplicated,
   malformed, a prefix of another one, or if any `passreach/v1/...` string in `spec/`
   is not registered here.

"Origin" says where the label comes from: `08 §9` = original register;
`F-02` = added by the specification draft (see `docs/adr/0108-additional-labels.md`).
`08` §7.3 writes `server-response` without the prefix; it is registered here with it.

| Label | Used as | Purpose | Defined in | Origin |
|---|---|---|---|---|
| `passreach/v1/aead/enc` | HKDF info | Encryption key inside `aead_seal` | protocol §3.2 | 08 §9 |
| `passreach/v1/aead/commit` | HKDF info | Key-commitment tag inside `aead_seal` | protocol §3.2 | 08 §9 |
| `passreach/v1/pw-root` | HKDF info (followed by `account_id`) | Root key from Argon2id output and ASK | protocol §4.1 | 08 §9 |
| `passreach/v1/unlock` | HKDF-Expand info | `K_unlock`, opens the password envelope | protocol §4.1 | 08 §9 |
| `passreach/v1/server-auth` | HKDF-Expand info | `K_auth`, emergency-kit login | protocol §4.1 | 08 §9 |
| `passreach/v1/vault-root` | HKDF info (followed by `account_id` and the epoch as 4 bytes, big-endian) | Vault root `VR[epoch]` from the URK of that epoch | protocol §4.3 | SCR-22 |
| `passreach/v1/vault-key` | HKDF info (followed by `vault_id`) | Key of the account or personal vault from `VR[epoch]` | protocol §6.6 | SCR-22 |
| `passreach/v1/vault-commitment` | labelled hash | Commitment to `VR[epoch]` in `genesis` and `identity_rotate` | protocol §4.3 | SCR-22 |
| `passreach/v1/chain` | signature label | Account chain entries | protocol §5.3 | 08 §9 |
| `passreach/v1/commit` | signature label | Vault commits | protocol §6.2 | 08 §9 |
| `passreach/v1/auth` | signature label | Session challenge (`AuthSigInput`) | protocol §10.1 | 08 §9 |
| `passreach/v1/sas` | labelled hash | Safety number (`SasInput`) | protocol §9.1 | 08 §9 |
| `passreach/v1/pairing-id` | labelled hash | Mailbox id from the pairing secret | protocol §9.1 | 08 §9 |
| `passreach/v1/pairing/mac` | HKDF info | HMAC key for `PairingMacInput` | protocol §9.1 | 08 §9 |
| `passreach/v1/identity` | HKDF info | Key of the key envelope (from URK) | protocol §4.3 | 08 §9 |
| `passreach/v1/seal/pairing` | HKDF info | Hand-over key from KEM secret and pairing secret | protocol §9.1 | 08 §9 |
| `passreach/v1/seal/rekey` | `seal_to` label (`SealInfo`) | Rotation grant to a device | protocol §8.2 | 08 §9 |
| `passreach/v1/seal/vault-key` | `seal_to` label (`SealInfo`) | Shared vault key to a member (Phase 4) | protocol §12 | 08 §9 |
| `passreach/v1/seal/recovery` | HKDF info | Key of the recovery envelope (from the recovery code; symmetric, not `seal_to`, ADR 0111) | protocol §4.4 | 08 §9 |
| `passreach/v1/server-response` | signature label | Signed API responses (`ServerResponseSigInput`) | protocol §10.2 | 08 §9 |
| `passreach/v1/sigil` | labelled hash | Computed sigils (`09` §5; not a security feature) | design system | 08 §9 |
| `passreach/v1/home-seal` | labelled hash | Home seal (`09` §5) | design system | 08 §9 |
| `passreach/v1/export` | HKDF info | Export format PRX1: `K_export` from Argon2id(export password), info = label ‖ enc(ExportHeader) (SCR-09) | in use | protocol §11.6, 08 §9 |
| `passreach/v1/release` | signature label | Release manifests (specified with SEC-05) | reserved | 08 §9 |
| `passreach/v1/pin-unlock` | HKDF info | PIN slot key from Argon2id(PIN); HKDF salt = holder pepper (Chrome offscreen holder) or empty | protocol §11.2 | 08 §9; amended by SCR-06 (SCR-08) |
| `passreach/v1/local-index` | HKDF info | Persisted local search index (only if needed) | protocol §11.1 | 08 §9 |
| `passreach/v1/device-keys` | HKDF info | Local seal of the device private keys (from URK) | protocol §11.1 | F-02 |
| `passreach/v1/prf-unlock` | HKDF info | Key of the passkey PRF slot (`PrfSlot`) | protocol §11.3 | F-02 |
| `passreach/v1/kit-check` | labelled hash | Check bits of the ASK text form | protocol §9.3 | F-02 |
| `passreach/v1/member-log` | signature label | Member log entries (Phase 4, reserved, not part of the G0 freeze) | protocol §12 | F-02 |
| `passreach/v1/vault-grant` | signature label | Vault key grants (Phase 4, reserved, not part of the G0 freeze) | protocol §12 | F-02 |
| `passreach/v1/contact-card` | signature label | Contact cards (Phase 4, reserved, not part of the G0 freeze) | protocol §12 | F-02 |
| `passreach/v1/recovery-login` | signature label | Identity login of a recovery (`IdentityAuthSigInput`; named `recovery-login` because `auth-identity` would have the registered `auth` as a prefix, signed by the current `IK_sig`) | protocol §4.4 | F-02 (ADR 0118) |
| `passreach/v1/recovery-auth` | HKDF info | `recovery_auth` from the recovery code; the server keeps `HMAC(pepper, recovery_auth)` to gate the identity login | protocol §4.4 | F-02 (ADR 0118) |
| `passreach/v1/rekey-pending` | HKDF info | Local seal (under the **old** URK) of the rekey write-ahead record (`RekeyPending`) | protocol §8.1 | F-02 (ADR 0122) |
| `passreach/v1/hold-check` | HKDF info | Check value of a split URK in the extension (`check = HKDF(ikm = URK, info, L = 32)`), verified before a restore is accepted | protocol §11.5 | F-03g (SCR-06, SCR-08) |
| `passreach/v1/never-origin` | labelled hash | Hashed copy of the "never for this site" list in `storage.session` (serialized origin `scheme://A-label-host:port`) | protocol §13 | F-02 (ADR 0123) |
