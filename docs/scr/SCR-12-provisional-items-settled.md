# SCR-12 — Provisional items settled for G0

- Status: **applied** 2026-12-22. It prepares checkpoint G0, which the
  owner declared on 2026-12-28 (section 6).
- Origin: `spec/protocol.md` §15 and every PROVISIONAL mark in `spec/`.
- Affected: `spec/protocol.md`, `spec/api.md`, `spec/labels.md`, `spec/cddl/`,
  `spec/vectors/`, `docs/08`, `docs/06` (D-21), `docs/G0-freeze.md`; C-02
  (`pr-format`: `ServerSealHeader`). No bytes on the wire or on disk change.

## Why
At G0 the formats freeze. Marks that say "may still change" must by then be
settled, or name what is left out of the freeze.

## 1. Settled: the mark is removed
| Item | Why it is settled |
|---|---|
| Signature format and sizes, every signed structure (§3.4) | ADR 0302; implemented in `pr-crypto` with known-answer and differential tests; every signed structure is in use between client and server |
| `seal_to`, `SealedTo`, `SealInfo`, KEM key sizes (§3.3) | ADR 0303; implemented in `pr-crypto` with known-answer tests; used by rotation grants |
| Rotation grant and its authentication (§8.2), rotation rules | ADR 0111, 0113; implemented in `pr-account` and the real client (R-02) with tests |
| `aead_seal`, `AeadSealed`, AAD structures (§3.2) | ADR 0305, 0103; known-answer tests; everything stored is sealed with it |
| Deterministic CBOR (§2.1) | `pr-format` re-encodes every valid vector byte for byte and refuses every encoding vector |
| Recovery envelope, login, endpoints (§4.4, `api.md` §2.4, §2.5, §2.6) | R-01 is implemented in `pr-account`, server, real client, CLI and extension |
| Recovery code text (§4.4) | SCR-11 |
| Passkey storage (§7.1) | C-11 is implemented; the content of key 7 is now written down: 32-byte P-256 scalar (ES256) or 32-byte seed (EdDSA) |
| Placeholders in the vectors | they concern signature, AEAD and KEM bytes, not the structures; `"crypto": "placeholder"` still names them, and real crypto is covered by the tests of `pr-crypto` and `pr-account` |
| PIN slot (§11.2) | the format is fixed (SCR-06, ADR 0310); no client offers it, see section 3 |

## 2. Reserved, not part of the G0 freeze
| Item | Note |
|---|---|
| Attachments (§6.8): `Attachment`, `AttachmentChunkAad`, blob format | **Already implemented and offered** by the CLI and the extension. Reserved means that the format may still change; stored attachments must stay readable, so a change needs a migration |
| Passkey PRF slot (§11.3): `PrfSlot`, `PrfSlotHeader` | written and read by no client |
| Sharing (§12, `api.md` §2.10), `ContactBody` | Phase 4 |

Their labels and struct types stay registered. Their vector files carry
`"provisional": ["reserved, not part of the G0 freeze (SCR-12): …"]`; every
other vector file has an empty list. Changing them still needs an SCR.

## 3. Owner decisions of 2026-12-22
1. **Only the master password unlocks.** This version has no PIN unlock and no
   passkey (PRF) unlock. D-21 is suspended for this version.
2. **The save offer never opens automatically** (option B of SCR-03, badge
   only). There is no in-page hint (SCR-04 rule 6).
3. **A second passkey for the same website warns before it replaces the
   first.** `protocol.md` §7.1 has the rule. The first is replaced only when
   relying party **and** user handle are equal; a passkey for another account
   on the same website is kept beside it, so there is nothing to warn about.
   That is how the owner's words "for the same website" are read here.
   Implemented by [SCR-17](SCR-17-passkey-replacement.md): the client refuses
   a replacement the request does not name, and the extension asks first.
4. **The field-mark defaults of SCR-04 stay:** 500 ms input lock, nothing
   pre-selected, vault-blind mark.

## 4. Registered: AAD of the server's own seals
`passreachd` sealed its backup (ADR 0688) and its wrapped key seed (ADR 0694)
with AADs that `spec/` did not know. They are now `ServerSealHeader =
[suite, "local-sealed", scope (32), purpose]`, `protocol.md` §11.7, with
vectors. The bytes are unchanged; tests in `crates/pr-server` compare them with
the encoding of `pr-format`. The struct type is shared with
`LocalSealedHeader`; the length of the third element keeps them apart.
SCR-13 then added the purpose `server-seed`, which new seeds use, and
`ServerBackupChunkHeader` for backups of version 2. The two purposes above are
only opened since.

## 5. Differences found between spec, CDDL and code
| Difference | Settled |
|---|---|
| The list of AAD structures in §3.2 lacked `ExportHeader` (SCR-09), which code and CDDL have | added |
| Purposes `server-backup` and the 32-byte scope of the seed wrap were in the code only | section 4 |
| §9.1 left the word list and word extraction of the safety number undefined, the code had one | settled by SCR-16 |
| No layer said which characters a device name may contain | rule `device-name-text`, `protocol.md` §5.2 (SCR-10) |
| §15 listed the export format as open although §11.6 defines it | removed |

## Settled elsewhere
**Words of the safety number (§9.1).** Word list, extraction and vectors are
the subject of SCR-16, which removed the PROVISIONAL mark of §9.1.

## 6. G0 declared
The owner declared G0 on 2026-12-28. The status lines of `spec/protocol.md`, `spec/api.md`,
`spec/errors.md`, `spec/labels.md` and `spec/threat-model.md` say so. Nothing else in `spec/`
changes with it: no format, no label, no vector.
