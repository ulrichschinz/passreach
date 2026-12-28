# SCR-09 — Encrypted PassReach export PRX1

- Status: **accepted** by the owner 2026-12-28; proposed and implemented 2026-12-14.
- Origin: H-2 open point (ADR 0685 "not built": `aead_seal` needs a registered AAD struct type).
- Affected: `spec/cddl/50-local.cddl`, `spec/protocol.md` §11.6 (new), `spec/labels.md`
  (`passreach/v1/export` reserved → in use), `spec/vectors/local/Export{Header,File}.json`,
  `crates/pr-crypto` (`AAD_STRUCT_TYPES` + `"export"`), `crates/pr-format` (two structures),
  `tools/vectors` (pinned counts), `crates/pr-import`, `crates/pr-cli`.

## Change
1. New AAD struct type **`export`** in `AAD_STRUCT_TYPES` (pr-crypto). Domain separation
   from `local-sealed`: an export key never opens a local seal and vice versa.
2. New CDDL structures (closed):
   ```
   ExportHeader = [suite, "export", kdf: KdfParams, salt: hash32]
   ExportFile   = [suite, "export", kdf: KdfParams, salt: hash32,
                   sealed: [commit: hash32, nonce: nonce24, ct: bstr .size (16..67108880)]]
   ```
3. Key: `K_export = HKDF(ikm = Argon2id(UTF-8(NFKC(pw)), salt, kdf), salt = "",
   info = "passreach/v1/export" ‖ enc(ExportHeader), L = 32)`; body =
   `aead_seal(K_export, aad = enc(ExportHeader), payload)`. KDF default = account default
   (256 MiB, t = 3); the schema bounds (64–256 MiB, t 3–16) are checked by the strict decoder
   before Argon2id runs.
4. Payload: UTF-8 JSON `{"format":"passreach-export","version":1,"items":[…]}`, padded with
   spaces to a multiple of 4096 bytes. Items carry template, name, fields (kind, label,
   section, sensitive, value), URIs with match mode, tags, notes, favourite, reprompt,
   archived, attachment metadata (name, size) and the password history.
   JSON rather than CBOR so a future reader in another language needs no schema to recover
   data; the payload is never on the wire to the server.

## Vectors
`spec/vectors/local/ExportHeader.json` (valid basic; invalid weak-kdf, short-salt plus the
generator's automatic mutations) and `ExportFile.json` (valid basic; invalid sealed-is-bytes,
too-many-iterations, automatic mutations). Generator: `spec/tools/gen_vectors.py`. Fuzz
corpus seeds regenerated (`make-seeds.py --corpus`). `spec_manifest::PINNED` 136 → 138.

## Open
- No crypto known-answer vector for the full file (Argon2id 256 MiB in a vector is heavy);
  round-trip, wrong-password and tamper tests live in `pr-import`.
- The CLI passes the export password as typed; NFKC normalisation in native clients is the
  same open point as for the master password (ADR 0664).
- Attachment content is not exported (only metadata); restoring the password history needs
  an API to write history entries.
- Crypto gates (`just crypto-diff …`) not run for the one-line `AAD_STRUCT_TYPES` change.
