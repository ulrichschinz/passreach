# 0110 — Attachment stream format (draft)

- Status: accepted (provisional until C-12)
- Date: 2026-12-11
- Work package: F-02

## Context
`03` §5 asks for 64 KiB chunks with counter and final marker, `08` gives a 100 MiB limit
and 4 MiB upload chunks; neither gives bytes, and attachment sizes would leak exact file
sizes (Z1).

## Decision
- Plaintext = `pad(file)` with the item padding rule (`protocol.md` §3.7).
- Cut into 64 KiB chunks; chunk `i` is `aead_seal(attachment_key, aad =
  AttachmentChunkAad[suite, "attachment-chunk", blob_id, i, final], chunk)`; only the last
  chunk has `final = true`. Blob = concatenation of `commit ‖ nonce ‖ ct` of all chunks.
- The item stores `blob_id`, file name, size, key and `H(blob)`. The server checks the full
  SHA-512 on completion.
- Blob size range 584 … 104 989 256 bytes.

## Consequences
Truncation, reordering, and splicing between blobs are detected; 72 bytes overhead per
64 KiB. Not a single-pass STREAM construction; acceptable for 100 MiB files.
