# 0101 — Signed objects are embedded bytes; every hash link covers the unsigned content

- Status: accepted (provisional with ADR 0302)
- Date: 2026-12-11
- Work package: F-02

## Context
ADR 0302 (F-03b) shows that the composite signature is EUF-CMA but **not strongly
unforgeable**: signature bytes of a valid signature can be changed into another valid
signature. `08` writes `prev_hash = H(Eintrag n-1)`, `parent_hash`, "Genesis-Hash" and
`commit_hash` without saying whether the signature is included. If it were, a server could
re-randomise a signature and produce a second "valid" chain that differs in hash only.

## Decision
- A signed object is `[#6.24(bstr .cbor Content), signature(s)]`. Signatures are computed
  over exactly the embedded bytes, and the embedded bytes are kept as received.
- Every hash that names a signed object is `H(embedded content bytes)`, **never** over the
  signature or the outer array: chain `prev_hash` and head hash, the Genesis hash (kit,
  pairing link, SAS, contacts), commit `parent_hash` and `commit_hash`, the
  `device_revoke.vault_heads`, the §4.7 ancestor comparison, and the API's
  `chain_head` and `head`.
- Signature bytes are never identifiers, deduplication keys or hash inputs.
- A server that stores two different signatures for the same content stores the same
  object; clients compare content hashes only.

## Consequences
Hash chains are independent of signature malleability. A replaced signature is either
valid (harmless) or invalid (rejected). Tag 24 is the only CBOR tag in the protocol.
