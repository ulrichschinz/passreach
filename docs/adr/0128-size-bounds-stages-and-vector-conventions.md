# 0128 — Size bounds, check stages and vector conventions before G0

- Status: accepted (spec change SCR-08)
- Date: 2026-12-14
- Work package: second spec job (SCR-08), points of SCR-07 (C-01) and ADR 0528 (C-02)

## Context
C-01 and C-02 implemented a reading wherever `spec/` was silent or looser than
its own text (SCR-07 items 3 and 4, ADR 0522, ADR 0528). G0 freezes spec, CDDL
and vectors, so each reading must become a rule or be replaced.

## Decision
1. **Per-structure bounds of sealed values** (SCR-07 items 3, 4). The
   primitives keep their generic bounds (`aead_seal` 64 MiB for `LocalSealed`;
   `seal_to` 65 520 bytes of plaintext = the generic `SealedTo`), and every
   structure that carries a sealed value states its own bound in the CDDL:
   `sealed-rekey-grant` (116..120), `sealed-vault-key` (48),
   `sealed-pairing-payload` (173..62 641, from the largest `PairingPayload`
   with 1024 vault heads). Receivers decode with the CDDL bound and open with
   the matching `pr-crypto` `limits::` constant. Table in `protocol.md` §2.4.
2. **Response and container bounds** (ADR 0528 item 1). `CommitsResponse`
   and `SnapshotResponse` pages at most 16 MiB (replacing the 8 MiB commit
   page bound, which a single maximal commit with its records could exceed);
   `LocalSealed` 64 MiB + 128 bytes; `RekeyPending` 9 MiB + 236 bytes; at most
   100 000 items per vault, tombstones included, so `StateList` is bounded; a
   commit beyond it is `TooLarge`.
3. **Id-map limit stage** (item 2): a rule-stage check (`id-map-limit`),
   applied everywhere, also inside unknown values; the reference decoder stays
   a pure profile decoder. Implementations may refuse earlier.
4. **Every rule vector names its rule and breaks only it** (items 3, 4);
   `validate.py` enforces both. It runs every rule check on a rule vector
   (instead of stopping at the first failure) and requires that the rules
   broken besides `rule_id` are exactly those the vector lists in
   `also_breaks`. `also_breaks` is only for a defect that cannot avoid a
   further rule (three vectors: `RekeyRequest/entries-swapped`, a swap also
   breaks adjacency; `CommitsResponse/record-unpadded`, the record's hash
   changes; `ChainListResponse/signer-not-remaining`, a history-only vector
   whose following `identity_rotate` is by the excluded signer). The vectors
   were rebuilt for this, with history-only vectors for C-03
   (`counter-gap` and `not-adjacent` were rebuilt in critique round 1 of
   SCR-08). Amended in critique round 1: the first version checked only that
   the first failing rule is the declared one. Amended in critique round 2:
   the rule checks finish after a failure (a check that needs data an
   earlier failure ruled out, such as the payload of an entry of the wrong
   type, is skipped), and a check run that still ends in an exception fails
   the vector as `rule-check-incomplete` instead of passing silently. An
   implementation passes a rule vector if it rejects it at the rule stage
   and reports `rule_id` or any rule of `also_breaks`; the spec does not fix
   the check order (`tools/vectors/README.md`).
5. **Rotation pairing is a page rule** (item 7), checked on every page.
6. **The pinned cddl tool's defects are shadowed** (item 5): 0.10.7 is the
   newest release; `validate.py` re-checks closed-schema values by replacing
   each nested map with its first key and each tag 24 with tag 25, and refuses
   a value whose mutant the tool accepts.
7. **Writers omit defaults** (item 6); readers treat an absent key and its
   default as equal, so merge sees no change.
8. **Missing valid vectors** (items 8, 9): `ChainAppendRequest` for every
   allowed type, `ServerResponseSigInput` with near-zero nonces.

## Reasons
Security first: tight bounds stop a hostile server from making a client hash,
decapsulate or decrypt more than a structure can hold, before any key work.
Simplicity: one bound per structure, in one place (the CDDL), shared by the
decoder (`pr-format`), the primitive's bounded open (`pr-crypto`) and the
mock. Vectors that break one rule each let every owner test its own part.

## Consequences
`pr-format` decodes the new bounds and the new `PinSlot` shape; `pr-crypto`
has `limits::PAIRING_PAYLOAD`; the mock refuses an out-of-bound hand-over.
Left to the owners (SCR-08 work list): the 16 MiB page caps and the item
limit in `pr-format`'s size table (C-02) and in the server (S-xx); the
rekey-grant bound in the mock (F-05); bounded opens in C-03, C-04, C-07, C-12.
