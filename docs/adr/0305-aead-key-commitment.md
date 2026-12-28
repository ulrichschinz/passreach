# ADR 0305: AEAD with context commitment (spike F-03e, K-05)

Status: accepted by the owner 2026-12-28, adopted by SCR-01 (still needs external review of the glue code, `03` principle 7)
Date: 2026-12-11
Supersedes: the `aead_seal` / `aead_open` definition in `docs/08-protokoll-praezisierung.md` §2
Evidence: `spikes/f03e/` (code, tests, `vectors.json` with positive and negative vectors,
checked on native, by an independent Python implementation and on WASM in Node 26)

Adoption: the change to `08` §2 is **not** in force through this ADR alone. It is adopted
through a spec change package (SCR) that updates `08` §2, §9 and the AAD corrections listed
below, and that SCR must be accepted **before G0** (spec freeze). Until then `08` §2 as
written remains the text of record.

This decision **departs from the literal decision rule** of `05` §4 ("if doubts remain:
AES-256-GCM-SIV"). Doubts did remain, but the rule's fallback does not remove them:
AES-256-GCM-SIV binds the AAD through POLYVAL, which has the same linear structure as
Poly1305 (a key holder can swap the AAD by solving a linear equation), and GCM-SIV is not
key-committing (Len, Grubbs, Ristenpart 2021 attack it directly). It would need the same
commitment wrapper and would still leave finding 2 open. The departure is therefore
deliberate and is itself part of what the SCR asks the owner to approve.

## Context

`08` §2 defines the symmetric AEAD of PassReach as XChaCha20-Poly1305 with a key commitment:

```
k_enc  = HKDF-SHA-512(key32, info="passreach/v1/aead/enc", 32)
commit = HKDF-SHA-512(key32, info="passreach/v1/aead/commit", 32)
ct     = XChaCha20-Poly1305(k_enc, nonce, plaintext, aad' = H(aad) ‖ commit)
aead_open: checks commit in constant time before decrypting; one error type
```

Decision rule of the spike (`05` §4): justify the construction against partitioning-oracle,
invisible-salamander and key-commitment attacks; if doubts remain, AES-256-GCM-SIV.

Findings:

1. The construction is a sound **key** commitment (CMT-1 in the terms of Bellare-Hoang,
   EUROCRYPT 2022). One transmitted `(commit, nonce, ct)` opening under two keys needs a
   collision in a 256-bit HKDF-SHA-512 output, about 2^128 work. Partitioning oracles (Len,
   Grubbs, Ristenpart, USENIX Security 2021) are reduced to one candidate key per query.
2. It is **not** a full context commitment (CMT-4). Someone who knows the key can make one
   `(commit, nonce, ct)` valid under two different AADs with about 2^65 hash calls, because
   the AAD is bound only through Poly1305: a collision on the 130-bit value
   `lo(H(aad))·r + hi(H(aad)) mod 2^130−5` is enough. The spike test
   `original_s2_does_not_bind_the_aad_digest_against_a_key_holder` shows the algebraic step.
   No end-to-end attack on the current protocol was found (the record header is also pinned
   by `H(Record)` in the signed commit), but the documents claim AAD binding without this
   qualification, and shared vaults (Phase 4) add key-holding adversaries.
3. Binding `commit` into the AAD does not contribute to commitment. The explicit comparison
   does (spike test `the_same_attack_fails_against_the_construction`).
4. AES-256-GCM-SIV is not key-committing either and would need the same wrapper. Switching
   does not remove finding 2.

## Decision

Per the rule, a doubt remains about the construction as written, so it is changed. The
change is the smallest one that removes the doubt: **keep XChaCha20-Poly1305, and bind the
nonce and the AAD digest into the HKDF `info` of both derived values.** AES-256-GCM-SIV is
not adopted.

### Final construction

```
Inputs
  key        32 bytes, uniformly random or KDF output (never a raw password)
  aad        byte string, any length
  plaintext  byte string, at most 64 MiB
  nonce      24 bytes from the OS CSPRNG, generated inside aead_seal, fresh for every call

Constants
  L_ENC = ASCII "passreach/v1/aead/enc"       21 bytes, no terminator
  L_COM = ASCII "passreach/v1/aead/commit"    24 bytes, no terminator

aead_seal(key, aad, plaintext) -> { commit: 32 B, nonce: 24 B, ct: len(plaintext) + 16 B }
  h_aad  = SHA-512(aad)[0..32]
  prk    = HMAC-SHA-512(key = 64 zero bytes, msg = key)              # HKDF-Extract, empty salt
  ctx    = 0x00 ‖ nonce ‖ h_aad                                      # 57 bytes
  k_enc  = HMAC-SHA-512(prk, L_ENC ‖ ctx ‖ 0x01)[0..32]              # HKDF-Expand, L = 32
  commit = HMAC-SHA-512(prk, L_COM ‖ ctx ‖ 0x01)[0..32]              # HKDF-Expand, L = 32
  aad'   = h_aad ‖ commit                                            # 64 bytes
  ct     = XChaCha20-Poly1305-Encrypt(k_enc, nonce, plaintext, aad') # ciphertext ‖ 16-byte tag

aead_open(key, aad, commit, nonce, ct) -> plaintext | Error::Decrypt
  1. len(commit) ≠ 32, len(nonce) ≠ 24, len(ct) < 16 or len(ct) − 16 > 64 MiB: fail
  2. recompute h_aad, prk, k_enc, commit'
  3. not constant_time_eq(commit', commit): fail          # before any use of k_enc
  4. XChaCha20-Poly1305-Decrypt(k_enc, nonce, ct, h_aad ‖ commit'); tag failure: fail
  Every failure is the same Error::Decrypt. No plaintext is released on failure.
```

Wire format and sizes are unchanged from `08` §2 (72 bytes overhead per sealed value).

### Why this is enough

If one `(commit, nonce, ct)` opens under (K1, A1) and (K2, A2), both sides recomputed the
same `commit` from `(K_i, nonce, H(A_i))`. An equal PRK with K1 ≠ K2 needs a full SHA-512
collision (2^256). An equal truncated `commit` from different HMAC inputs needs either a
collision of the outer SHA-512 truncated to 256 bits (2^128) or a full inner SHA-512
collision (2^256). Equal inputs with A1 ≠ A2 need a collision of SHA-512 truncated to 256
bits (2^128). The case split is in `spikes/f03e/ANALYSIS.md` §9. Barring these, K1 = K2
and A1 = A2; then
`k_enc`, nonce and `aad'` are equal and decryption is a function, so the plaintexts are
equal. This is CMT-4 for the transmitted triple and does not depend on the inner cipher.
Confidentiality and integrity against parties without the key are those of
XChaCha20-Poly1305 under a fresh pseudorandom key per message, assuming HMAC-SHA-512 is a
PRF. `k_enc` and `commit` are PRF outputs on distinct inputs and therefore independent.

## Limits

- At most 2^64 messages per key (nonce collision probability ≤ 2^-65). Plaintext ≤ 64 MiB;
  Poly1305 forgery probability per attempt ≤ 2^-85 at 4 MiB.
- A repeated nonce under one key reuses a keystream only if the AAD is identical as well.
  This is not formal nonce-misuse resistance.
- Commitment strength is 2^128 classical (collision bound of 256-bit outputs).
- Timing distinguishes "commitment mismatch" (constant ~1 µs) from "tag mismatch"
  (proportional to length). This reveals at most whether one guessed key is right per
  query and is accepted; it never answers a question about a set of keys.
- The reduction above was written for this spike. There is no published proof of this exact
  composition. External review is required before `suite_id = 1`.
- Not covered: HPKE in `seal_to` variant A (ChaCha20-Poly1305 without commitment; to be
  judged in K-03) and the STREAM construction for attachments.
- Not measured in the spike: timing leaks (dudect-style), browsers.

## What the spec must state (`spec/protocol.md`)

1. The construction above, byte for byte, with the vectors from `spikes/f03e/vectors.json`
   (they include `h_aad`, `prk`, `k_enc`).
2. `H` is the first 32 bytes of SHA-512. It is not SHA-512/256.
3. The nonce is generated inside `aead_seal` from the OS CSPRNG. No API takes a
   caller-supplied nonce outside tests.
4. The key is exactly 32 bytes and is random or a KDF output.
5. The constant-time comparison of `commit` is mandatory and happens before the inner AEAD
   is invoked. The AAD binding of `commit` does not replace it.
6. One error value for every failure; no partial plaintext; length checks on public values
   only.
7. Both labels are reserved in the label register (`08` §9). No other HKDF call on a key
   that is also used with `aead_seal` may use an `info` that begins with either label. The
   byte after a label is always `0x00`.
8. AAD rules: deterministic CBOR, closed schema, beginning with `[suite_id, struct_type]`,
   and the AAD never contains `commit`, `nonce` or `ct`. Corrections to existing text:
   - `wrapped_item_key` and `sealed_body` currently share the AAD `RecordHeader`. Give them
     distinct struct types (for example `"record-key"` and `"record-body"`).
   - The key envelope AAD `[account_id, epoch]` (`08` §3.2) lacks the prefix. Add it.
   - `03` §3.2 lists `commit_tag` inside the envelope header that serves as AAD. The AAD is
     the header without the sealed triple; the envelope hash in the account chain covers
     the whole envelope. `canonical(header)` is not defined there either: it must name the
     exact deterministic-CBOR array, field order included.
   - `08` §7.1 (pairing) uses `aad = Transkript-Hash`: a raw 32-byte hash without the
     `[suite_id, struct_type]` prefix, and the transcript itself is not defined byte by byte
     (which messages, which order, which encoding). Define the transcript as a CBOR array
     and use `[suite_id, "pairing", H(transcript)]` as AAD.
   - `08` §10.1 (PIN unlock): `aead_seal(Argon2id(PIN, …), …)` leaves the AAD unspecified.
     Define it (for example `[suite_id, "pin-unlock", account_id, device_id]`).
   - The passkey-PRF wrap of the URK (`08` §10.1) and the encrypted `local-index` (`08` §10)
     have no AEAD or AAD definition at all. Both must use `aead_seal` with a defined AAD and
     a key derived under their registered labels.
   - `seal_to` variant B (`08` §2) passes `info` both as HKDF info and as `aead_seal` AAD.
     Moot because F-03c chose variant A, but if B is ever revived the AAD must be its own
     structure with the prefix, not the HKDF info string.
   - `RecordHeader` omits `base_revision`; it is pinned only via `H(Record)` in the signed
     commit. Either add it to `RecordHeader` or state in the spec that this indirect pinning
     is intended.
   - `Commit` (`08` §4.1) hard-codes `1` as its first element, while `08` §1 says the draft
     suite is `0` until the audit. Use `suite` like every other structure.
9. Limits from the section above.
10. Implementation duties for `pr-crypto`:
    - Zeroization. `sha2` 0.11.3 with its `zeroize` feature does wipe the SHA-512 cores
      inside `HmacCore` and the digest block buffers on drop. Not wiped, and therefore to be
      handled by `pr-crypto` (own HMAC/HKDF wrapper or upstream fixes): the PRK ⊕ ipad/opad
      stack buffer in `hmac` 0.13 `new_from_slice`; the PRK `Output` in `hkdf` 0.13
      extract; the 64-byte `output` block in `hkdf` `expand_multi_info` (it contains
      `k_enc`); the plaintext returned by `aead_open` (return a zeroizing buffer).
    - `aead_seal` returns `Result`; no `assert!` above 64 MiB and no `expect` (the spike
      does both).
    - `#![forbid(unsafe_code)]`; WASM bindings via `wasm-bindgen` in a separate crate.
    - A fixed AAD length cap in the spec, checked before hashing, same single error.
    - Timing test in CI for `aead_open` with right and wrong keys.
    - Vectors from `spikes/f03e/vectors.json`, positive and negative, green on native and
      WASM (`05` §2.3).

## If AES-256-GCM-SIV is required later (for example BSI conformity)

New `suite_id`. Keep everything up to and including `aad'`; replace the last step by
`AES-256-GCM-SIV(k_enc, nonce = 12 zero bytes, plaintext, aad')`. The fixed inner nonce is
safe because `k_enc` is unique per (key, 24-byte nonce, aad). The commitment argument is
unchanged. Not implemented or measured in the spike.

## Consequences

- `08` §2 changes in two lines (the `info` of both HKDF calls), through the SCR before G0. No size or format change.
- About 1 µs extra per message native, 2.4 µs in WASM (two HKDF-Expand calls); `prk` may be
  cached per key.
- `commit` is now different for every message, so it no longer links ciphertexts of a key.
- Measured on Apple M5: about 1000 MiB/s native and 500 MiB/s in WASM (Node 26) at 4 MiB;
  512 B seals in 1.5 µs native, 3.4 µs WASM.
