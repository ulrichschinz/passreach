# ADR 0303 — `seal_to` construction (spike F-03c, K-03)

- Status: proposed (input for `spec/protocol.md`; frozen at G0)
- Date: 2026-12-11
- Evidence: `spikes/f03c/` (`RESULTS.md`, tests, vectors)

## Context

`seal_to(recipient_kem_pub, info, plaintext) -> { kem_ct, sealed }` wraps keys
to a device or person. `08` §2 names two candidates and a binding rule:
Variant A (HPKE Base with MLKEM1024-P384, HKDF-SHA-512, ChaCha20-Poly1305)
only if the `hpke` crate supports the KEM, passes the draft test vectors and
builds for wasm32; otherwise Variant B (hybrid KEM + HKDF + `aead_seal`).
Either way this spike pins the draft revisions that suite `PR1` freezes.

## Decision

**Variant A.** All three conditions hold, each checked by running code:

1. `hpke` 0.15.2 provides `kem::MlKem1024P384` (features `mlkem`, `nistp`).
2. It reproduces all 10 MLKEM1024-P384 vectors of
   draft-irtf-cfrg-concrete-hybrid-kems-04 Appendix B.3 and the HPKE vector
   of draft-ietf-hpke-pq-05 Appendix A.6, as sender and receiver.
3. It builds for `wasm32-unknown-unknown`; the same vectors pass inside the
   module under Node 26.

Variant B was not built. Its KEM exists in the spike as an independent
implementation (`src/hybrid_kem.rs`), used as test oracle.

## Pinned documents (`PR1`)

| Document | Revision | Date |
|---|---|---|
| draft-irtf-cfrg-hybrid-kems | -12 | 2026-07-06 |
| draft-irtf-cfrg-concrete-hybrid-kems | -04 | 2026-07-06 |
| draft-ietf-hpke-pq | -05 | 2026-07-06 |
| RFC 9180 (HPKE) | — | 2022-02 |
| FIPS 203 (ML-KEM), FIPS 202 (SHA-3/SHAKE), SP 800-186 (P-384), SEC 1 v2 | — | — |

Instance: **MLKEM1024-P384**, CG framework (C2PRI combiner with a nominal
group), PRG SHAKE256, KDF SHA3-256, label `MLKEM1024-P384`. HPKE KEM id
`0x0051` (registered at IANA, reference draft-ietf-hpke-pq-04).

## Construction, byte level

All integers big-endian. `‖` is concatenation.

### Hybrid KEM

```
Label     = "MLKEM1024-P384"                  14 bytes ASCII: 4d4c4b454d313032342d50333834
n         = order of P-384, G = base point (SP 800-186 §3.2.1)

private key   dk   = seed, 32 bytes, uniformly random
expansion     SHAKE256(seed, 112) = seed_PQ (64) ‖ seed_T (48)
  ML-KEM      (ek_PQ, dk_PQ) = ML-KEM-1024.KeyGen_internal(d = seed_PQ[0..32], z = seed_PQ[32..64])
  P-384       dk_T = OS2IP(seed_T); invalid if dk_T = 0 or dk_T >= n (no second candidate)
              ek_T = SEC1 uncompressed encoding of [dk_T]G = 0x04 ‖ X (48) ‖ Y (48)
public key    ek   = ek_PQ (1568) ‖ ek_T (97)                              1665 bytes

Encaps(ek):
  (ss_PQ, ct_PQ) = ML-KEM-1024.Encaps(ek_PQ)                  after the FIPS 203 §7.2 key check
  sk_E  = OS2IP(random(48)); retry/abort if 0 or >= n
  ct_T  = 0x04 ‖ X ‖ Y of [sk_E]G
  ss_T  = X coordinate of [sk_E]ek_T, 48 bytes
  ss    = SHA3-256(ss_PQ (32) ‖ ss_T (48) ‖ ct_T (97) ‖ ek_T (97) ‖ Label (14))    32 bytes
  ct    = ct_PQ (1568) ‖ ct_T (97)                                         1665 bytes

Decaps(seed, ct):
  reject if len(ct) != 1665, or ct_T is not an uncompressed point on the curve
  ss_PQ = ML-KEM-1024.Decaps(dk_PQ, ct_PQ)                    implicit rejection, never fails
  ss_T  = X coordinate of [dk_T]ct_T
  ss    = SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ Label)
```

Deterministic encapsulation for vectors: `randomness = m (32) ‖ seed_E (48)`,
`m` is the ML-KEM `Encaps_internal` message, `sk_E = OS2IP(seed_E)`.

The combiner deliberately omits `ct_PQ` and `ek_PQ`; this is sound for ML-KEM
(C2PRI) and must not be copied for another PQ KEM.

### `seal_to`

```
suite_id  = "HPKE" ‖ 0x0051 ‖ 0x0003 ‖ 0x0003
(ss, enc) = Encaps(recipient_kem_pub)
(key (32), base_nonce (12)) = RFC 9180 §5.1 KeySchedule(mode_base = 0x00, ss, info, psk = "", psk_id = "")
sealed    = ChaCha20-Poly1305(key, nonce = base_nonce, aad = "", plaintext)   = ct ‖ tag (16)
kem_ct    = enc
```

- One message per encapsulation (sequence number 0); the context is discarded.
- `aad` is empty. Everything to be bound goes into `info`; the spec defines
  it (suite, recipient `key_id`, purpose label). This wrapper limits `info`
  to 4096 bytes.
- Opening returns one error value for every failure.
- Sizes: public key 1665, `kem_ct` 1665, `sealed` = plaintext + 16.

### Public-key validation (on import and before every use)

Length exactly 1665; `ek_PQ` passes the FIPS 203 modulus check; `ek_T` starts
with `0x04` and is a point on P-384 with coordinates < p. Compressed and
hybrid encodings are rejected. The identity has no 97-byte encoding. P-384
has cofactor 1, so no subgroup check is needed.

## Consequences and required spec edits

1. **Private key format.** `08` §2 says "seeds (ML-KEM 64 B, P-384 48 B)".
   The pinned draft derives both from **one 32-byte seed**; that seed is the
   key (HPKE `Nsk` = 32). Storing the two component seeds is functionally
   equivalent (tested), but the draft restricts separate key handling to
   environments that cannot import keys and notes it lowers binding from MAL
   to LEAK. Decision under `05` §2.4 (security first): the KEM private key is
   the 32-byte seed; `08` §2 should read "ML-KEM-1024-P384: 32 B seed". Keys
   are generated as `seed = random(32)`, not via HPKE `DeriveKeyPair`.
2. **Pairing (`08` §7.1)** needs the bare KEM secret. The `hpke` crate exposes
   `Kem::encap_with_rng` / `Kem::decap` publicly; the spike wraps them as
   `kem_encap` / `kem_decap` and they match the independent implementation.
   A tampered ML-KEM part gives a different secret instead of an error, so the
   following `aead_seal` is what detects it.
3. **No key commitment and no sender authentication** in `seal_to`. Variant B
   would have added a commitment through `aead_seal`. The payloads are random
   keys under a fresh per-message KEM secret, so the usual partitioning-oracle
   setting does not arise; authenticity must come from the signed structure
   that carries the grant, as with Variant B.
4. **Smaller output** than B: 16 instead of 72 bytes overhead in `sealed`.

## Caveats

- **No official vector for the exact triple** (`0x0051`, `0x0003`, `0x0003`).
  The KEM is covered by official vectors, the KDF/AEAD pair by an RFC 9180
  vector with another KEM, the composition by own vectors recomputed twice
  outside `hpke` (Rust with `hkdf` + `chacha20poly1305`, and Python standard
  library). `spec/vectors/` should adopt `spikes/f03c/vectors/f03c-selfcheck.json`.
- **`hpke` is unaudited** and its source cites the previous draft revisions
  (hybrid-kems-11, concrete-hybrid-kems-03, hpke-pq-04). For this KEM they
  are byte-compatible with the pinned ones: the normative pseudocode did not
  change and the current vectors pass.
- **Coupling to F-03a.** `hpke` is hard-wired to the `ml-kem` crate. If F-03a
  makes `libcrux-ml-kem` primary, `seal_to` still runs on `ml-kem` unless we
  implement the `hpke::Kem` trait for our own KEM (not tried) or switch to
  Variant B. The independent KEM in the spike already has a backend trait.
- **Panics in `hpke`:** private-key expansion panics if P-384 rejection
  sampling fails (probability < 2^-192 for a random seed); `setup_*` panics
  for `info` ≥ 2^16 − 5 bytes (the wrapper rejects earlier) and for Auth
  modes (not used). `pr-crypto` needs a documented exception to the
  no-panic lint or a guard.
- **Dependencies.** The required features also compile `x-wing`,
  `x25519-dalek`, `curve25519-dalek`, `p256`, `p521`, `turboshake`; they need
  cargo-vet entries although no code path uses them.
- **Timing.** Rejecting an invalid ephemeral point is faster than an AEAD
  failure. It depends only on public data. No timing measurements were made.
- ML-KEM-1024 correctness rests on `ml-kem` alone in this spike (F-03a).
- HPKE is being revised (draft-ietf-hpke-hpke-06). It states backward
  compatibility with RFC 9180; `PR1` references RFC 9180.

## Migration if a draft changes

`PR1` means exactly the construction above. The code point `0x0051` is
registered and unlikely to move. If a later revision or the RFC changes the
label, combiner input, PRG/KDF, key expansion or encodings:

- define a new suite (`PR2`) with the new construction; never reinterpret `PR1`;
- public keys stay valid only if key expansion and encodings are unchanged;
  otherwise devices publish a new KEM key in the account chain;
- existing grants are re-sealed by an unlocked device (decrypt with `PR1`,
  seal with `PR2`), as the suite rule in `08` §1 already requires;
- keep the `PR1` vectors and decryptor until no `PR1` grant remains.

Check at G0 and before 1.0: revisions of the three drafts, and whether
`hpke` still passes the then-current vectors.
