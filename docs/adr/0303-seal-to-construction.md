# ADR 0303 — `seal_to` construction (spike F-03c, K-03)

- Status: accepted by the owner 2026-12-28 (input for `spec/protocol.md`; frozen at G0)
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

**Variant A**, conditional on the ML-KEM decision of F-03a (ADR 0301). The
three conditions of the `08` §2 rule hold, each checked by running code:

1. `hpke` 0.15.2 provides `kem::MlKem1024P384` (features `mlkem`, `nistp`).
2. It reproduces all 10 MLKEM1024-P384 vectors of
   draft-irtf-cfrg-concrete-hybrid-kems-04 Appendix B.3 and the HPKE vector
   of draft-ietf-hpke-pq-05 Appendix A.6, as sender and receiver.
3. It builds for `wasm32-unknown-unknown`; the same vectors pass inside the
   module under Node 26.

`hpke`'s built-in KEM is hard-wired to the `ml-kem` crate, so the form of
Variant A depends on the ML-KEM decision of F-03a:

| F-03a outcome (primary ML-KEM) | `seal_to` |
|---|---|
| `ml-kem` | Variant A as is: `hpke` with features `alloc`, `mlkem`, `nistp`, `chacha`, `hkdfsha2`. |
| **`libcrux-ml-kem`** (applies) | Variant A with **our own `hpke::Kem` implementation** (KEM id `0x0051`) over the hybrid KEM of `pr-crypto`, ML-KEM backend `libcrux-ml-kem`. |

**ADR 0301 (F-03a, commit 107c396) chose `libcrux-ml-kem` as primary, so
the second row applies.** Consequences:

- `pr-crypto` implements `hpke::Kem` for MLKEM1024-P384 itself (seed
  expansion, P-384 leg, C2PRI combiner, libcrux for ML-KEM-1024). `hpke`
  needs only `alloc`, `nistp`, `chacha`, `hkdfsha2` in production; its
  `mlkem` feature stays enabled **only in dev/test builds**, as the oracle.
- The own `Kem` uses `#[doc(hidden)]` items of `hpke` (`Kem::decap`,
  `Kem::NSecret`, `kem::SharedSecret`) and its re-exported `hybrid_array`,
  so `hpke` is pinned with `=0.15.2` and every upgrade is reviewed against
  these items.
- **Acceptance gates** for the own `Kem` (adopted from ADR 0301), all
  required before `seal_to` ships on it:
  1. the draft-ietf-hpke-pq-05 A.6 vector for KEM `0x0051`, **fully from
     `ikm`**: the own `Kem` implements `derive_keypair`
     (`SHAKE256 LabeledDerive(ikm, "DeriveKeyPair", "", 32)`, then the seed
     expansion), so no `unimplemented!()` remains in the trait impl.
     PassReach itself never calls `DeriveKeyPair` (keys are `random(32)`);
  2. a byte-identical differential of at least 10 000 cases against
     `hpke`'s built-in `MlKem1024P384` (key generation, encapsulation,
     decapsulation, **including implicit rejection**);
  3. an independent security critique of the implementation.
- **Fallback order:** (1) own `hpke::Kem` over libcrux; (2) if a gate
  fails, ADR 0301's option A: all ML-KEM runs on `ml-kem` inside `hpke`
  and libcrux is unused in production (there is no bare ML-KEM use, see
  item 5), recorded in its own ADR; (3) Variant B only if `hpke`'s doc-hidden items vanish and no exact
  pin is acceptable.

Spike evidence for the chosen row: `spikes/f03c/tests/extkem.rs` (from the
security critique) implements `hpke::Kem` over `src/hybrid_kem.rs` with a
libcrux backend. It interoperates with the built-in KEM in both directions,
passes the 10 B.3 vectors, refuses to seal to an `ek` with a coefficient
≥ q, and agrees byte for byte with the built-in KEM on 10 000 random cases
including a tampered ML-KEM ciphertext (`DIFF_N=10000 cargo test --release
--test extkem`: "10000 cases, 0 skipped", pass). Its `derive_keypair` is
still `unimplemented!()`, and it does not yet run A.6; gates 1 and 3 are
open for `pr-crypto`, gate 2 is met in the spike.

Variant B was not built. Its KEM exists in the spike as an independent
implementation (`src/hybrid_kem.rs`), used as test oracle and as the KEM of
the own `hpke::Kem`.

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
- `aad` is empty. Everything to be bound goes into `info`; the rules for
  `info` are MUSTs, see "Required spec edits" item 3. This wrapper limits
  `info` to 4096 bytes.
- Opening returns one error value for every failure.
- Sizes: public key 1665, `kem_ct` 1665, `sealed` = plaintext + 16.

### Public-key validation (on import and before every use)

Length exactly 1665; `ek_PQ` passes the FIPS 203 modulus check; `ek_T` starts
with `0x04` and is a point on P-384 with coordinates < p. Compressed and
hybrid encodings are rejected. The identity has no 97-byte encoding. P-384
has cofactor 1, so no subgroup check is needed.

## Required spec edits

These are MUSTs for `spec/protocol.md`; `08` is to be changed accordingly.

1. **Private key format (`08` §2).** `08` §2 says "private keys as seeds
   (ML-KEM 64 B, ML-DSA 32 B, P-384 48 B)". For the KEM this changes to:
   **the MLKEM1024-P384 private key is one 32-byte seed** (HPKE `Nsk` = 32);
   `SHAKE256(seed, 112)` yields the ML-KEM seed (64 B) and the P-384 scalar
   (48 B), which are derived values and never stored or transmitted. The
   48-B P-384 seed in `08` §2 then refers only to the ECDSA half of `sign`.
   Reason: draft-irtf-cfrg-hybrid-kems-12 §5.2 permits separately generated
   or stored component keys only where keys cannot be imported, and notes
   that doing so lowers the binding property from MAL-BIND to LEAK-BIND.
   Storing the component seeds is functionally equivalent (tested), so the
   choice is purely about binding, and `05` §2.4 (security first) decides
   it. Keys are generated as `seed = random(32)`, not via HPKE
   `DeriveKeyPair`; a seed whose P-384 part is not a valid scalar
   (probability about 2^-190) is rejected and a new one drawn.
   This answers ADR 0301's open question 1: `DK_kem` and `IK_kem` are
   MLKEM1024-P384 keys whose **stored form is the 32-byte hybrid seed**.
   `d ‖ z` (64 B) and the P-384 scalar are derived with SHAKE256 at use,
   `d ‖ z` is passed to libcrux `generate_key_pair(d ‖ z)`, and neither is
   ever stored. There is no standalone ML-KEM key in PassReach.

2. **Sender authentication of every `seal_to` grant.** HPKE Base mode does
   not authenticate the sender: anyone who has `DK_kem_pub` (the server
   included) can seal. Authenticity must therefore come from the protocol
   structure around each grant. Per use:

   | Use (label, `08` §9) | Authenticated by | Status |
   |---|---|---|
   | `seal/pairing` (`08` §7.1) | `ps`: `k = HKDF(kem_ss ‖ ps, …)`, `aead_seal` with the transcript hash as AAD; only a holder of `ps` can build an acceptable package. Uses the hybrid KEM directly (item 5), not `seal_to`. | sufficient |
   | `seal/vault-key` (phase 4, `03` §8) | Grant and member entry are signed with the inviter's `IK_sig`; the invitee accepts grants only from pinned contacts. | sufficient |
   | `seal/rekey`: rotation grant `(URK_neu, ASK_neu)` (`08` §4.8, `GET /v1/account/grants`) | **nothing defined** | **must be added** |
   | `seal/recovery` | no `seal_to`: HKDF info for the recovery envelope; the URK it yields must open the current key envelope (ADR 0111) | specified by ADR 0111 |

   Before adopting a rotation grant the device MUST check: (1) the
   `identity_rotate` entry for the grant's `epoch` is the latest one in its
   verified chain (signed by a non-revoked `DK_sig` and by the old and new
   `IK_sig`), and `epoch` is higher than the device's current epoch; (2)
   `urk` opens the key envelope whose hash that entry carries; (3) `ask`
   equals `IdentityKeys.ask` inside that envelope, and `account_id`/`epoch`
   match. Because the envelope is pinned by a signed hash and `aead_seal` is
   key-committing, this authenticates the whole grant; no separate grant
   signature is needed (ADR 0111).

3. **Rules for `info`.**
   - (a) `info` MUST contain the recipient's key identifier computed from
     the **full** recipient public key (`ek_PQ ‖ ek_T`): `key_id = H(pub)`.
     Reason: the C2PRI combiner hashes `ek_T` and `ct_T` but deliberately
     omits `ek_PQ`, and HPKE Base does not feed `pkR` into the key
     schedule. `info` is therefore the only place where the ciphertext is
     bound to the whole public key. `08` §1 defines `key_id = H(pub)[0..16]`
     (128 bit, 64-bit collision resistance); we recommend the full 32-byte
     `H(pub)` here, the 16-byte `key_id` is the minimum.
   - (b) `info` MUST be deterministic CBOR (`08` §1) with a closed schema,
     built only from fields that the grant's authentication (item 2)
     covers, and the recipient MUST recompute it from authenticated data
     and try exactly that value. The structure is F-02's
     `SealInfo = [suite, "seal-info", label, H(kem_pub), scope, epoch]` in
     `spec/protocol.md` (ADR 0111); this ADR adds no fields of its own.
     Reason: ChaCha20-Poly1305 is not key-committing; whoever knows the KEM
     shared secret (the sender) can build one ciphertext that opens under
     two different `info` values. Deriving `info` only from authenticated
     fields makes such a second interpretation unreachable.

4. **No key commitment in `seal_to`** (Variant B would have had one through
   `aead_seal`). Earlier drafts of this ADR justified this with "random
   payloads, no partitioning oracle". The corrected justification: a
   non-committing AEAD lets the party that knows the shared secret, i.e. the
   sender, produce ciphertexts valid under several keys. That is harmless
   here only because (i) every grant is sender-authenticated (item 2), so a
   malicious sender is a holder of a valid device or identity key anyway,
   (ii) the recipient derives exactly one `info` from authenticated fields
   and tries exactly one key (item 3b), and (iii) opening has a single error
   value and no code path tries several keys or `info` values against one
   ciphertext, so no partitioning oracle exists. A future use that breaks
   (ii) or (iii) needs a committing construction.

5. **Pairing (`08` §7.1)** uses the hybrid KEM MLKEM1024-P384 with
   `DK_kem` directly (`kem_encap`/`kem_decap`), without the HPKE key
   schedule; **never ML-KEM-1024 alone** (hybrid-kems-12 §5.2: the
   components are not used separately from the hybrid key). This answers
   ADR 0301's open question 2. A tampered ML-KEM part gives a different
   secret instead of an error, so the following `aead_seal` is what detects
   it. In the spike `kem_encap`/`kem_decap` wrap `hpke`'s doc-hidden
   `Kem::encap_with_rng`/`Kem::decap` and match the independent
   implementation; in `pr-crypto` they are the own `Kem`.

6. **Smaller output** than B: 16 instead of 72 bytes overhead in `sealed`.

## Requirements for `pr-crypto`

Done in the spike and to be carried over:

- `RecipientPrivateKey::from_seed` is fallible: it checks the P-384 part of
  the expanded seed (`hybrid_kem::check_seed`) before calling `hpke`, whose
  `random_scalar` would panic. `generate` redraws, at most 8 times, then
  returns an error (broken RNG).
- Secrets leave the API only as `Zeroizing<[u8; 32]>`: KEM shared secrets
  (`kem_encap*`, `kem_decap`) and the seed (`to_seed`).
- Test helpers (`testing::FixedRng`) only behind a feature that production
  builds never enable.

Still open:

- The own `Kem` validates in `PublicKey::from_bytes`: libcrux
  `validate_public_key` (FIPS 203 modulus check) plus the P-384 point check
  (uncompressed, on the curve). It never panics; the `expect` in the
  spike's `sk_to_pk` (`tests/extkem.rs`) must go, e.g. by keeping the
  derived public key inside the validated private-key type. The spike's
  `Pk::from_bytes` does not validate (the encapsulation rejects instead);
  that is not acceptable for `pr-crypto`.
- `derive_keypair` is implemented (gate 1); its only failure, an invalid
  P-384 scalar from the derived seed (about 2^-190), is the one documented
  exception to the no-panic rule, because the trait method is infallible.

- `open_from` returns the plaintext as a plain `Vec<u8>`; `pr-crypto` must
  return a zeroizing secret type.
- Remaining `hpke` panics are unreachable through the wrapper but need a
  documented exception to the no-panic lint: `setup_*` for
  `info.len() + 5 >= 2^16` (wrapper caps `info` at 4096), and
  `encap`/`decap` with a sender key (Auth mode, never passed).
- Fuzzing in CI: the three cargo-fuzz targets of the spike
  (`spikes/f03c/fuzz/`) move to `pr-crypto`.

## Caveats

- **Evidence for the exact triple.** There is no official vector for
  (`0x0051`, `0x0003`, `0x0003`). What is covered, and how independently:
  - KEM: 10 official vectors (concrete-hybrid-kems-04 B.3), passed by
    `hpke` and by the spike's own implementation.
  - KDF/AEAD half: the official RFC 9180 vector DHKEM(P-521), HKDF-SHA512,
    ChaCha20Poly1305, passed by `hpke` and recomputed in Python (key
    schedule incl. context, secret and exporter secret; 8 encryptions; 3
    exports) from the vector's shared secret.
  - Composition: 5 own vectors (`vectors/f03c-selfcheck.json`), recomputed
    outside `hpke` in Rust (`hkdf` + `chacha20poly1305` + own KEM) and in
    Python.
  - **What the Python cross-check covers independently** (standard library
    only, own code): SHAKE256 seed expansion, P-384 scalar validation,
    point arithmetic and ECDH, the C2PRI combiner (SHA3-256), the HKDF-SHA-512
    key schedule of RFC 9180, and ChaCha20-Poly1305 (RFC 8439, with its
    self-test).
  - **What it does not cover:** ML-KEM-1024. `ss_PQ` is taken from the
    vector file, where Rust (`ml-kem`) computed it for the own vectors. The
    second Rust path is not independent of `hpke` either: it shares
    `ml-kem`, `p384` and `chacha20poly1305` with it. ML-KEM-1024 correctness
    rests on F-03a.
  - `spec/vectors/` should adopt `spikes/f03c/vectors/f03c-selfcheck.json`.
- **`hpke` is unaudited** and its source cites the previous draft revisions
  (hybrid-kems-11, concrete-hybrid-kems-03, hpke-pq-04). For this KEM they
  are byte-compatible with the pinned ones: the normative pseudocode did not
  change and the current vectors pass.
- **Dependencies.** `cargo deny check` (spike `deny.toml`): advisories,
  bans, licenses, sources ok; one duplicate-version warning (`syn`).
  `cargo audit`: no advisory for the 86 crates of `Cargo.lock`. The `hpke`
  features compile crates no code path uses: `x-wing`, `x25519-dalek`,
  `curve25519-dalek` (+ `-derive`), `turboshake` (via `mlkem`/`shake`) and
  `p256`, `p521` (via `nistp`). The external-`Kem` route (drop `mlkem`)
  removes `x-wing`, `x25519-dalek`, `curve25519-dalek(-derive)` and
  `turboshake` (checked with `cargo tree`: 59 → 54 crates in the normal
  tree); `p256` and `p521` remain because `nistp` bundles all three curves.
  All of them need cargo-vet entries.
- **libcrux route.** With `libcrux-ml-kem` 0.0.13 added, `cargo deny`
  reports RUSTSEC-2026-0173 (`proc-macro-error2` unmaintained), pulled in at
  build time via `libcrux-intrinsics` → `core-models` → `hax-lib` →
  `hax-lib-macros` (a proc-macro, not linked into the binary). The spike's
  `deny.toml` carries an `ignore` with that reason; `pr-crypto` needs the
  same exception with a review date. With it: advisories, bans, licenses,
  sources ok; `cargo audit` exits 0 with "1 allowed warning".
- **Timing.** Rejecting an invalid ephemeral point is faster than an AEAD
  failure. It depends only on public data. No timing measurements were made.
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
