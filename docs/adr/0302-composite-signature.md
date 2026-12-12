# ADR 0302 — Composite signature: RFC 10073 MLDSA87-ECDSA-P384-SHA512 as own glue code

Status: accepted (spike F-03b / K-02, 2026-12-11) · Evidence: `spikes/f03b/RESULTS.md`

## Context

`03-sicherheitsarchitektur-krypto.md` chooses a hybrid signature "Composite ML-DSA-87 +
ECDSA-P-384 (SHA-512) nach RFC 10073", both components must verify, ML-DSA hedged.
`08-protokoll-praezisierung.md` §2 defines `sign(sig_priv, label, msg)` with message
`label ‖ 0x00 ‖ msg`, private keys as seeds (ML-DSA 32 B, P-384 48 B) and
`key_id = H(pub)[0..16]`. No Rust crate implements RFC 10073. Spike F-03b had to show
that a small glue layer over existing crates passes the official test vectors, signs
hedged, and verifies in WASM in under 30 ms.

Facts checked on 2026-12-11:

- RFC 10073 (Proposed Standard, November 2026, from
  `draft-ietf-lamps-pq-composite-sigs-19`) is the current document.
- Our combination is `id-MLDSA87-ECDSA-P384-SHA512`, OID `1.3.6.1.5.5.7.6.49`.
- "SHA512" in the name is the pre-hash of the message. The ECDSA component itself is
  `ecdsa-with-SHA384`.
- The RFC does not say how the ECDSA nonce or the ML-DSA randomness is produced and
  does not require low-S. It declares the scheme EUF-CMA, not SUF-CMA (§9.2.2).

## Decision

1. PassReach signatures are **RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512`, unmodified**,
   implemented as glue code in `pr-crypto` over `ml-dsa`, `p384`, `ecdsa`, `sha2`.
2. The PassReach label goes **inside the signed message** (`M = label ‖ 0x00 ‖ msg`),
   and the RFC application context is the fixed string **`ctx = "passreach/v1"`**.
   The fixed ctx is an addition to `08` §2: it binds every signature to PassReach and
   to the protocol version at no cost.
3. The verifier is stricter than the RFC in encoding only (canonical DER, no trailing
   bytes, **low-S only**, uncompressed point only). Every PassReach signature remains
   a valid RFC 10073 signature.
4. ML-DSA signs hedged; ECDSA signs hedged as well (RFC 6979 derivation with fresh
   random bytes as additional input). Every fresh signature is verified before it is
   returned.
5. `ml-dsa` (RustCrypto) is the primary ML-DSA implementation; `libcrux-ml-dsa` is a
   test oracle only.

## Exact construction

All strings are ASCII bytes without terminator; `‖` is concatenation.

### Constants

```
Prefix = "CompositeAlgorithmSignatures2025"                     32 bytes
         436f6d706f73697465416c676f726974686d5369676e61747572657332303235
Label  = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"                    33 bytes
ctx    = "passreach/v1"                                         12 bytes
```

### Keys

```
private key (stored)  = mldsa_seed (32) ‖ p384_seed (48)                      80 bytes
  mldsa_seed : ξ of FIPS 204 ML-DSA.KeyGen_internal (Algorithm 6)
  p384_seed  : private scalar d, big-endian, 1 ≤ d < n; otherwise the key is rejected
               (probability ≈ 2^-190 for random bytes; generation draws again)
public key            = mldsaPK (2592) ‖ 0x04 ‖ X (48) ‖ Y (48)             2689 bytes
  mldsaPK    : FIPS 204 pkEncode
  X, Y       : affine coordinates of d·G on P-384, big-endian (uncompressed SEC1)
key_id                = SHA-512(public key)[0..16]
```

The two seeds are generated independently from the CSPRNG and are used for nothing
else. A component key must never be used alone or in another composite (RFC §9.3).

The RFC private-key encoding (`mldsa_seed ‖ ECPrivateKey` DER, 96 bytes) is supported
only for import and tests; it carries the same two values.

### Sign

Input: private key, `label`, `msg`.

With a fixed `rnd` the whole signature is a deterministic function of the inputs.
`spikes/f03b/vectors/passreach-f03b-kat.json` is such a vector (it also lists `M'`
and the ECDSA nonce `k`); the test `tests/kat.rs` recomputes the ML-DSA half with
`libcrux-ml-dsa` and the nonce, `r` and `s` with an independent RFC 6979
implementation, and `tests/kat_ecdsa_xcheck.py` repeats the ECDSA half in pure Python.

```
0. label: 1…255 bytes, each in 0x21…0x7E (printable ASCII, no space); else error.
1. M   = label ‖ 0x00 ‖ msg
2. PH  = SHA-512(M)                                                 64 bytes
3. M'  = Prefix ‖ Label ‖ 0x0C ‖ ctx ‖ PH                          142 bytes
         (0x0C = len(ctx) as one byte)
4. rnd = 80 bytes from the CSPRNG; on failure: error, nothing is signed.
5. mldsaSig = ML-DSA-87.Sign(sk, M', ctx_mldsa = Label, rnd = rnd[0..32])
              FIPS 204 Algorithm 2, pure (not HashML-DSA), hedged       4627 bytes
6. h1  = SHA-384(M')                                              48 bytes
   k   = RFC 6979 §3.2 with HMAC-SHA-384 (hlen = qlen = 384) and the
         additional data k' = rnd[32..80] of §3.6:
           x  = p384_seed (48 bytes, int2octets(d))
           h  = bits2octets(h1) = (h1 as big-endian integer) mod n, 48 bytes
           V  = 0x01 × 48 ; K = 0x00 × 48
           K  = HMAC_K(V ‖ 0x00 ‖ x ‖ h ‖ k') ; V = HMAC_K(V)
           K  = HMAC_K(V ‖ 0x01 ‖ x ‖ h ‖ k') ; V = HMAC_K(V)
           repeat: V = HMAC_K(V); k = V as big-endian integer;
                   if 1 ≤ k < n (and r ≠ 0, s ≠ 0 below): done
                   else K = HMAC_K(V ‖ 0x00) ; V = HMAC_K(V)
   r   = (k·G).x mod n ;  s = k⁻¹ · (e + r·d) mod n,  e = h1 as integer mod n
   if s > n/2: s = n − s
   ecSig = DER( SEQUENCE { INTEGER r, INTEGER s } )                  ≤ 103 bytes
7. sig = mldsaSig ‖ ecSig
8. Verify(public key, label, msg, sig) must succeed; else error and sig is discarded.
```

### Verify

Input: public key bytes, `label`, `msg`, `sig`. Output: valid or one single error.

```
0. Public key: exactly 2689 bytes; byte 2592 is 0x04; the point is on the curve.
   label as in Sign step 0.
1. 4635 ≤ len(sig) ≤ 4731, else invalid.
   mldsaSig = sig[0..4627], ecSig = sig[4627..]
2. M, PH, M' as in Sign steps 1–3.
3. mldsaSig decodes (FIPS 204 sigDecode, ‖z‖∞ < γ1 − β) and
   ML-DSA-87.Verify(mldsaPK, M', mldsaSig, ctx_mldsa = Label) holds.
4. ecSig is a DER Ecdsa-Sig-Value that
   - spans ecSig completely (no trailing bytes),
   - is canonical: re-encoding (r, s) yields exactly ecSig,
   - has 1 ≤ r < n and 1 ≤ s ≤ (n−1)/2,
   and ECDSA-P-384 verification over SHA-384(M') holds.
5. valid only if 3 and 4 both hold. The caller learns only "invalid", never which
   check failed.
```

Order of evaluation in the spike, for the record (verification handles public data
only, so this is not a side-channel requirement). The checks are not all evaluated:
a wrong total length (step 1) exits early, before any signature verification (the
message has been hashed by then). Otherwise the ML-DSA check runs first; if
`sigDecode` fails, ML-DSA verification is skipped. Then the ECDSA check runs; if the
length or DER checks of step 4 fail, it exits early and the curve arithmetic is
skipped. An implementation may also stop after the first failed component (RFC 10073
§3.3 allows it).

### Sizes

| Object | Bytes |
|---|---|
| private seeds | 80 |
| public key | 2689 |
| signature | variable; 4729 or 4730 in practice, limit 4731, encode with a length prefix |
| `M'` | 142 |

## Measured (details and spread in `spikes/f03b/RESULTS.md`)

Apple M5, WASM `opt-level=3`, median / p95 in ms:

| | Node 26 | Chromium 160 |
|---|---|---|
| verify, key decoded | 1.4–1.6 / 1.4–3.0 | 1.7–1.8 / 1.9–2.0 |
| verify incl. public key decode | 1.5–1.8 / 1.6–1.9 | 2.0–2.1 / 2.1–2.2 |
| sign (incl. self-verification) | 3.1–3.7 / 4.3–5.5 | 3.9–4.4 / 5.7–5.8 |
| key generation from seeds | 1.6–1.9 / 1.6–1.9 | 2.0–2.2 / 2.2–2.3 |

Target "verify < 30 ms" is met with a factor of about 15–20 on this machine. The
size-optimised build is about 35 % slower and still far inside the target.

WASM code, **minus baseline** (module size minus an otherwise identical module that
exports only `alloc`/`dealloc`; the baseline itself is 12–18 kB): sign + verify
98 kB raw / 33 kB brotli with `opt-level="s"` and `wasm-opt -Os` (282 kB / 59 kB at
`opt-level=3`); verify only 73 kB / 26 kB.

Official vectors: RFC 10073 Appendix E, test case `id-MLDSA87-ECDSA-P384-SHA512` —
`s`, `sWithContext`, the self-signed certificate, and `sk → pk` plus sign/verify all
pass natively; `s`, `sWithContext` and the `sk` checks also pass in WASM.

## Crate versions (exact pins)

`ml-dsa` 0.1.3 · `p384` 0.14.0 · `ecdsa` 0.17.1 · `sha2` 0.11.3 · `rand_core` 0.10.1 ·
`zeroize` 1.9.2 · oracle in tests: `libcrux-ml-dsa` 0.0.13.

`ml-dsa` features: `alloc`, `rand_core`, `zeroize` (not `getrandom`, not `pkcs8`).
The glue takes the RNG as a parameter, so the WASM build needs no `getrandom` backend
of its own.

## Reasons

- **Unmodified RFC construction**: the official vectors then test exactly what ships,
  and any RFC 10073 implementation can verify a PassReach signature given
  `M = label ‖ 0x00 ‖ msg` and `ctx`.
- **Label in `M`, not in `ctx`**: `08` already specifies it, it has no 255-byte
  limit problem, and `ctx` stays free as a fixed protocol tag. The `0x00` separator
  together with the label alphabet makes `(label, msg) → M` injective. `label` here
  is the full registered string of `08` §9, e.g. `passreach/v1/commit`; that it
  repeats the version already present in `ctx` is harmless.
- **Low-S and canonical DER**: removes the trivial ECDSA malleation `(r, n−s)` and
  alternative encodings. Cost: signatures from other RFC 10073 signers that emit
  high-S are rejected — both official vector signatures are such signatures. They are
  tested through the RFC-level entry point, which is not exposed to the protocol.
  **Implementer note:** every PassReach signer, on every platform, must normalise
  `s` itself. Platform ECDSA (OpenSSL, Apple CryptoKit/Security, Android Keystore and
  other FIPS 186 signers) does not normalise and emits high-S for about half of all
  signatures; such a signer would produce signatures that fail on every other device
  roughly every second time. Vector `high-s` in
  `spikes/f03b/vectors/passreach-f03b-kat.json` must be rejected by every verifier.
- **Hedged ECDSA**: with a broken RNG the nonce still depends on key and message, so
  two different messages never share a nonce (test `constant_rng_does_not_repeat_ecdsa_nonce`).
- **Verify after sign**: a faulty ECDSA signature can leak the private scalar; about
  1.5 ms per signature buys that it never leaves the function.
- **DER instead of fixed `r ‖ s`**: fixed width would give a constant signature
  length but would no longer be RFC 10073, and the vectors would not apply.

## Caveats

- **Not strongly unforgeable.** RFC 10073 §9.2.2: "Consequently, applications where
  SUF-CMA security is critical SHOULD NOT use Composite ML-DSA." Two signatures by one
  key over one message can be recombined into a third valid one (test
  `not_strongly_unforgeable_by_design`), a quantum attacker can re-sign the ECDSA
  half, and hedged signing gives different bytes each time anyway. Signature bytes
  are not unique. PassReach is compatible with this only if no protocol hash covers
  signature bytes — see "Hashes of signed structures" below.
- The official vector set for this combination is one key and three signatures. No
  second composite implementation was run against ours.
- `ml-dsa` is a 0.1.x crate that is weeks old in this version (0.1.3 of 2026-12-09,
  a side-channel fix); `ecdsa` 0.17.0 was yanked. Keep exact pins, keep the
  `libcrux-ml-dsa` differential test in CI, and re-run all vectors on every bump.
- The `ecdsa` 0.17.1 changelog reports a P-521 prehash bug fixed in that release. It
  does not affect P-384, but the fallback `MLDSA87-ECDSA-P521-SHA512` named in `03`
  must not be adopted without its own vector run.
- Constant-time behaviour of the component crates in WASM was not assessed.
- The glue has not been reviewed externally.
- Timings come from one fast desktop CPU.

## What `spec/protocol.md` must say

1. Algorithm: RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` (OID 1.3.6.1.5.5.7.6.49), with
   the constants, key formats and the Sign/Verify steps above, byte for byte.
2. `M = label ‖ 0x00 ‖ msg`; label alphabet 0x21…0x7E, length 1…255; a registry of all
   labels in use; RFC `ctx = "passreach/v1"`. A change of either hash, curve or
   parameter set requires a new ctx value.
3. ECDSA hash is SHA-384 over `M'`; the pre-hash of `M` is SHA-512.
4. Verifiers MUST reject: wrong lengths, trailing bytes, non-canonical DER, `s > n/2`,
   compressed or invalid points, and any signature where either component fails.
   One error value.
5. Signers MUST use fresh randomness for ML-DSA (hedged), MUST NOT use deterministic
   ML-DSA, MUST emit low-S canonical DER, and MUST verify before releasing a signature.
6. Signatures are variable length (≤ 4731) and are carried with an explicit length.
7. Signature bytes MUST NOT be used as identifiers, as deduplication or storage keys,
   or as input to any hash that is stored, pinned, chained or compared across copies.
   Details in "Hashes of signed structures" below.
8. Component keys MUST NOT be reused outside the composite; each composite key has two
   independently generated seeds.
9. `key_id = SHA-512(2689-byte public key)[0..16]`.
10. Signers on every platform MUST normalise ECDSA `s` to low-S themselves (see the
    implementer note under Reasons); the conformance vectors include a high-S
    signature that must be rejected.
11. The ECDSA nonce is derived as in Sign step 6 (RFC 6979 §3.2 with the 48 random
    bytes as §3.6 additional data), so that vectors with fixed `rnd` are reproducible.

### Hashes of signed structures (makes rule 7 concrete)

`08` hashes signed objects in several places without saying whether the signature is
part of the hashed bytes. It must not be. **Every hash below is `H` of the canonical
encoding of the structure without its signature or signatures**; signatures travel
next to the structure and never enter a hash that is stored, pinned, chained or
compared, and are never used as a key.

| Hash in `08` | Where | Must be defined as |
|---|---|---|
| `prev_hash` of an account-chain entry; the remembered head `(seq, hash)` | §3.3 | `H([suite, "chain", account_id, seq, prev_hash, type, payload, time, signer])`, without any of its signatures (one, or several for `genesis` and `identity_rotate`) |
| Genesis hash | §3.1, §7.1 (pairing link `g=`, SAS input), §7.2, §11 (emergency kit) | hash of the `seq = 0` entry as above, without the `IK_sig` and `DK_sig` signatures |
| `parent_hash` of a commit | §4.1, §4.2, §4.3 | `H(Commit)` = hash of the commit array without the author's signature |
| `commit_hash` in `device_revoke.vault_heads` | §3.3, §4.3 | the same `H(Commit)` |
| ancestor / fork comparison ("anderer Hash bei gleichem Zähler") | §4.7 | compares `H(Commit)` resp. the chain-entry hash as above |
| `chain_head{seq,hash}`, `vaults[].head{counter,hash}` | §8 | the same two hashes |
| Server-Fingerprint | §7.1 (pairing link `f=`), §7.2, §11 (emergency kit); `03` line 202 (pinning) | `H(srv_sig_pub)`, the hash of the server's signature public key only; **never** a hash of the signed `GET /v1/server` document or of its signature |

Reason: the same device signing the same commit or chain entry twice (retry after a
lost response, re-upload after a server restore in §4.7) produces different, equally
valid signature bytes because signing is hedged; a mix of two such signatures is
valid too; and an attacker who can break ECDSA can replace the ECDSA half of any
stored signature. If a hash covered the signature, each of these would change
`parent_hash`/`prev_hash`/the Genesis hash for unchanged content. The §4.7 rule would
then see "another hash at the same counter" and put honest clients into "Server nicht
vertrauenswürdig", a pinned Genesis hash could stop matching, and a malicious server
could trigger this at will once ECDSA is breakable.

Consequences to write down in the spec:

- Two copies of a structure with equal content hash and different valid signatures
  are the same object. Storage and CAS key on the content hash; the server keeps one
  valid signature (the first it accepted).
- The signed message of a structure is its canonical encoding, the same bytes that
  are hashed; the signature is not an element of the signed array.
- A signature is always verified against the structure it arrives with; a valid hash
  never replaces signature verification.

Not affected, because no signature is inside the hashed bytes: `H(Record)` in
`ops` and `state_root` (§4.1; records are not signed individually), `H(aad)` and the
key commitment of the AEAD envelope and the password/key envelopes (§2, §3.1, §3.2),
`H(token)` (§7.3), blob hashes (§8), and `key_id` (hash of a public key).

The pairing transcript hash (§7.1 step 4, AAD of the handover package) contains no
signatures either; `08` does not define its inputs, and F-02 must define it (without
signature bytes).

Allowed although they do cover signatures: `H(request-body)` and `H(response-body)`
inside a signed server response (§7.3). Bodies of commit and chain uploads and of
commit, chain and snapshot downloads contain signatures. These hashes bind one
request/response exchange only; they are never stored, pinned, chained or compared
across copies, so a different but valid signature cannot cause a false mismatch.

### Other issues found in `08` (outside this spike)

- §7.3 names the label of signed server responses as bare `server-response`, while
  §1 and §9 require every label to carry the prefix (`passreach/v1/server-response`)
  and §7.3 itself writes `passreach/v1/auth` in full two lines earlier. The spec must
  use the full string; with the bare one, client and server could disagree on `M`.
- §2 abbreviates the scheme as "ECDSA-P-384"; `03` adds "(SHA-512)". The spec should
  state both hashes (rule 3).

## Requirements for C-01 (`pr-crypto`), from the review of this spike

The spike code is not changed for these; they are conditions for the production crate.

1. **Residual copies of secrets.** The spike wipes its own buffers and enables the
   `zeroize` features, but copies remain that it does not control: the seed arrays
   passed by value into `from_seeds`/`ExpandedSigningKey::from_seed`, temporaries
   inside `ml-dsa`, `ecdsa`, `rfc6979` and `crypto-bigint` during key expansion and
   signing, moved-from stack slots, and (in WASM) linear memory that is never
   returned to the host. C-01 must take secrets by reference in zeroizing containers,
   wipe what it owns, and document the remaining exposure honestly instead of
   claiming complete erasure.
2. **No lax verification in the public API.** `verify_rfc(…, SPolicy::Any)` and
   `hazmat_ecdsa_p384_sha384_verify` exist for the official vectors and Wycheproof.
   In `pr-crypto` they must be `cfg(test)` or behind a non-default test-only feature;
   the only public verification is the PassReach profile (low-S, fixed ctx).
3. **Key generation function.** `generate(rng) -> (seeds, public key)`: two
   independent CSPRNG draws (32 and 48 bytes), redraw the P-384 seed while it is 0 or
   ≥ n (never reduce mod n, never derive one seed from the other), RNG failure is an
   error. Tests: range edge cases, independence of the two draws, failing RNG.
4. **Coverage.** Line coverage ≥ 90 % for the signature module, as `05` §2.3 requires
   for `pr-crypto`. Measured for the spike with `cargo llvm-cov` 0.9.4 over all tests:
   `src/lib.rs` has 82.99 % line coverage (241 lines, 41 missed; 81.74 % with
   `--release`), below the target. A review measurement of 79.25 % could not be
   reproduced with the current tests; either way the target is not met.
5. The official RFC 10073 vectors, the ACVP and Wycheproof sets, the fixed-`rnd` KAT
   with the high-S rejection vector and the `libcrux-ml-dsa` differential test move
   into `pr-crypto` and run natively and in WASM.

## Amendment 2026-12-12 (C-01 fix round 1, SCR-07 item 6)
PassReach's signature length is **4635 … 4730** bytes (ADR 0107: low-S DER
is at most 103 bytes), as in `spec/protocol.md` §3.4, the CDDL `signature`
type and `pr_crypto::SIGNATURE_MAX_LEN`. The "≤ 4731" above (Verify step 1,
the format table, item 6) is the RFC 10073 bound without the low-S rule; in
`pr-crypto` it applies only to the test-only RFC verifier
(`hazmat::verify_rfc`).
