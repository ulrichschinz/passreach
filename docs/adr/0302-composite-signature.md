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

```
0. label: 1…255 bytes, each in 0x21…0x7E (printable ASCII, no space); else error.
1. M   = label ‖ 0x00 ‖ msg
2. PH  = SHA-512(M)                                                 64 bytes
3. M'  = Prefix ‖ Label ‖ 0x0C ‖ ctx ‖ PH                          142 bytes
         (0x0C = len(ctx) as one byte)
4. rnd = 80 bytes from the CSPRNG; on failure: error, nothing is signed.
5. mldsaSig = ML-DSA-87.Sign(sk, M', ctx_mldsa = Label, rnd = rnd[0..32])
              FIPS 204 Algorithm 2, pure (not HashML-DSA), hedged       4627 bytes
6. e   = SHA-384(M')
   (r, s) = ECDSA-P-384 over e, nonce k from RFC 6979 (HMAC-SHA-384)
            with rnd[32..80] as additional input k'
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
5. valid only if 3 and 4 both hold. Both are always evaluated; the caller learns
   only "invalid".
```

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

WASM code, stand-alone: sign + verify 98 kB raw / 33 kB brotli with `opt-level="s"`
and `wasm-opt -Os` (282 kB / 59 kB at `opt-level=3`); verify only 73 kB / 26 kB.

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
  together with the label alphabet makes `(label, msg) → M` injective.
- **Low-S and canonical DER**: removes the trivial ECDSA malleation `(r, n−s)` and
  alternative encodings. Cost: signatures from other RFC 10073 signers that emit
  high-S are rejected — both official vector signatures are such signatures. They are
  tested through the RFC-level entry point, which is not exposed to the protocol.
- **Hedged ECDSA**: with a broken RNG the nonce still depends on key and message, so
  two different messages never share a nonce (test `constant_rng_does_not_repeat_ecdsa_nonce`).
- **Verify after sign**: a faulty ECDSA signature can leak the private scalar; about
  1.5 ms per signature buys that it never leaves the function.
- **DER instead of fixed `r ‖ s`**: fixed width would give a constant signature
  length but would no longer be RFC 10073, and the vectors would not apply.

## Caveats

- **Not strongly unforgeable.** Two signatures by one key over one message can be
  recombined into a third valid one (test `not_strongly_unforgeable_by_design`), and a
  quantum attacker can re-sign the ECDSA half. Signature bytes are not unique.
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
7. Signature bytes MUST NOT be used as identifiers, deduplication keys or inputs to a
   hash chain; refer to signed objects by the hash of the signed content.
8. Component keys MUST NOT be reused outside the composite; each composite key has two
   independently generated seeds.
9. `key_id = SHA-512(2689-byte public key)[0..16]`.
