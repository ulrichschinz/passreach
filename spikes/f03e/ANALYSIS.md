# F-03e (K-05): is the AEAD with key binding from `08` §2 sound?

Date: 2026-12-11. Scope: `aead_seal` / `aead_open` of `docs/08-protokoll-praezisierung.md` §2. Code, tests and vectors for the recommended construction are in this directory.

## 0. Result

**Keep XChaCha20-Poly1305 and the HKDF commitment, but change what the HKDF binds.** The construction as written in §2 is a sound *key* commitment and it blocks partitioning oracles. It is **not** a full context commitment: against anyone who knows the key, the AAD is bound only by Poly1305, and that binding costs about 2^65 hash calls to break, not 2^128. The decision rule says doubts lead to a change. The change that removes the doubt is not a different cipher (AES-256-GCM-SIV has the same defect and needs the same wrapper, see §10) but two extra inputs to the HKDF `info`:

```
Original (08 §2)                                Recommended
k_enc  = HKDF(key, "…/aead/enc")                k_enc  = HKDF(key, "…/aead/enc"    ‖ 0x00 ‖ nonce ‖ H(aad))
commit = HKDF(key, "…/aead/commit")             commit = HKDF(key, "…/aead/commit" ‖ 0x00 ‖ nonce ‖ H(aad))
ct = XChaCha20-Poly1305(k_enc, nonce, pt, aad' = H(aad) ‖ commit)          (unchanged)
```

The exact byte-level definition is in §9. Output format and sizes do not change (`commit` 32 B, `nonce` 24 B, `ct` = plaintext + 16 B).

| Property | Original §2 | Recommended |
|---|---|---|
| Key commitment (CMT-1) | yes, ~2^128 | yes, ~2^128 |
| Context commitment (CMT-4: key, nonce, aad, message) | **no: ~2^65** (key holder swaps the AAD) | yes, ~2^128 |
| Partitioning oracle | blocked (one key per query) | blocked (one key per query) |
| Nonce collision under one key | keystream reuse | keystream reuse only if the AAD is also identical |
| `commit` links ciphertexts of one key | yes (same value on every message) | no (fresh per message) |
| Cost per message | 1 SHA-512 over aad + inner AEAD (HKDF cacheable per key) | + 2 HKDF-Expand ≈ 0.9 µs native, 2.4 µs WASM |

Strongest remaining doubt: §12.

## 1. Notions and literature

- **Key commitment / robustness.** A ciphertext should open under one key only. Farshim, Orlandi, Roşie (ToSC 2017) for the notions; Grubbs, Lu, Ristenpart, *Message Franking via Committing Authenticated Encryption* (CRYPTO 2017); Dodis, Grubbs, Ristenpart, Woodage, *Fast Message Franking: From Invisible Salamanders to Encryptment* (CRYPTO 2018) for the "invisible salamander" attack on GCM.
- **Partitioning oracles.** Len, Grubbs, Ristenpart, *Partitioning Oracle Attacks* (USENIX Security 2021, ePrint 2020/1491): with a non-committing AEAD and a low-entropy key (password), an attacker builds one ciphertext that verifies under a whole set of candidate keys. A decryption oracle then answers "is the key in this set" and the password is found by binary search. They build such ciphertexts for AES-GCM, AES-GCM-SIV, ChaCha20-Poly1305 and XSalsa20-Poly1305.
- **Abuse and fixes.** Albertini, Duong, Gueron, Kölbl, Luykx, Schmieg, *How to Abuse and Fix Authenticated Encryption Without Key Commitment* (USENIX Security 2022, ePrint 2020/1456): practical attacks, a "padding fix" (leading zero block) and a generic fix that derives an encryption key and a separate commitment string from the key with collision-resistant PRFs. Gueron, *Key Committing AEADs* (ePrint 2020/1153) is the basis of the AWS Encryption SDK design. The original §2 is this pattern.
- **Finer notions.** Bellare, Hoang, *Efficient Schemes for Committing Authenticated Encryption* (EUROCRYPT 2022, ePrint 2022/268): CMT-1 (ciphertext commits to the key), CMT-3 (to key, nonce, AAD) and CMT-4 (to key, nonce, AAD, message); CMT-3 and CMT-4 are equivalent, CMT-4 strictly implies CMT-1. Their HtE transform turns a CMT-1 scheme into a CMT-4 scheme by replacing the key with a hash of key, nonce and AAD. The recommended construction applies this idea to both derived values.
- **Why to aim for the full notion.** Chan, Rogaway, *On Committing Authenticated Encryption* (ESORICS 2022, ePrint 2022/1260): argue that the right goal is commitment to the whole context and give the CTX construction (replace the tag T by H(K, N, A, T)). Menda, Len, Grubbs, Ristenpart, *Context Discovery and Commitment Attacks: How to Break CCM, EAX, SIV, and More* (EUROCRYPT 2023, ePrint 2023/526): schemes can fail when the attacker controls other parts of the context; new attacks on CCM, EAX, SIV, GCM, OCB3.
- **Newer.** Bellare, Hoang, *Succinctly-Committing Authenticated Encryption* (ePrint 2024/875); Chen, Karadžić, *Committing Authenticated Encryption: Generic Transforms with Hash Functions* (EUROCRYPT 2025), whose starting point is that existing generic transforms either do not commit to the full context or are not black-box; RFC 9771, *Properties of AEAD Algorithms* (CFRG, May 2025), which lists key commitment and full commitment as separate properties. No 2025/2026 result was found that attacks the "derive key and commitment with a collision-resistant KDF" pattern itself.
- **Practice.**
  - libsodium documentation (AEAD, "Robustness"; read for this spike): AES-GCM and ChaCha20-Poly1305 admit efficiently computable multiple keys for one (ciphertext, tag); recommended fix: prepend `H(key, nonce ‖ ciphertext_tag)` and verify it before decryption; if the attacker controls the AD, include it: `H(key, nonce ‖ ciphertext_tag ‖ ad)`. So libsodium also tells users to bind nonce and AD, not the key alone.
  - AWS Encryption SDK (since 1.7/2.0): committing algorithm suites derive the data key and a 32-byte commitment string with HKDF-SHA-512, per message. Closest deployed relative of this construction.
  - Tink documentation (read for this spike) labels XChaCha20-Poly1305, AES-GCM-SIV and AES-EAX "not key-committing", AES-CTR-HMAC "key-committing". No built-in fix.
  - age: passphrase (scrypt) recipient stanzas must be the only stanza of a file, which removes the multi-key decryption oracle; the header carries an HMAC keyed from the file key. (From memory and the age Rust crate docs; the spec was not re-read.)

Citations other than the two pages marked "read for this spike" are from prior knowledge, cross-checked against search results for title, venue and ePrint number only.

## 2. Question 1: which notion does the original §2 achieve?

Treat the transmitted triple `(commit, nonce, ct)` as the ciphertext.

**CMT-1 holds.** If one triple opens under keys K1 ≠ K2, then `HKDF(K1, L_COM) = HKDF(K2, L_COM)`: a collision in a 256-bit hash output (§3). Generic cost 2^128.

**CMT-4 does not hold at the 128-bit level.** Take one key K (so one `k_enc`, one `commit`) and one nonce. The attacker knows the one-time Poly1305 key (r, s). The AAD digest `H(aad)` fills the first two 16-byte MAC blocks c1, c2; with N MAC blocks their contribution to the tag is `r^(N-1) · (c1·r + c2) mod p`, p = 2^130 − 5. So two AADs give the same tag for every ciphertext as soon as

```
g(aad) := ( (lo(H(aad)) + 2^128) · r + (hi(H(aad)) + 2^128) ) mod p        collides.
```

`g` has about 2^130 values. A collision costs about 2^65 evaluations (one SHA-512 and one multiplication each), memoryless with a rho search, and the attacker is free to restrict both inputs to well-formed headers (the 16 random bytes of an `item_id` are enough freedom). 2^65 is the order of magnitude of the published SHA-1 collision computations; it is far below the 2^128 the rest of the design aims for.

The test `original_s2_does_not_bind_the_aad_digest_against_a_key_holder` shows the algebraic part concretely: given a sealed message under digest h1, a second digest h2 ≠ h1 that the original `aead_open` accepts for the same `(commit, nonce, ct)` is found in microseconds. What it does not do is the 2^65 search for an AAD with that digest.

Without `H(aad)` (raw AAD into Poly1305) the same attack would cost nothing. So `H(aad)` raises the bar from 0 to 2^65, by accident rather than by design.

Other cheap routes were checked and are no better for the attacker: forcing r = 0 by choice of key and nonce (then every AAD and ciphertext verify) needs 106 clamped bits to be zero, 2^106 work; p is prime, so there are no other degenerate r.

**Who is this attacker?** Only someone who knows the key: a member of a shared vault (Phase 4), a compromised or revoked device. An outsider, including the server, still faces ordinary AEAD integrity. And in PassReach the record header is additionally fixed by `H(Record)` in the signed commit, so no end-to-end attack in the current protocol was found. It is still a property the documents claim ("AAD bindet Tresor-ID, Item-ID, Revision", `02` BW05) and that holds against insiders only at 65 bits. That is a doubt in the sense of the decision rule, and it is cheap to remove.

## 3. Question 2: is a separately transmitted `commit = HKDF(key, label)` a sound key commitment?

Yes.

- **Collision resistance over keys.** `HKDF(key, info)[0..32]` = `HMAC(PRK, info ‖ 0x01)[0..32]` with `PRK = HMAC(0^64, key)`. The key is a fixed 32 bytes, PRK a fixed 64 bytes (shorter than the 128-byte block, so no key-hashing ambiguity in HMAC), and `info` is unambiguous (§7). Each HMAC is two nested SHA-512 calls over an injective encoding of its inputs. Two different (key, info) pairs with the same output therefore give either a SHA-512 collision or a collision in a SHA-512 output truncated to 256 bits. Generic cost 2^128. No structural attack on (truncated) SHA-512 is known.
- **32 bytes is the right length.** 16 bytes would give 2^64 and is not acceptable; more than 32 bytes gains nothing while everything else sits at 128 bits collision / 256 bits key strength.
- **An attacker who chooses keys.** He can compute `commit` for any key he picks. What he needs for an attack is one commit value shared by two (salamander) or k (partitioning oracle) keys: a collision or a k-collision in the 256-bit output, at least 2^128. He can therefore put at most one candidate key behind each ciphertext he submits.
- **Quantum.** Collision search by Brassard-Høyer-Tapp is about 2^85 queries with an equally large quantum memory; under realistic cost models it is no better than the classical 2^128.
- **What `commit` leaks.** It is a PRF output under a label used nowhere else, so it gives nothing about `k_enc` or the key beyond being a verifier for key guesses. The Poly1305 tag is such a verifier anyway. In the original, `commit` is the same on every message of a key and so links them; in the recommended form it is fresh per message.
- **Precondition.** The key must be 32 uniformly random bytes or the output of a KDF. A raw password must never be passed in. (`K_unlock` and the PIN key come out of Argon2id/HKDF: fine.)

## 4. Question 3: does binding `commit` into the AAD add anything?

Almost nothing, and nothing that the security argument uses.

- Against an attacker who chooses keys it adds nothing: he knows both derived keys and both `aad'` values and still makes the inner AEAD accept one `(nonce, ct, tag)` under both. The test `the_same_attack_fails_against_the_construction` does exactly that and then shows that the explicit comparison is what rejects him.
- Against an outsider, a changed `commit` is already caught by the comparison.
- The one thing it gives: an implementation that forgot the comparison but fed its own recomputed commit into `aad'` would still reject outsiders' changes. That is robustness against an implementation mistake, not a security property.

Recommendation: keep it. It costs two Poly1305 blocks, keeps the diff to §2 minimal, and keeps the original argument valid as a second line. The spec must say that the explicit constant-time comparison is mandatory and that the AAD binding does not replace it.

## 5. Question 4: nonce handling and limits

- 24 random bytes per message. Collision probability among q messages under one key is about q² / 2^193: 2^-97 at q = 2^48, 2^-65 at q = 2^64. Limit for the spec: **at most 2^64 messages per key** (unreachable in practice; stated so that a limit exists).
- In the recommended construction the nonce and `H(aad)` select a per-message `k_enc`. A repeated nonce under one key reuses the keystream only if the AAD is identical too. In PassReach the AAD is almost always unique per message (record header with `item_id` and `revision`; pairing transcript hash), and record bodies use a fresh `item_key` per revision anyway. This is not nonce-misuse resistance in the formal sense, but it removes most of the damage a bad RNG could do.
- Message length: XChaCha20's counter allows 2^32 blocks (256 GiB); PassReach seals at most 8 MiB at once. The spike caps plaintext at 64 MiB. Poly1305 forgery probability per attempt is at most 8·⌈L/16⌉ / 2^106: 2^-85 for 4 MiB, 2^-98 for 512 B.
- ChaCha20 is a PRF, not a permutation: no 2^64-block birthday limit as with AES modes.
- The nonce must be generated inside `aead_seal` from the OS CSPRNG. The spike API takes it as a parameter only to make tests and vectors deterministic.

## 6. Question 5: `H(aad)` versus raw AAD

- **Ambiguity.** `aad' = H(aad) ‖ commit` is two fixed 32-byte fields, so there is no boundary ambiguity. (Raw AAD would not be ambiguous inside the RFC 8439 AEAD either, which authenticates both lengths, but a variable-length AAD followed by `commit` would need a length prefix.)
- **Length extension.** Not relevant: H is not used as a MAC, and a SHA-512 output truncated to 256 bits does not expose the chaining state. Note for the spec: `H` is the first 32 bytes of SHA-512, which is *not* SHA-512/256 (different initial values).
- **Cost.** AAD binding now rests on collision resistance of truncated SHA-512 (2^128) instead of on Poly1305 alone. In the recommended construction the digest is what goes into the HKDF `info`, which is why hashing is kept.
- **Canonical encoding.** The AEAD treats AAD as opaque bytes. Whoever builds the AAD must produce exactly one byte string per meaning: deterministic CBOR, closed schema, starting with `[suite_id, struct_type]` (`08` §1). Three findings in the current text:
  1. `wrapped_item_key` and `sealed_body` use the **same** AAD (`RecordHeader`). They are under different keys, so this is not exploitable by an outsider, but nothing in the AAD says which of the two fields a ciphertext is. Use two struct types (for example `"record-key"` and `"record-body"`).
  2. The key envelope uses `aad = [account_id, epoch]` without `[suite_id, struct_type]`. Add the prefix.
  3. `03` §3.2 lists `commit_tag` *inside* the envelope header that is used as AAD. With the recommended construction `commit` depends on the AAD, so the AAD must be the header **without** `commit`, `nonce` and `ct`. The envelope hash in the account chain still covers the whole envelope.

## 7. Question 6: are `k_enc` and `commit` independent?

Yes, under the standard assumption that HMAC-SHA-512 is a PRF.

- Empty salt means `PRK = HMAC-SHA-512(0^64, key)`. For a uniformly random 32-byte key the extract step is not needed for security and does no harm; PRK is a uniform-looking 64-byte PRF key.
- `k_enc` and `commit` are HMAC outputs under PRK on different inputs. A PRF evaluated on two distinct inputs gives independent-looking outputs: publishing `commit` tells nothing about `k_enc`.
- **Distinct inputs.** Original: the labels differ and neither is a prefix of the other. Recommended: `info = label ‖ 0x00 ‖ nonce(24) ‖ h_aad(32)`; the labels are ASCII without 0x00, so the separator makes the parse unique even if a later label extends an existing one. This is the same convention as `sign` (`label ‖ 0x00 ‖ msg`).
- The two labels must be reserved in the label register (`08` §9). No other HKDF call on the same keys (VK, item key, `K_unlock`, …) may use an `info` beginning with either label. `URK` is also an HKDF input elsewhere (`"…/identity"`, `"…/account-vault"`); those use other labels and stay separated as long as the register is duplicate-free.

## 8. Question 7: which PassReach scenarios need commitment, and are they covered?

| Scenario | Needs | Original §2 | Recommended |
|---|---|---|---|
| **A. Partitioning oracle on the master password** via a forged password envelope: a malicious server sends an envelope that opens under many candidate `K_unlock` and watches whether the client continues | key commitment | covered | covered |
| **B. Same against the extension PIN** (`aead_seal(Argon2id(PIN), …)` in `storage.session`, 5 attempts) | key commitment | covered | covered |
| **C. One record, two contents** (invisible salamander): a malicious vault admin hands members different `VK` values for one epoch and writes one Record that decrypts differently for each; all hashes and the signed commit agree | key commitment on `wrapped_item_key` and `sealed_body` | covered: only one group can open, the other sees "damaged item" | covered |
| **D. Server swaps wrapped keys or records** between items, revisions or vaults (no key knowledge) | AEAD integrity with AAD | covered | covered |
| **E. Insider re-labels a ciphertext**: a key holder produces one sealed value valid under two headers | context commitment | **2^65** | covered |
| **F. Multi-recipient `seal_to`** (variant B: one `aead_seal` per recipient under a KEM-derived key) | nothing at AEAD level: the sender can give each recipient different content anyway; agreement on the shared `VK` must come from the protocol (see C) | n/a | n/a |
| **G. Pairing payload** under `HKDF(kem_ss ‖ ps)` | integrity; commitment is defence in depth | covered | covered |

Honest qualifications:

- **A is already hard without commitment.** `K_unlock` depends on the 256-bit ASK. A server without the ASK cannot compute a single candidate key, so it cannot build a partitioning ciphertext. An attacker who has the ASK *and* the real envelope can guess offline, where the oracle adds nothing. The envelope hash in the signed account chain is a further barrier. Commitment matters in the remaining case: ASK known, real envelope not available, client usable as an oracle. There it reduces each query from "k passwords" (k up to roughly ciphertext length / 16) to one.
- **B**: an attacker who can read `storage.session` has the real ciphertext and guesses offline (cost: Argon2id per guess). Commitment is defence in depth.
- **C is the case that needs key commitment for real**, in Phase 4.
- **E has no end-to-end exploit that could be constructed**, because `H(Record)` in the signed commit pins the header (§2).

So the commitment is mostly defence in depth in v1 and becomes load-bearing with shared vaults. That is an argument for getting the stronger notion now, while the format is still `suite_id = 0`.

Not covered by `aead_seal` at all, to be decided elsewhere:

- **HPKE (`seal_to` variant A)** uses ChaCha20-Poly1305 without commitment. K-03 should state whether key commitment is needed there.
- **Attachments** use a STREAM construction (`03` §5). It needs its own definition; simplest is to derive the stream key with the same HKDF step and carry `commit` in the first chunk header.

## 9. Recommended construction, byte for byte

```
Inputs
  key        32 bytes, uniformly random or KDF output
  aad        byte string, any length (canonical encoding is the caller's duty)
  plaintext  byte string, at most 64 MiB
  nonce      24 bytes from the OS CSPRNG, fresh for every call

Constants
  L_ENC = ASCII "passreach/v1/aead/enc"       21 bytes, no terminator
  L_COM = ASCII "passreach/v1/aead/commit"    24 bytes, no terminator

aead_seal
  h_aad  = SHA-512(aad)[0..32]
  prk    = HMAC-SHA-512(key = 64 zero bytes, msg = key)              # HKDF-Extract, empty salt
  ctx    = 0x00 ‖ nonce ‖ h_aad                                      # 57 bytes
  k_enc  = HMAC-SHA-512(prk, L_ENC ‖ ctx ‖ 0x01)[0..32]              # HKDF-Expand, L = 32
  commit = HMAC-SHA-512(prk, L_COM ‖ ctx ‖ 0x01)[0..32]              # HKDF-Expand, L = 32
  aad'   = h_aad ‖ commit                                            # 64 bytes
  ct     = XChaCha20-Poly1305-Encrypt(k_enc, nonce, plaintext, aad') # draft-irtf-cfrg-xchacha;
                                                                     # ciphertext ‖ 16-byte tag
  return { commit, nonce, ct }

aead_open(key, aad, commit, nonce, ct)
  1. if len(commit) ≠ 32 or len(nonce) ≠ 24 or len(ct) < 16 or len(ct) − 16 > 64 MiB: fail
  2. recompute h_aad, prk, k_enc, commit' as above
  3. if not constant_time_eq(commit', commit): fail        # before any use of k_enc
  4. plaintext = XChaCha20-Poly1305-Decrypt(k_enc, nonce, ct, h_aad ‖ commit'); tag failure: fail
  5. return plaintext
  Every "fail" is the same Error::Decrypt. No plaintext is released on failure.
```

Why this is CMT-4 for the triple `(commit, nonce, ct)`: suppose it opens under (K1, A1) and (K2, A2) with (K1, A1) ≠ (K2, A2). Both sides recomputed the transmitted `commit` from `(K_i, nonce, H(A_i))`; the nonce is shared. Write HMAC(P, m) = SHA-512((P ⊕ opad) ‖ y) with the inner hash y = SHA-512((P ⊕ ipad) ‖ m); a 64-byte PRK is zero-padded to the 128-byte block, so distinct PRKs give distinct pad blocks. Three cases:

1. **Equal PRK, K1 ≠ K2.** PRK_i = HMAC(0^64, K_i). The inner inputs `ipad ‖ K_i` differ. Either the inner hashes are equal (a full SHA-512 collision), or they differ, and then the outer inputs `opad ‖ y_i` differ while the full 512-bit outputs are equal (again a full SHA-512 collision). Generic cost 2^256.
2. **Equal truncated `commit`, different HMAC inputs** (different PRK, or equal PRK and H(A1) ≠ H(A2) so that the info strings differ). If the PRKs differ, the outer inputs differ in the pad block; if the PRKs are equal, the inner inputs differ, and either the inner hashes collide (a full inner SHA-512 collision, 2^256) or the outer inputs differ in y. Whenever the outer inputs differ, equal 256-bit `commit` values are a collision of the outer SHA-512 truncated to 256 bits, 2^128. So this case needs a truncated outer collision (2^128) or a full inner collision (2^256).
3. **Equal HMAC inputs, A1 ≠ A2.** Then H(A1) = H(A2), a collision in SHA-512 truncated to 256 bits, 2^128.

Outside these collisions K1 = K2 and A1 = A2. Then `k_enc`, nonce and `aad'` are equal and decryption is a function, so the plaintexts are equal. The weakest link is a generic 2^128 truncated collision (case 2 or 3).

The argument does not use any property of the inner cipher beyond "decryption is a function". Confidentiality and integrity against outsiders are those of XChaCha20-Poly1305 under a fresh pseudorandom key per message.

Overhead per sealed value: 72 bytes (32 + 24 + 16); a Record carries two, 144 bytes. `prk` may be cached per key by `pr-crypto` (it is as secret as the key and must be zeroized).

## 10. If the rule's fallback were taken: AES-256-GCM-SIV

Switching is not recommended, because the switch does not address the doubt.

- AES-GCM-SIV is not key-committing (Len et al. attack it directly; Tink labels it so). It would need the same commitment wrapper. POLYVAL is as linear as Poly1305.
- What it would add is nonce-misuse resistance. With per-message keys bound to nonce and AAD (§5) most of that benefit is already there.
- Costs: 96-bit nonce; constant-time AES without hardware support in WASM is slower than ChaCha20; D-07 chose XChaCha20 for these reasons. (Not measured here.)

If BSI conformity is required later: keep §9 unchanged up to and including `commit` and `aad'`, and replace the last step by `AES-256-GCM-SIV(k_enc, nonce = 12 zero bytes, plaintext, aad')`. A fixed inner nonce is safe because `k_enc` is unique per (key, 24-byte nonce, aad) and GCM-SIV tolerates repetition anyway. The commitment analysis is the same paragraph as in §9, since it is independent of the inner cipher. This would be a new `suite_id`. It was not implemented or measured in this spike.

## 11. Question 8: side channels

- **Comparison.** `commit` is compared with `subtle::ConstantTimeEq`; the Poly1305 tag is compared in constant time inside the `chacha20poly1305` crate, which verifies the tag before it applies the keystream.
- **One error value.** `open` returns `Error::Decrypt` for length errors, commitment mismatch and tag mismatch. Tested for every bit position of every input.
- **Early exit is visible in timing, and that is acceptable.** A commitment mismatch costs a constant ~1 µs regardless of ciphertext length; a tag mismatch additionally costs a Poly1305 pass over the ciphertext. An observer can therefore tell "commitment matched, tag did not" from "commitment did not match". What that reveals: whether the submitted `commit` equals the value for the victim's key, this nonce and this AAD. An attacker can produce that value only by copying it from a genuine message (he learns nothing new) or by computing it from a guessed key (he learns whether **one** guess is right, the same as from submitting an honestly sealed message under that guess). It never answers a question about a set of keys. Running the inner AEAD anyway to equalise timing would not remove any attack and would let unauthenticated input cause work proportional to its length.
- **Length checks** depend only on public lengths.
- **Primitives.** SHA-512, HMAC, ChaCha20 and Poly1305 in the RustCrypto crates are table-free software implementations. **No timing test** (dudect-style) was run in this spike; C-01 plans one in CI and it should cover `aead_open` with right and wrong keys.
- **Memory hygiene.** Wiped: `k_enc` (`Derived` zeroizes on drop); the plaintext buffer on tag failure; the key copy inside the `XChaCha20Poly1305` object (`chacha20poly1305` `zeroize` feature). `sha2` 0.11.3 with its `zeroize` feature enables `digest/zeroize` and `block-buffer/zeroize`, so the SHA-512 cores inside `HmacCore` (the ipad and opad states derived from PRK and from the key) and the block buffers (which hold the 32-byte key during extract) are wiped on drop. **Not** wiped, checked in the crate sources:
  1. the PRK ⊕ ipad/opad stack buffer `buf` (from `get_der_key`) in `hmac` 0.13.0 `HmacCore::new_from_slice`;
  2. the PRK `Output` in `hkdf` 0.13.0 extract (`Hkdf::new` discards it, `Hkdf::extract` returns it as a plain array);
  3. the 64-byte HMAC `output` block in `hkdf` `expand_multi_info`, whose first 32 bytes are `k_enc`;
  4. the plaintext `Vec<u8>` returned by `open`.

  These are `pr-crypto` requirements (§13): compute extract and expand with a local HMAC wrapper that zeroizes its key block and outputs (or upstream fixes in `hmac`/`hkdf`), and return plaintext in a zeroizing buffer. Stack copies made by the compiler cannot be ruled out from Rust; this is best effort, as everywhere in the RustCrypto stack.

## 12. Question 9: recommendation

**Modify.** Adopt §9. The analysis left a doubt about the construction as written (context commitment only ~2^65 against key holders); the smallest sound fix is to bind nonce and AAD digest into the HKDF `info`; switching to AES-256-GCM-SIV would not remove the doubt and is not recommended.

Strongest arguments:

1. Commitment now rests on one simple fact, collision resistance of HMAC-SHA-512/SHA-512 at 256 bits, and covers key, nonce, AAD and message. This is the notion the current literature (Bellare-Hoang, Chan-Rogaway, Menda et al.) and libsodium's own guidance recommend aiming for, and close to the pattern AWS deploys.
2. The partitioning-oracle and salamander attacks are demonstrably blocked: the tests build a real two-key ciphertext for plain XChaCha20-Poly1305 and for the inner AEAD of the construction, and show the commitment comparison rejecting it before any decryption.
3. The fix is cipher-agnostic, costs about 1 µs per message, does not change the wire format, and as a side effect confines nonce-reuse damage to messages with identical AAD.

Strongest remaining doubt: **there is no published, peer-reviewed proof for this exact composition.** The argument in §9 is a short reduction written for this spike. It follows known patterns (HtE, the AWS/Gueron commitment string), but the combination of a per-message key with a separately transmitted commitment derived from the same PRK, and the claim that outsider AEAD security is preserved under the PRF assumption, should be checked by the external reviewer that `03` principle 7 already requires. Second, smaller doubt: a complete RNG failure with identical AAD still reuses a keystream; AES-GCM-SIV would degrade more gracefully in that one case.

## 13. What was built and measured

- `src/lib.rs`: the construction.
- Tests (`cargo test`, 12 tests): round trip over 14 lengths × 3 AADs; every single-bit flip and full-byte inversion of every byte of commit, nonce, ct, aad and key → `Error::Decrypt`; truncations and extensions; wrong key rejected with the inner AEAD never entered (counter); two-key collision against plain XChaCha20-Poly1305 succeeds and fails against the construction; AAD-digest swap against the original §2 succeeds, and the same swap (built against the inner key of an honest message, accepted by the inner AEAD alone) is rejected by `open` of the construction at the commitment comparison; RFC 8439 Poly1305 vector for the test-only field arithmetic; vectors file up to date, negative vectors rejected at the stated check.
- `vectors.json`: 6 positive vectors with intermediates (`h_aad`, `prk`, `k_enc`) and 5 negative vectors (flipped commit, wrong aad, wrong key, truncated ct, flipped ct; each `expect: Decrypt` with `rejected_at: commit | tag`). Verified by `tools/verify_vectors.py`, an independent pure-Python implementation of seal and open that first checks itself against the XChaCha20-Poly1305 example of draft-irtf-cfrg-xchacha-03 A.3.1.
- WASM vectors: `tools/wasm_vectors.mjs` runs `vectors.json` against the wasm32-unknown-unknown build in Node 26 through a minimal C ABI (`src/wasm_abi.rs`, feature `wasm-abi`): every positive vector seals to its `commit` and `ct` and opens to its plaintext; every negative vector gives Decrypt; a tampered `ct` (one bit flipped at every byte position of every positive vector) gives Decrypt; random seal/open round trips at 11 lengths. All pass (plan `05` §2.3: vectors green on native and WASM).
- wasm32-unknown-unknown release build: 54 kB module including the benchmark exports.
- Throughput, Apple M5, single thread, best of 5 runs, includes allocation of the output:

| Size | native seal | native open | WASM seal | WASM open | WASM +simd128 seal | WASM +simd128 open |
|---|---|---|---|---|---|---|
| 512 B | 1.5 µs (320 MiB/s) | 1.6 µs (315 MiB/s) | 3.4 µs (143 MiB/s) | 3.6 µs (134 MiB/s) | 2.8 µs (177 MiB/s) | 2.8 µs (175 MiB/s) |
| 16 KiB | 17 µs (895 MiB/s) | 17 µs (902 MiB/s) | 32 µs (491 MiB/s) | 31 µs (499 MiB/s) | 26 µs (598 MiB/s) | 27 µs (570 MiB/s) |
| 4 MiB | 4.0 ms (998 MiB/s) | 4.0 ms (1002 MiB/s) | 8.1 ms (494 MiB/s) | 7.5 ms (537 MiB/s) | 5.7 ms (702 MiB/s) | 5.8 ms (694 MiB/s) |

  Rejection at the commitment check: 0.9 µs native, 2.4 µs WASM (1.9 µs with simd128), independent of ciphertext length. This is also the fixed per-message cost of the derivation. WASM = Node v26.12.1. Single machine, single session: indicative numbers. The `+simd128` column only reflects compiler auto-vectorisation; `chacha20` 0.10.2 has no hand-written WASM SIMD backend.

Spike-only shortcuts, to be fixed in `pr-crypto` (requirements, not optional):

- `seal` asserts on plaintext above 64 MiB and uses `expect` on the inner AEAD; `pr-crypto` returns `Result` from `aead_seal` and never panics on input.
- `#![forbid(unsafe_code)]` in `pr-crypto`. The spike has `unsafe` only in the test-harness C ABI (`src/wasm_abi.rs`); the production binding is `wasm-bindgen` in a separate crate.
- Cap the AAD length (a fixed limit in the spec, for example 4 KiB; every AAD in `08` is a short header), checked before hashing, same single error. The spike hashes any AAD.
- Zeroization gaps of §11 (HMAC key block, PRK output, HKDF output block, returned plaintext).
- Nonce drawn internally from the OS CSPRNG (the spike takes it as a parameter for deterministic vectors).

Not done: timing-leak measurement; browser (Chrome/Firefox) measurements; the 2^65 search itself; an AES-256-GCM-SIV variant; a machine-checked proof.

## 14. Reproduce

```
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cd spikes/f03e
cargo test
cargo clippy --all-targets --features bench -- -D warnings
python3 -I tools/verify_vectors.py vectors.json
F03E_WRITE_VECTORS=1 cargo test vectors            # regenerate vectors.json
cargo build --release --target wasm32-unknown-unknown --features wasm-abi
node tools/wasm_vectors.mjs                        # vectors on WASM (Node 26)
cargo run --release --features bench --example bench
cargo build --release --target wasm32-unknown-unknown --features bench
node bench/wasm_bench.mjs
RUSTFLAGS="-C target-feature=+simd128" cargo build --release --target wasm32-unknown-unknown \
  --features bench --target-dir target/simd
node bench/wasm_bench.mjs target/simd/wasm32-unknown-unknown/release/f03e_aead_commit.wasm
```
