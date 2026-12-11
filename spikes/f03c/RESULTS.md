# Spike F-03c (K-03): `seal_to` — results

Date: 2026-12-11. Decision note: `docs/adr/0303-seal-to-construction.md`.

## Outcome

**Variant A** (HPKE Base, KEM MLKEM1024-P384 `0x0051`, KDF HKDF-SHA-512
`0x0003`, AEAD ChaCha20-Poly1305 `0x0003`) is selected. All three conditions
of the rule in `08` §2 were checked by running code:

| Condition | Result | Evidence |
|---|---|---|
| `hpke` crate supports the KEM | yes | `hpke` 0.15.2, `kem::MlKem1024P384`, features `mlkem` + `nistp` |
| passes the draft test vectors | yes | `tests/kat.rs`, see below |
| builds for wasm32 | yes | `wasm32-unknown-unknown`, release; KATs also run inside the module under Node 26.12.1 |

## Documents (state on 2026-12-11, from the IETF datatracker API)

| Document | Revision | Date | Role |
|---|---|---|---|
| draft-irtf-cfrg-hybrid-kems | **-12** | 2026-07-06 | framework; CG framework §5.5, `C2PRICombiner` §5.1.3, `EncapsDerand` App. A |
| draft-irtf-cfrg-concrete-hybrid-kems | **-04** | 2026-07-06 | instance MLKEM1024-P384 §4.3, P-384 group §3.1.1, vectors App. B.3 |
| draft-ietf-hpke-pq | **-05** | 2026-07-06 | HPKE KEM id `0x0051` (§4, §8.2), vector App. A.6 |
| RFC 9180 | — | 2022-02 | HPKE Base mode, KDF `0x0003`, AEAD `0x0003` |
| draft-ietf-hpke-hpke | -06 | 2026-11-18 | RFC 9180bis, states backward compatibility (App. A); not otherwise examined |
| IANA HPKE KEM registry | — | fetched 2026-12-11 | `0x0051,MLKEM1024-P384,32,1665,1665,32,no,[draft-ietf-hpke-pq-04]` |

Differences between the revisions the `hpke` crate cites and the current ones
(diffed here from the plain-text drafts):

- hybrid-kems -11 → -12: the pseudocode of §5.1, §5.2 default key generation
  and §5.3–5.6 is unchanged; only the *optional* separate-key-generation
  variant in §5.2 and prose changed.
- concrete-hybrid-kems -03 → -04: new Appendix A (deterministic
  encapsulation); definitions of MLKEM1024-P384 unchanged; the vector JSON is
  byte-identical between the commit the crate tests against (`defafa2`) and
  the current head (`e76e193`).
- hpke-pq -04 → -05: test-vector section titles and references only.

## Crates

| Crate | Version | Released | Finding |
|---|---|---|---|
| `hpke` (rust-hpke) | 0.15.2 | 2026-11-26 | Has MLKEM1024-P384 since 0.14.0. Comments cite hybrid-kems-11, concrete-hybrid-kems-03, hpke-pq-04; byte-compatible with -12/-04/-05 per the vectors. No paid audit. Hard-wired to `ml-kem` 0.3 and `p384` 0.14. |
| `hpke-rs` | 0.8.2 | 2026-12-09 | Source lists `KemAlgorithm::MlKem1024P384`, delegated to the crypto provider. Not built or tested here. |
| `libcrux-hpke` | — | — | Not on crates.io (API lookup and search return nothing). |
| `ml-kem` | 0.3.7 | 2026-12-09 | used by `hpke` and by the independent implementation |
| `p384` | 0.14.0 | 2026-07-06 | same |

Exact versions of everything are in `Cargo.lock` (84 packages in the normal
dependency tree of `f03c`). `hpke`'s `mlkem` and `nistp` features also pull in
`x-wing`, `x25519-dalek`, `curve25519-dalek`, `p256`, `p521`, `turboshake`;
they are compiled but not referenced.

## Test vectors

Official vectors exist for the KEM and for HPKE with this KEM, **but not for
the exact triple** (`0x0051`, `0x0003`, `0x0003`): draft-ietf-hpke-pq-05 has
one vector for KEM `0x0051`, with HKDF-SHA384 and AES-256-GCM.

| Vectors | Count | Checked against | Result |
|---|---|---|---|
| concrete-hybrid-kems-04 B.3 (key gen, `EncapsDerand`, `Decaps`) | 10 | `hpke` crate | pass |
| same | 10 | independent implementation `src/hybrid_kem.rs` | pass |
| hpke-pq-05 A.6 (`DeriveKeyPair`, `enc`, shared secret, 10 encryptions, 5 exports; sender and receiver) | 1 | `hpke` crate | pass |
| RFC 9180, DHKEM(P-521), HKDF-SHA512, ChaCha20Poly1305, receiver side (first 8 encryptions, 3 exports) | 1 | `hpke` crate | pass |
| own vectors for the exact suite (`vectors/f03c-selfcheck.json`) | 5 | `hpke` path vs. independent KEM + `hkdf` + `chacha20poly1305` | pass |
| the same 5, and the P-384 leg + combiner of the 10 official KEM vectors | 15 | `tools/crosscheck.py`, Python standard library only | pass |
| JSON files equal the values printed in the draft texts | B.3: 80 fields, A.6: 10 setup fields + 10 encryptions | `tools/compare_draft_text.py` | pass |
| in-module KATs under Node (B.3 both ways, A.6, own vectors, round trip, negatives) | — | `wasm/bench.mjs --selftest-only` | pass |

The Python script does not implement ML-KEM; it takes `ss_PQ` from the vector
file. ML-KEM-1024 itself is covered only through the `ml-kem` crate (both
Rust paths use it) and is the subject of F-03a.

## Other tests (`cargo test`, 20 tests, all pass)

- Round trip for 0, 1, 32, 64, 96, 1000, 65536 bytes.
- Every byte of `kem_ct` (1665; both regions) and of `sealed` flipped with two
  masks each → always `Error::Decrypt`.
- Wrong `info` (incl. empty, prefix, extension, oversized), wrong recipient
  key, every truncation of `sealed`, sampled truncations and extension of
  `kem_ct`, swapped parts → `Error::Decrypt`.
- Invalid ephemeral P-384 point in `kem_ct` (zero coordinates, padded
  identity, compressed/hybrid tags, coordinates ≥ p, wrong y) → `Error::Decrypt`.
- Public key: wrong lengths; P-384 part off-curve, (0,0), padded identity,
  tags 0x00/02/03/05/06/07/ff, coordinates ≥ p; ML-KEM part with coefficients
  ≥ q → `Error::InvalidKey`. Both implementations agree. A negated (valid)
  point is accepted.
- Private key as seeds: 32-byte seed → SHAKE256 → 64 B ML-KEM seed + 48 B
  P-384 scalar; the component seeds give the same public key and decapsulate
  what the `hpke` path sealed. Scalar 0, n and all-ones are rejected, n−1 accepted.
- Standalone KEM: agrees with the independent implementation; a modified
  ML-KEM part yields a different secret, not an error (implicit rejection).

## Sizes

| Item | Bytes |
|---|---|
| public key (`ek_PQ` 1568 ‖ `ek_T` 97) | 1665 |
| private key (seed) | 32 |
| `kem_ct` (`ct_PQ` 1568 ‖ `ct_T` 97) | 1665 |
| `sealed` overhead (Poly1305 tag) | 16 |
| total for a 64-byte payload | 1745 |

(Variant B would have had `sealed` overhead 32 + 24 + 16 = 72.)

## Timings

Apple M5, macOS, Rust 1.100.1, release, LTO. Median of 7 slope measurements.
**The machine was under load from other jobs (load average about 10), so
treat these as rough.** WASM: Node 26.12.1, raw module without wasm-bindgen.

| Operation | native µs | WASM µs (opt-level 3) | WASM µs (opt-level s + `wasm-opt -Oz`) |
|---|---|---|---|
| key generation (seed → key pair → public key bytes) | 584 | 2347 | 2166 |
| public key parse + validate | 3.2 | 8.7 | 24.9 |
| `seal_to`, 64 B | 606 | 2615 | 2201 |
| `open_from`, 64 B | 652 | 2338 | 2261 |
| KEM encap | 605 | 2684 | 2737 |
| KEM decap | 582 | 2474 | 2222 |

`open_from` here uses an already expanded private key; expanding from the
seed costs about one key generation more. P-384 dominates.

## WASM code size (harness with six bench exports, no self-test)

| Build | raw | gzip -9 | brotli -q 11 |
|---|---|---|---|
| opt-level 3, LTO | 238 803 | 79 697 | 54 724 |
| + `wasm-opt -O3` | 184 335 | 70 257 | 47 824 |
| + `wasm-opt -Oz` | 180 159 | 68 975 | 47 775 |
| opt-level s, LTO | 194 215 | 58 058 | 48 695 |
| opt-level s + `wasm-opt -Oz` | 100 848 | 43 934 | 36 563 |

wasm-opt version 134. These include the standalone-KEM exports and exclude
any wasm-bindgen glue.

## Reproduce

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cd spikes/f03c
cargo test --workspace --features f03c-wasm/selftest
cargo clippy --workspace --all-targets --features f03c-wasm/selftest -- -D warnings
python3 -I tools/crosscheck.py vectors
# needs the two draft .txt files from https://www.ietf.org/archive/id/
python3 -I tools/compare_draft_text.py draft-irtf-cfrg-concrete-hybrid-kems-04.txt draft-ietf-hpke-pq-05.txt vectors

T=wasm32-unknown-unknown
cargo build --release --target $T -p f03c --no-default-features
RUSTFLAGS='--cfg getrandom_backend="wasm_js"' cargo build --release --target $T -p f03c --features wasm_js --target-dir target/wasmjs
cargo build --release --target $T -p f03c-wasm --features selftest --target-dir target/selftest
node wasm/bench.mjs target/selftest/$T/release/f03c_wasm.wasm --selftest-only
cargo build --release --target $T -p f03c-wasm
node wasm/bench.mjs target/$T/release/f03c_wasm.wasm
cargo run --release -p f03c-wasm --example native_bench
F03C_WRITE_VECTORS=1 cargo test --test selfcheck   # regenerate own vectors
```

## Not verified

- No official HPKE vector for the exact suite; covered by composition and two
  independent recomputations only.
- ML-KEM-1024 has a single implementation in all Rust paths (`ml-kem`).
- No constant-time measurement, no fuzzing, no `cargo deny`/`cargo vet`, no
  coverage figure.
- The `wasm_js` entropy path was compiled, not executed; no browser or
  extension-worker run; wasm-bindgen not used.
- `hpke-rs` was read, not built. draft-ietf-hpke-hpke-06 was not diffed
  against RFC 9180.
- Whether the `hpke::Kem` trait can be implemented outside the crate (to swap
  the ML-KEM backend) was not tried.
- Timings were taken on a loaded machine.
