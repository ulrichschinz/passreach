# F-03b (K-02) — composite signature ML-DSA-87 + ECDSA-P-384: results

Date: 2026-12-11 · Machine: Apple M5, macOS (Darwin 27.2), other agents compiling in parallel
Toolchain: Rust 1.100.1, target `wasm32-unknown-unknown`, Node v26.12.1 (V8 14.6), Chrome for Testing 160.0.8195.19 (headless shell), wasm-opt 134

## Verdict

**Passed.** The decision rule is met:

| Rule | Result |
|---|---|
| Official test vectors of the specification | pass, native and WASM (details below) |
| ML-DSA in hedged mode | yes (FIPS 204 default, 32 fresh random bytes per signature) |
| Verify in WASM < 30 ms | **1.4–1.6 ms** median (Node), **1.7–1.8 ms** (Chromium); worst p95 seen 3.0 ms |

Decision and exact construction: `docs/adr/0302-composite-signature.md`.

## The specification

"RFC 10073" in the plan is correct: **RFC 10073, "Composite Module-Lattice-Based
Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure"**,
Proposed Standard, November 2026, published from `draft-ietf-lamps-pq-composite-sigs-19`
(checked at `https://www.rfc-editor.org/rfc/rfc10073.json` and `.txt` on 2026-12-11).

The combination is **id-MLDSA87-ECDSA-P384-SHA512**, OID `1.3.6.1.5.5.7.6.49`,
label `COMPSIG-MLDSA87-ECDSA-P384-SHA512`. Two different hashes are involved, which
the plan's shorthand "(SHA-512)" hides:

- pre-hash `PH` of the message: **SHA-512**;
- the ECDSA component signs `M'` with **ecdsa-with-SHA384** (SHA-384), not SHA-512.

The RFC says nothing about how ECDSA nonces or the ML-DSA `rnd` are produced, and it
does not require low-S. It states that the composite is EUF-CMA but **not SUF-CMA**.

## Test vectors

| Set | Cases | Native | WASM (Node) |
|---|---|---|---|
| RFC 10073 Appendix E, `id-MLDSA87-ECDSA-P384-SHA512`: check 1 — verify `s` (empty ctx) and `sWithContext` under `pk` | 2 signatures | 2/2 | 2/2 |
| same, check 2 — validate the self-signed certificate `x5c` (signature over `tbsCertificate`) | 1 signature | 1/1 | not run |
| same, check 3 — load `sk`, derive `pk` (must equal the vector's), sign, verify under `pk` | 1 key, 2 fresh signatures | pass | pass |
| RFC 10073 Appendix E, `id-ML-DSA-87` (pure ML-DSA, component only) | 2 signatures + keygen | pass on `ml-dsa` and `libcrux-ml-dsa` | not run |
| NIST ACVP ML-DSA sigVer FIPS 204, ML-DSA-87 external/pure (tgId 5) | 15 (3 valid, 12 invalid) | 15/15 on `ml-dsa` and on `libcrux-ml-dsa` | not run |
| Wycheproof `ecdsa_secp384r1_sha384_test.json`, through this crate's ECDSA component check | 504 (194 valid, 310 invalid) | 504/504 | not run |
| Own `passreach-f03b-kat.json`: PassReach signature with fixed `rnd`, plus its high-S twin that must be rejected | 2 | 2/2 | not run |

The KAT (`tests/kat.rs`, added in the correction round) is not just self-consistent:
with the same seed and `rnd[0..32]`, `libcrux-ml-dsa` produces a byte-identical
ML-DSA half, and an RFC 6979 §3.2/§3.6 implementation written inside the test
(HMAC-SHA-384, `rnd[32..80]` as additional data) reproduces the ECDSA nonce, checked
through `r = (k·G).x mod n`; `s = k⁻¹(e + r·d) mod n` is recomputed with plain
scalar arithmetic and must equal the emitted low-S value. A second, non-Rust check,
`tests/kat_ecdsa_xcheck.py` (pure Python, standard library only, own P-384
arithmetic), recomputes `M'`, the RFC 6979 nonce, `r`, `s`, both DER encodings and the
P-384 public key from the vector file and agrees. In this vector the raw `s` was
high, so the vector also exercises the normalisation step. The ML-DSA half is
checked against `libcrux-ml-dsa` only.

The official composite vector set for this combination is small: one key, two
signatures, one certificate. That is all the RFC provides; ACVP and Wycheproof were
added to cover the components more broadly. The vectors file was compared with the
JSON printed in the RFC text: identical for all 21 test cases.

Both official signatures carry a **high-S** ECDSA value. They verify under the RFC
rule and are rejected by the PassReach low-S rule, as intended (see ADR).

Other tests (`tests/passreach.rs`, 19 tests, all pass natively): every bit of the
ECDSA part flipped (all rejected); 2 bits in each of 189 positions of the ML-DSA part
(all rejected); components swapped, duplicated, missing, taken from other
messages/labels/keys; wrong label, shifted label/message boundary, invalid labels;
truncated and extended signatures; mismatched and half-mismatched public keys;
non-canonical DER (padded INTEGER, long-form length, raw `r‖s`), `r`/`s` = 0 or n;
compressed/off-curve/identity points; ctx > 255; failing RNG; all-zero RNG; hedging;
10 rounds of differential signing/verifying against `libcrux-ml-dsa`.
A reduced set of the same negatives runs in WASM (`wasm-bench/bench.mjs`), and a
signature produced in WASM verifies natively (`examples/verify_json.rs`).

## Sizes

| Object | Bytes |
|---|---|
| Private key as stored (ML-DSA seed 32 + P-384 scalar 48) | 80 |
| Public key (`mldsaPK` 2592 + uncompressed point 97) | 2689, fixed |
| Signature (ML-DSA 4627 + DER ECDSA) | **4729 or 4730** in practice; variable, 4635…4731 possible |
| `key_id` | 16 |

The signature length varies because the ECDSA part is DER. With low-S the `s` INTEGER
never needs the extra sign byte, so 4731 does not occur for PassReach signatures;
shorter values occur with probability about 2^-8 per missing byte. Budget 4731.

### WASM code size

All numbers are **minus baseline**: variant minus a baseline module that has only `alloc`/`dealloc`
(18.5 kB at `opt-level=3`, 12.1 kB at `opt-level="s"` + `wasm-opt -Os`).
LTO, `codegen-units=1`, `panic=abort`.

| Build | Sign + verify, raw / brotli | Verify only, raw / brotli |
|---|---|---|
| `opt-level=3` | 282 kB / 59 kB | 151 kB / 39 kB |
| `opt-level="s"` | 141 kB / 40 kB | 98 kB / 30 kB |
| `opt-level="s"` + `wasm-opt -Os` | 98 kB / 33 kB | 73 kB / 26 kB |

These are stand-alone numbers. In the real core SHA-2, SHA-3 and the P-384 arithmetic
are shared with the KEM, so the marginal cost will be lower. Raw file sizes are in
`target/wasm/sizes.txt` after running the script.

## Timings in WASM

300 measured calls after 30 warm-up calls, message 1 KiB, label `vault-commit`.
"warm" = key already decoded/expanded, "cold" = including key decoding or key
generation from seeds. Signing includes the built-in verification of the fresh
signature. Values are milliseconds, **median / p95**, given as the range over repeated
process runs because the machine was shared.

Node v26.12.1, `opt-level=3`, 6 runs:

| Operation | median | p95 |
|---|---|---|
| verify, warm | 1.37–1.55 | 1.40–3.03 |
| verify, cold (pk decode + verify) | 1.54–1.79 | 1.57–1.92 |
| public key decode alone | 0.17–0.19 | 0.18–0.21 |
| sign, warm | 3.14–3.70 | 4.32–5.54 |
| sign, cold (keygen from seeds + sign) | 4.71–5.50 | 5.64–6.73 |
| keygen from seeds | 1.55–1.91 | 1.58–1.93 |

Node, `opt-level="s"`, 5 runs: verify warm 1.80–2.11 / 1.88–2.24; verify cold
2.20–2.49 / 2.32–2.82; sign warm 4.14–4.54 / 5.70–6.61; sign cold 6.17–9.75 /
7.80–17.84; keygen 2.17–2.36 / 2.34–2.50.
(One additional run of the `wasm-opt -Os` build under heavy load: verify warm 2.14 /
2.32, sign warm 5.16 / 11.36 with a single 34 ms outlier.)

Chromium 160 headless shell, `opt-level=3`, 3 runs (timer resolution 0.1 ms):

| Operation | median | p95 |
|---|---|---|
| verify, warm | 1.7–1.8 | 1.9–2.0 |
| verify, cold | 2.0–2.1 | 2.1–2.2 |
| sign, warm | 3.9–4.4 | 5.7–5.8 |
| keygen from seeds | 2.0–2.2 | 2.2–2.3 |

Chromium, `opt-level="s"`, 1 run: verify warm 2.1 / 2.3, cold 2.6 / 2.7, sign 4.9 / 6.8.

Signing time has a long tail by design (ML-DSA rejection sampling). All numbers are
from one fast desktop CPU; a slow phone may be 5–10× slower, which still leaves
verification well under 30 ms. No measurement was made on such a device.

## Crates

Exact pins, newest releases on crates.io on 2026-12-11:

| Crate | Version | Released | Role |
|---|---|---|---|
| `ml-dsa` | 0.1.3 | 2026-12-09 | ML-DSA-87, **primary** |
| `p384` | 0.14.0 | 2026-07-06 | curve arithmetic |
| `ecdsa` | 0.17.1 | 2026-12-09 | ECDSA, DER, RFC 6979 (0.17.0 is yanked) |
| `sha2` | 0.11.3 | 2026-11-30 | SHA-384/512 |
| `rand_core` | 0.10.1 | | RNG trait only |
| `zeroize` | 1.9.2 | | wiping |
| `libcrux-ml-dsa` | 0.0.13 | 2026-12-09 | **test oracle only** (dev-dependency) |

Why `ml-dsa` is primary: no `unsafe` in the crate, same ecosystem and traits as
`p384`/`ecdsa`, seed-based key type, hedged signing through a caller-supplied RNG
(no `getrandom` needed in WASM), strict `sigDecode` including the ‖z‖∞ check, wipes
keys with the `zeroize` feature, and since 0.1.2 a failed rejection loop is
an error instead of a panic. `libcrux-ml-dsa` agreed on every vector and in the differential test and is
kept as the oracle; it was **not** built or timed for WASM in this spike.

## Reproduce

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cd spikes/f03b
cargo test --release -- --nocapture          # all vectors and negative tests, native
python3 -I tests/kat_ecdsa_xcheck.py vectors/passreach-f03b-kat.json   # independent ECDSA-half check of the KAT
cargo clippy --workspace --release --all-targets -- -D warnings
sh wasm-bench/run.sh 5 300                   # WASM builds, sizes, Node checks + timings, native cross-check
CHROME=~/Library/Caches/ms-playwright/chromium_headless_shell-1259/chrome-headless-shell-mac-arm64/chrome-headless-shell \
  node wasm-bench/chrome.mjs target/wasm/full-speed.wasm 300
```

## Not verified

- No independent implementation of the *composite* was run against ours. The evidence
  for composite interoperability is the official vector set only (three signatures,
  one key). OpenSSL or Bouncy Castle would be a worthwhile cross-check later.
- ACVP, Wycheproof, the certificate check and the full negative suite ran natively
  only; WASM ran the official vector checks 1 and 3 and a reduced negative set.
- ACVP **sigGen** and keyGen vectors were not run (keygen is covered by the RFC
  vector's `sk → pk` and by `libcrux`).
- No constant-time or side-channel assessment of the component crates in WASM.
- No timing on low-end hardware, Firefox or Safari; Chromium was run headless through
  a cached binary, not through Playwright.
- `cargo deny` and `cargo vet` were not run for the spike. Line coverage of
  `src/lib.rs` with `cargo llvm-cov` 0.9.4: 82.99 % (81.74 % with `--release`), below
  the 90 % that `pr-crypto` needs (ADR 0302, C-01 requirement 4).
- The glue code has had no external review (the security architecture asks for one).
