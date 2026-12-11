# Test vectors (fetched once on 2026-12-11)

| File | Source | Upstream commit | SHA-256 of the upstream file | Licence |
|---|---|---|---|---|
| `rfc10073-testvectors.json` | <https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/main/src/testvectors.json> — the `[TestVectors]` reference of RFC 10073 Appendix E ("commit f0627ab, 7 January 2026") | `f0627ab34acfe1aee0abce4bee91ed2b577eab76` (file identical on `main` and at that commit) | `a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0` | The repository has no licence file. The same data is printed in RFC 10073 Appendix E, © 2026 IETF Trust and the document authors, usable under the IETF Trust Legal Provisions (<https://trustee.ietf.org/license-info>). |
| `wycheproof-ecdsa_secp384r1_sha384_test.json` | <https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/ecdsa_secp384r1_sha384_test.json> | file last changed in `878e5366008753df2064d40c49f8e2f50f9c6af7`; repository head `c0cfeee0654850a5f407628a00381e6e685227cd` | `8a5b3ae1760975143414811f13588c24d951d9d8c904195087ba327591dfe9cc` | Apache-2.0 |
| `acvp-ml-dsa-87-sigver-external-pure.json` | <https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json> | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | upstream file: `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` | NIST-developed software, provided as a public service (NIST software licence statement in the repository README); not subject to copyright in the United States. |

Notes

- `rfc10073-testvectors.json` is committed unchanged. It was compared with the
  word-wrapped JSON printed in `https://www.rfc-editor.org/rfc/rfc10073.txt`
  Appendix E: `m`, `ctx` and every field of all 21 test cases are identical.
  The spike uses the entries `id-MLDSA87-ECDSA-P384-SHA512` and `id-ML-DSA-87`.
- The Wycheproof file is committed unchanged.
- The ACVP file is **reduced**: only test group `tgId` 5 (ML-DSA-87, external
  interface, pure, 15 cases) is kept and the `sk` field of each case is
  dropped. Everything else is as published.
