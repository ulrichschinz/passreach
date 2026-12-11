# Test vectors (ML-KEM, FIPS 203)

Fetched once on 2026-12-11 and committed unchanged. The tests only use the
`ML-KEM-1024` groups.

## NIST ACVP-Server

- Repository: https://github.com/usnistgov/ACVP-Server, branch `master` at commit
  `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01).
- `acvp/ML-KEM-keyGen-FIPS203.internalProjection.json` from
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
- `acvp/ML-KEM-encapDecap-FIPS203.internalProjection.json` from
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
- Licence: NIST-developed software notice (see the "License" section of the
  repository README): "NIST-developed software is provided by NIST as a public
  service. You may use, copy, and distribute copies of the software in any medium,
  provided that you keep intact this entire notice. [...] Please explicitly
  acknowledge the National Institute of Standards and Technology as the source of the
  software." Provided "AS IS", without warranty. Source: National Institute of
  Standards and Technology (NIST). Full notice:
  https://github.com/usnistgov/ACVP-Server#license

## Wycheproof (C2SP)

- Repository: https://github.com/C2SP/wycheproof, branch `main` at commit
  `c0cfeee0654850a5f407628a00381e6e685227cd`.
- Files from `https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/`:
  `mlkem_1024_test.json`, `mlkem_1024_encaps_test.json`,
  `mlkem_1024_keygen_seed_test.json`, `mlkem_1024_semi_expanded_decaps_test.json`.
- Licence: Apache License 2.0.

## SHA-256

See `SHA256SUMS` (`shasum -a 256 -c SHA256SUMS` from this directory).
