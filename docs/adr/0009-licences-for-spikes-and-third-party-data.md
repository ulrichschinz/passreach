# 0009 — Licences for spikes and third-party test data

- Status: accepted; extends ADR 0005
- Date: 2026-12-11
- Work package: F-01

## Context
ADR 0005 limited `REUSE.toml` to files without a comment syntax. The merged
spikes (`spikes/f03b`, `spikes/f03e`) carry no SPDX headers, so `reuse
lint` failed on 31 files. Spikes are throwaway research code (docs/05 §4)
that never ships, and several spikes are written in parallel. They also
commit third-party test vectors (Wycheproof, NIST ACVP, RFC appendices),
which ADR 0005's `**.json` annotation wrongly labelled MPL-2.0.

## Decision
- `spikes/**` is annotated MPL-2.0 and `spikes/**.md` CC-BY-4.0
  (documentation, D-01), holder `PassReach contributors`, with
  `precedence = "closest"`: a header in a spike file still wins. Spikes
  need no licence work to merge; the header rule of ADR 0005 applies to
  everything that can ship.
- Third-party data gets its own `override` annotation and licence text in
  `LICENSES/`: `**/wycheproof-*.json` and `**/wycheproof/**` Apache-2.0,
  `**/acvp-*.json` and `**/acvp/**` NIST-Software, and
  `rfc10073-testvectors.json`
  `LicenseRef-IETF-Trust-Legal-Provisions` (a pointer to the IETF Trust
  Legal Provisions, which have no SPDX identifier). The patterns are
  generic so that later spikes using the same sources are covered as well.

## Consequences
A spike that adds third-party data from another source passes `reuse lint`
under the spike catch-all with the wrong licence; whoever adds such data
adds an annotation like the ones above. Known case at the time of writing:
the RFC 9180 / HPKE-PQ / hybrid-KEM vectors in the not yet merged
`spikes/f03c/vectors/`. Code taken from a spike into `crates/` needs
headers like any other source file.
