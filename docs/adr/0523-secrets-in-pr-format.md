# 0523 — Secrets in pr-format: redacted Debug, best-effort wiping

- Status: accepted (revised after security critique round 1)
- Date: 2026-12-12
- Work package: C-02

## Context
Some wire structures carry secrets in clear inside an already encrypted
container: keys and seeds (`IdentityKeys`, `DeviceKeys`, `RekeyGrant`,
`PairingPayload`, `RekeyPending`), verifiers and tokens in API bodies,
everything a user typed into an item body, and the exact bytes of a
pending rekey request, which carry the new `k_auth`. The first version of
this ADR claimed more than the code did: derived `Debug` printed password
history values, notes and the rekey request; `SecretBytes` had a public
field, derived (early-exit) equality and wiped only its length.
`pr-format` is `no_std`, forbids `unsafe` and has no runtime dependency
(ADR 0306), so it has neither `zeroize` nor volatile writes.

## Decision
- **Classification by type.** A value is secret or sensitive when it is a
  key, seed, token, verifier, private key, request bytes holding one, or
  anything a user typed into an item or account-vault body: field values,
  notes, password history, labels, sections, item, vault and contact
  names, URIs, tags, file names, app packages, matched hosts, domain
  groups, passkey ids and account names, sigil letters (ADR 0404: often
  the item name's initials), merge-conflict values and unknown entries. Such values are held only as `Secret<N>`, `SecretBytes`,
  `SecretString` or `RawCbor`. Not secret: ids, hashes, public keys,
  signatures, ciphertexts, sealed envelopes, times, counters, flags,
  kinds, the template id, device names and platforms (the server sees
  them), error details.
- **What these types guarantee.**
  - `Debug` prints the length (or `..`) only; no `Display`, no serde.
    Every structure's `Debug` is derived from its fields, so it redacts
    through them; `Embedded` prints the length of its raw bytes, not the
    bytes.
  - The value is a private field: it is lent (`expose()`) and cannot be
    moved out unwiped.
  - Equality of `Secret<N>`, `SecretBytes` and `SecretString` compares the
    length and then every byte without an early exit (`black_box` on the
    accumulated difference). The length is not secret. `RawCbor` (unknown
    entries) compares and orders normally.
  - On drop the whole allocation is overwritten with zeros: the array of
    `Secret<N>`, and for the others the length *and* the spare capacity
    (`spare_capacity_mut`, safe code), behind `core::hint::black_box`.
  - `Clone` is implemented by hand so structures holding secrets stay
    `Clone`; every copy wipes itself the same way.
- **What is not guaranteed.** Wiping is best effort. The compiler may
  keep copies in registers or on the stack; the input slice, the output
  `Vec` of `encode`, buffers of intermediate encodings (the self-check of
  ADR 0520, `Embedded` content) and memory freed by a reallocation before
  the value was wrapped are the caller's or are not wiped; nothing is
  promised about residue in freed memory or swap. Constant-time equality
  is a property of the source, not a measured one.

## Consequences
- `tests/debug_redaction.rs` decodes every valid spec vector and marker
  samples of every secret-bearing structure, formats them with `{:?}` and
  fails if any secret value appears as raw text, hex, base64 or a decimal
  byte list. Its oracle is a table of CDDL paths walked by its own CBOR
  reader, independent of the types above.
- Long-lived keys move into `pr-crypto`'s zeroizing types right after
  decoding; `pr-format` values holding secrets are short-lived.
- SEC-02 (memory residue tests) measures the real residue.
