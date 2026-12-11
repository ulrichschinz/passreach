# 0104 — Links, ASK text form and server fingerprint

- Status: accepted
- Date: 2026-12-11
- Work package: F-02

## Context
`08` §7.1 gives the pairing link only as a pattern, §11 says the ASK is printed "in 13
groups of four Base32 characters with checksum", and the invitation and kit QR contents
are not defined. "Server-Fingerprint" is not defined either.

## Decision
- `server_id = H(srv_sig_pub)` (32 bytes). The fingerprint in links and in the kit is the
  `server_id`.
- Binary link values are canonical unpadded upper-case RFC 4648 Base32 (unused trailing
  bits zero). Server URLs: 1–8 `https://host[:port]` without path, comma-separated,
  canonically percent-encoded.
- Links: `passreach:pair?u=&f=&a=&g=&s=`, `passreach:invite?u=&f=&t=`,
  `passreach:kit?u=&f=&a=&g=&k=`, parameters exactly in this order.
- ASK text: 256 bits plus 4 check bits `H("passreach/v1/kit-check" ‖ 0x00 ‖ ASK)[0] >> 4`
  = 52 Base32 characters, printed as 13 groups of 4 separated by `-`.

## Consequences
New label `kit-check` (ADR 0108). A mistyped ASK is caught with probability 15/16 before
Argon2id runs; the AEAD of the envelope catches the rest.
