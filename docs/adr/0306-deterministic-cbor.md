# ADR 0306 — Deterministic CBOR: own strict tokenizer, minicbor as test oracle

- Status: proposed (result of spike F-03f / K-06; input for F-02 and C-02)
- Date: 2026-12-11
- Evidence: `spikes/f03f/` (code, tests, fuzz targets), numbers in `spikes/f03f/RESULTS.md`

## Context

`08` §1 demands deterministic CBOR (RFC 8949 §4.2.1) for everything signed and on the wire:
shortest integers, integer map keys in ascending order (16-byte-ID keys for named maps), no
floats, no indefinite lengths, no tags except 24. Outer structures have a closed schema and need
a decoder that rejects every deviation with a typed error. `ItemBody` has an open schema: unknown
keys and unknown field kinds must survive decode → modify → encode byte-identically.

K-06 asked: `minicbor`, or `ciborium` plus our own canonicalisation? Criteria: `no_std`, strict
decoder, small WASM size, a fuzz target that runs one hour without a finding.

The spike implemented `Record`, `Commit`, `Sealed`, `vault_heads`, `ItemBody`, `Field` and `Uri`
once, as a schema layer over a small interface (a pull tokenizer with one `next()` method and a
writer with eight item methods), and implemented that interface three times: hand-written, with
`minicbor` 2.3.1, and with `ciborium-ll` 0.2.2. The same 114 rejection vectors, property tests,
allocation tests and fuzz oracles ran against all three.

## Decision

1. **`pr-format` uses its own tokenizer and writer** (about 160 lines, no dependency,
   `#![forbid(unsafe_code)]`, `no_std` + `alloc`). No CBOR crate is a runtime dependency.
2. **`minicbor` becomes a dev-dependency of `pr-format`**: the differential property test and the
   differential fuzz target compare our decoder against a minicbor-backed one on every input.
3. If a later review rejects a hand-written codec, the fallback is **minicbor's low-level
   `Decoder`/`Encoder` behind the same interface** (the spike's `mini.rs`, already tested and
   fuzzed). `ciborium` is not used.

Answer to the question as posed: between the two crates, `minicbor`. But neither supplies the
required strictness, so the smaller and safer answer is to not depend on either at run time.

### Why

- **Neither crate is strict.** Of 21 kinds of malformed `Record`, minicbor's derive decoder
  rejects 11, ciborium's serde derive 7, `ciborium::Value` 3. All three accept non-shortest
  integers and lengths, indefinite-length arrays and maps, wrong key order, duplicate keys,
  trailing bytes and extra array elements. Every one of those would let two different byte
  strings carry the same signed meaning.
- **What the crates do supply is the part that is trivial.** With either crate we still write the
  key-order, duplicate, closed-schema, limit and preservation logic ourselves. The crate replaces
  only the head parser — and then has to be worked around, because neither reports the width an
  integer was encoded with (shortest form is recovered from the position delta). The adapters
  (148 and 143 lines) are as long as the hand-written tokenizer and writer together (163 lines).
- **Derive does not carry over.** minicbor-derive handles array structs and integer-keyed maps
  well, but generated decoders skip unknown keys and extra elements silently, and cannot keep
  unknown entries. It can be made strict with a guard (generic validation, decode, re-encode,
  compare — tested in the spike), at the price of one coarse error for everything and a second
  code path for `ItemBody`. serde/ciborium has no integer-keyed structs at all.
- **Size and supply chain.** Own: +28.8 kB WASM and 0 crates. minicbor: +36.7 kB, 1 crate
  (BlueOak-1.0.0 licence, six `unsafe` blocks, one maintainer, actively released). ciborium-ll:
  +30.7 kB, 5 runtime crates (`half`, `zerocopy`, …), last release January 2024, `assert!` and
  `unreachable!` on decoder paths; the serde path costs +46.7 kB for `Value` alone.
- **Risk of a hand-written parser** is the usual objection. Here the parser is one function of
  about 60 lines over a fixed slice; it was fuzzed for an hour alone and for an hour
  differentially against two independent implementations without a finding, and that differential
  check stays in CI.

## How strictness is achieved

Three layers, each small enough to review in one sitting:

1. **Tokenizer** (`next() -> Token`): one head at a time from a complete slice. Rejects truncated
   input, non-shortest arguments, indefinite lengths, floats, simple values other than
   `false`/`true`/`null`, reserved bytes, strings longer than the remaining input and invalid
   UTF-8. Strings are borrowed; it never allocates.
2. **Shared reader** on top: rejects every tag except 24; rejects an array or map whose claimed
   count exceeds the remaining bytes (each element needs at least one byte), so a length prefix
   can never drive allocation or a long loop; enforces strictly ascending bytewise order of
   encoded map keys (which also catches duplicates); checks for trailing bytes; bounds nesting at
   32 levels, counted through tag-24 content.
3. **Schema functions**: closed structures check exact array arity, `suite_id`, `struct_type`,
   fixed byte-string sizes, integer ranges, enumerations, unknown and missing keys, and the
   limits of `08` §1 (500 ops, 8 MiB, 256 KiB) before any element is read. Collections are
   pre-allocated with at most 16 slots regardless of the claim.

Because the canonical form is unique, `encode(decode(b)) == b` holds for every accepted `b`; this
is a property test and the main fuzz oracle. Encoders enforce the same limits as decoders and
refuse values that would not decode to themselves.

## How preservation is achieved

- Open maps (`ItemBody`, `Field`, `Uri`) read known integer keys into typed `Option` fields.
  Every other entry is passed to a generic walker that validates it as deterministic CBOR of any
  shape and returns the exact input slice. Key and value are stored as `RawCbor` (validated
  bytes) in a `BTreeMap<RawCbor, RawCbor>`; bytewise `Ord` on the encoded key is the canonical
  map order.
- On encode, typed entries are encoded individually, merged with the unknown entries, sorted by
  encoded key and written. An unknown entry that shadows a typed key is an error. Since unknown
  values are written back as the bytes that were read, the round trip is byte-identical without
  any "value tree" type.
- Enumerations with an escape hatch (`Field.kind`, `Field.value`, `Uri.match`) are enums with an
  `Unknown(RawCbor)` variant. The encoder rejects an `Unknown` whose bytes have a typed form, so
  every value has exactly one representation.
- Presence is preserved: absent, `null` and a value are three distinct states
  (`Option<Option<T>>` for `trashed_at` and `section`).
- `encode_item_body` re-validates its output with the walker, so a raw value moved to a deeper
  position cannot exceed the nesting limit unnoticed.

## API sketch for `pr-format`

```rust
#![no_std]
#![forbid(unsafe_code)]

/// Typed, data-free error; one variant per rule (Truncated, TrailingBytes, NonShortest,
/// IndefiniteLength, Float, ForbiddenTag, SimpleValue, Malformed, InvalidUtf8, DepthExceeded,
/// LengthExceeded, TooLarge, KeyOrder, DuplicateKey, KeyType, UnknownKey, MissingKey, WrongType,
/// WrongLength, WrongStructType, UnsupportedSuite, IntRange, InvalidValue).
pub enum DecodeError { /* … */ }

/// Validated deterministic CBOR item, kept as bytes. Only this crate can construct it.
pub struct RawCbor(/* private */);
impl RawCbor {
    pub fn new(bytes: &[u8]) -> Result<Self, DecodeError>;
    pub fn as_bytes(&self) -> &[u8];
}

/// Implemented by every wire structure.
pub trait Wire: Sized {
    /// Upper bound for the encoded size (`08` §1).
    const MAX_BYTES: usize;
    /// Strict decode of exactly one item; no trailing bytes.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError>;
    /// Canonical encoding. Fails only for values that violate a limit or are ambiguous.
    fn encode(&self) -> Result<Vec<u8>, DecodeError>;
}

pub struct Record { /* closed */ }
pub struct Commit { /* closed */ }
pub struct ItemBody {
    pub name: Option<String>,
    /* … typed keys … */
    pub unknown: BTreeMap<RawCbor, RawCbor>,
}

// crate-private building blocks, same shape as the spike:
//   reader::Reader<'a>  – uint(), u32(), bytes(), fixed::<N>(), text(), bool(), array(),
//                         array_exact(n), map(), key(&mut prev), raw(depth), end()
//   writer::Writer      – uint, bytes, text, array, map, bool, null, raw
//   open_map::OpenMap   – put(key, …), opt(key, &Option<T>, …), finish(&unknown, known_max)
```

Signing and hashing always run over bytes that came out of `encode` or went successfully through
`decode`; `H(Record)` in a commit is computed over the received bytes, which `decode` has proven
canonical.

Each structure gets, generated from one macro or helper: a round-trip test, rejection vectors, the
two property tests and a fuzz target (C-02 acceptance).

## Decisions taken inside the spike (to be confirmed or changed in F-02)

| Point | Chosen | Reason |
|---|---|---|
| `struct_type` | text string as written in `08` §4.1 (`"record"`, `"commit"`) | follows the binding document; an integer would save bytes |
| `Sealed` | closed map `{1: commit, 2: nonce, 3: ct}` | `08` §2 writes it with braces; gives the outer layer an integer-keyed map |
| Map keys inside preserved values | unsigned integers or byte strings only | `08` §1 allows nothing else; one line to widen |
| Tag 24 | content must itself be one deterministic item, validated recursively | otherwise it is an unchecked side channel inside signed data |
| Simple values | only `false`, `true`, `null`; `undefined` rejected | nothing in `08` needs more |
| Known inner key with an unexpected type | rejected (`WrongType`) | the item is then "damaged" per `08` §4.3 and stays untouched, so nothing is lost; silently re-typing a known key is the riskier option |
| `Field.kind`, `Uri.match` codes | integers 0..17 / 0..5; `linked` = `[18, field_id]` | not fixed in `08`; placeholders |
| Limits not in `08` | depth 32, purged ≤ 500, heads ≤ 4096, record ≤ 320 KiB | provisional |
| Error for a string longer than the input | `Truncated`; for an array/map count that cannot fit: `LengthExceeded` | both fail before any allocation |
| First element of `Commit` | `suite_id` (0 or 1), like every other outer structure | `08` §4.1 writes a literal `1`, which contradicts the `suite_id = 0` draft phase of `08` §1 |
| Commit signature | not part of the spike's `Commit`; signed over the canonical `Commit` bytes, carried alongside | `08` §4.1 writes `+ Signatur(…)` outside the array; F-02 fixes the envelope |

## Caveats

- The error variant is exact for inputs that break one rule. When an input breaks several, which
  rule is reported is not specified and differs between backends; accept/reject never differs.
- The spike types `ItemBody` keys 1–13 only; keys 14–18 and 99 pass through as unknown entries.
- Tests and fuzzing ran natively (aarch64). For wasm32 the spike proves the `no_std` build and a
  decode/encode round trip of the optimised module under Node, not the full test suite; C-02 must
  run the vectors on WASM as `05` §2.3 requires.
- Fuzz inputs were capped at 4096 bytes, so the 500-op and size limits were exercised by unit
  tests, not by the fuzzer.
- Line coverage was not measured in the spike.
- minicbor's licence (BlueOak-1.0.0) is permissive but must be added to the `cargo deny` allow
  list, even as a dev-dependency.
- A hand-written codec means we own its bugs. The differential fuzz target is therefore part of
  the acceptance of C-02 and of CI (`T`-strand), not optional.
