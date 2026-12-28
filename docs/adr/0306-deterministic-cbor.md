# ADR 0306 — Deterministic CBOR: own strict tokenizer, minicbor as test oracle

- Status: accepted by the owner 2026-12-28 (result of spike F-03f / K-06; input for F-02 and C-02)
- Date: 2026-12-11, revised 2026-12-12 after the critique round
- Evidence: `spikes/f03f/` (code, tests, fuzz targets), numbers in `spikes/f03f/RESULTS.md`
- Normative source: the F-02 spec draft (`spec/protocol.md` §2.1–2.2, `spec/cddl/`,
  `spec/vectors/`, reference decoder `spec/tools/strict_cbor.py`; branch
  `worktree-agent-a37e525ad4c056a47`). **Where this ADR or the spike differed from the spec, the
  spec is authoritative**, and the spike was aligned to it (see "Alignment with the spec").

## Context

The spec (`protocol.md` §2.1) demands deterministic CBOR (RFC 8949 §4.2.1) for everything signed,
hashed, used as AAD or sent on the wire, with eight extra rules: shortest heads; no indefinite
lengths; no floats, no `undefined`, no simple values but `false`/`true`/`null`; no tag but 24;
map keys are unsigned integers in ascending order, except maps named in the CDDL as keyed by
16-byte ids (`vault_heads`), whose keys are byte strings sorted bytewise; no trailing bytes;
valid UTF-8; nesting depth ≤ 32. Outer structures have a closed schema and need a decoder that
rejects every deviation with a typed error. `ItemBody` and its elements have an open schema
(`* uint => any`): unknown integer keys and unknown `kind`/`match` values must survive
decode → modify → encode byte-identically, while known keys keep their declared type.

K-06 asked: `minicbor`, or `ciborium` plus our own canonicalisation, or our own small codec?
Criteria: `no_std`, strict decoder, small WASM size, a fuzz target that runs one hour without a
finding.

The spike implemented `Record`, `Commit`, `AeadSealed`, `vault_heads`, `ItemBody`, `Field` and
`Uri` (and schema checks for `PasswordHistoryEntry`, `Attachment`, `SigilOverride`, `AppLink`,
`Passkey`, `Conflict`) once, as a schema layer over a small interface (a pull tokenizer with one
`next()` method and a writer with eight item methods), and implemented that interface three
times: hand-written, with `minicbor` 2.3.1, and with `ciborium-ll` 0.2.2.

## Decision

1. **`pr-format` uses its own tokenizer and writer** (about 160 lines, no dependency,
   `#![forbid(unsafe_code)]`, `no_std` + `alloc`). No CBOR crate is a runtime dependency.
2. **`minicbor` becomes a dev-dependency of `pr-format`**: the differential property test and the
   differential fuzz target compare our tokenizer against a minicbor-backed one on every input.
3. If a later review rejects a hand-written codec, the fallback is **minicbor's low-level
   `Decoder`/`Encoder` behind the same interface** (the spike's `mini.rs`, already tested and
   fuzzed). `ciborium` is not used.

Answer to the question as posed: between the two crates, `minicbor`. But neither supplies the
required strictness, so the smaller and safer answer is to not depend on either at run time.

### Why

- **Neither crate is strict.** Of 25 malformed inputs (array faults on a `Record`, map faults
  on a minimal `ItemBody`), minicbor's derive decoder rejects 13, ciborium's serde derive 7,
  `ciborium::Value` 3. All three accept non-shortest integers, lengths and map keys,
  indefinite-length arrays and maps, wrong key order, duplicate keys, trailing bytes and extra
  array elements. Every one of those would let two different byte strings carry the same signed
  meaning.
- **What the crates do supply is the part that is trivial.** With either crate we still write the
  key-order, key-kind, duplicate, closed-schema, limit, spec-rule and preservation logic
  ourselves. The crate replaces only the head parser — and then has to be worked around, because
  neither reports the width an integer was encoded with (shortest form is recovered from the
  position delta). The adapters (148 and 143 lines) are as long as the hand-written tokenizer and
  writer together (163 lines).
- **Derive does not carry over.** minicbor-derive handles array structs and integer-keyed maps
  well, but generated decoders skip unknown keys and extra elements silently, and cannot keep
  unknown entries. It can be made strict with a guard (generic validation, decode, re-encode,
  compare — tested in the spike), at the price of one coarse error for everything, no value
  ranges or schema constants, and a second code path for `ItemBody`. serde/ciborium has no
  integer-keyed structs at all.
- **Size and supply chain.** WASM (`wasm-opt -Oz`, complete schema layer included): own +37.8 kB
  and 0 crates; minicbor +45.3 kB, 1 crate (BlueOak-1.0.0, six `unsafe` blocks, one maintainer,
  actively released); ciborium-ll +39.8 kB, 5 runtime crates (`half`, `zerocopy`, …), last
  release January 2024, `assert!` and `unreachable!` on decoder paths. `ciborium::Value` alone,
  without any schema, costs +46.7 kB.
- **Risk of a hand-written parser** is the usual objection. Here the parser is one function of
  about 60 lines over a fixed slice. What tests it (numbers in `RESULTS.md`):
  - the **spec vectors**, produced by F-02's own Python generator and reference decoder
    (`strict_cbor.py`), which share no code with the spike: all 1 162 CBOR vectors give the
    expected profile verdict, and the 128 vectors of the structures the spike types give the
    expected typed verdict (including the `rule` vectors) and round-trip byte for byte;
  - the reviewer's **structured fuzz target**, which generates values, encodes them with its own
    encoder, injects exactly one defect and checks the verdict;
  - the **differential** fuzz target and property tests against the minicbor and ciborium-ll
    backends.

  **Correction:** an earlier version of this ADR called the differential check a comparison
  against "two independent implementations". It is not: the minicbor and ciborium-ll backends
  replace only the tokenizer and share the whole schema layer (key rules, depth, schema, spec
  rules, preservation) with the own backend. The differential check therefore covers the
  tokenizer, not the schema logic; the spec vectors and the structured target are the
  independent oracles.

## How strictness is achieved

Three layers, each small enough to review in one sitting:

1. **Tokenizer** (`next() -> Token`): one head at a time from a complete slice. Rejects truncated
   input, non-shortest arguments, indefinite lengths, floats, simple values other than
   `false`/`true`/`null`, reserved bytes, strings longer than the remaining input and invalid
   UTF-8. Strings are borrowed; it never allocates.
2. **Shared reader** on top: rejects every tag except 24 (whose content must be a byte string
   holding exactly one item of the profile); rejects an array or map whose claimed count exceeds
   the remaining bytes, so a length prefix can never drive allocation or a long loop; enforces
   strictly ascending bytewise order of encoded map keys (which also catches duplicates); checks
   for trailing bytes; enforces the key kinds and the depth convention below.
3. **Schema functions**: closed structures check exact array arity, `suite_id`, `struct_type`,
   fixed byte-string sizes, integer ranges, enumerations, required keys, and the limits of the
   spec before any element is read; then the spec rules that the CDDL cannot express (table
   below). Collections are pre-allocated with at most 16 slots regardless of the claim.

**Key kinds** (`protocol.md` §2.1 rule 5, as implemented by `strict_cbor.py`): a map key is an
unsigned integer or a 16-byte byte string, and one map never mixes the two. Typed maps go
further: every closed or open schema map (`ItemBody`, `Field`, `Uri`, the schema-checked
elements) accepts unsigned integer keys only — also for unknown entries — and `vault_heads`
accepts 16-byte ids only. A byte-string key in an `ItemBody` is `KeyType`, not an unknown entry.
Inside a preserved unknown *value*, an id-keyed map is accepted, as the reference decoder does.

**Depth** (`protocol.md` §2.1 rule 8, pinned by F-02 in commit `c7604b2`): the top-level item has
depth 1; every array element and every map key and value has its container's depth + 1; a tag-24
item and its byte string have the tag's depth, the embedded item that depth + 1, so tag 24 counts
as exactly one level; any item at depth 33 is rejected. The spike's walker already counted this
way; the boundary vectors `ItemBody/depth-32-*` (valid) and `depth-33-*` (invalid) and the
critique's boundary inputs agree between the spike and `strict_cbor.py`.

Because the canonical form is unique, `encode(decode(b)) == b` holds for every accepted `b`; this
is a property test and a fuzz oracle. Encoders enforce the same limits and rules as decoders and
refuse values that would not decode to themselves.

### Rules outside the CDDL: who owns them

| Rule (spec name) | Decided by | Owner |
|---|---|---|
| `record-base-below-revision`: `base_revision < revision` | one `Record` | **C-02**, in `Record::decode`/`encode` |
| `record-padding-step`: body ciphertext − 16 is a padding step (512 … 16 KiB powers of two, then multiples of 16 KiB) | one `Record` | **C-02** |
| `record-tombstone-empty`: tombstone body is `pad("")` (528-byte ciphertext) | one `Record` | **C-02** |
| `commit-ops-sorted-unique`, `commit-purged-sorted-unique`, `commit-purged-disjoint` | one `Commit` | **C-02** |
| `commit-parent-hash`: zero `parent_hash` iff `counter = 0` | one `Commit` | **C-02** |
| `item-field-ids-unique` | one `ItemBody` | **C-02** |
| `unpad` checks (prefix ≤ buffer, step matches prefix, zero padding) | plaintext after decryption | C-01 (`pr-crypto`, which defines padding in 08 §2; C-04 calls it when it seals and opens item bodies; vectors `text/PaddedPlaintext`) |
| revision rises by ≥ 1 over the previous record; `counter` = parent's + 1; `parent_hash` = hash of the current head; `state_root` matches the vault after the commit; 180-day purge; epoch is current | vault state | **C-04** |

The spike implements every C-02 rule above (error `Rule`) on decode and on encode; all spec `rule`
vectors for `Record`, `Commit` and `ItemBody` are rejected.

## How preservation is achieved

- Open maps (`ItemBody`, `Field`, `Uri`) read known integer keys into typed fields — required
  keys (`ItemBody` 1, 2, 3, 10, 11; `Field` 1–5; `Uri` 1) as plain fields, optional ones as
  `Option`. Every other entry is passed to a generic walker that validates it against the profile
  and returns the exact input slice. Key and value are stored as `RawCbor` (validated bytes) in a
  `BTreeMap<RawCbor, RawCbor>`; bytewise `Ord` on the encoded key is the canonical map order.
- `ItemBody` keys 14–18 and 99 are not typed in the spike, but they are **schema-checked**
  against the CDDL (`PasswordHistoryEntry` ≤ 20, `Attachment`, `SigilOverride / nil`, `AppLink`,
  `Passkey`, `Conflict`, each itself open) and then kept as raw entries. A known key never
  escapes its declared type.
- On encode, typed entries are encoded individually, merged with the unknown entries, sorted by
  encoded key and written. An unknown entry that shadows a typed key, or whose key is not an
  unsigned integer, is an error. Unknown values are written back as the bytes that were read, so
  the round trip is byte-identical without any "value tree" type.
- `Field.kind` and `Uri.match` are text (spec 30-item.cddl). Known names map to typed variants
  (`KnownKind`, including `Linked`; `MatchMode`); any other text is kept as `Unknown(String)`.
  For `linked`, the target `field_id` is in `value` (`Field::linked_target()`). `Field.value` is
  `any`: text and bool are typed, everything else is kept as `Other(RawCbor)`. The encoder refuses
  an `Unknown` that names a known kind or mode, and an `Other` that has a typed form, so every
  value has exactly one representation.
- Presence is preserved: absent, `null` and a value are three distinct states
  (`Option<Option<T>>` for `trashed_at` and `section`).
- `encode_item_body` decodes its own output and requires the same value back. This catches a raw
  value moved to a deeper position, a schema-checked key with a wrong shape and duplicate field
  ids, instead of producing bytes the decoder would refuse.

## API sketch for `pr-format`

```rust
#![no_std]
#![forbid(unsafe_code)]

/// Typed, data-free decode error; one variant per rule (Truncated, TrailingBytes, NonShortest,
/// IndefiniteLength, Float, ForbiddenTag, SimpleValue, Malformed, InvalidUtf8, DepthExceeded,
/// LengthExceeded, TooLarge, KeyOrder, DuplicateKey, KeyType, UnknownKey, MissingKey, WrongType,
/// WrongLength, WrongStructType, UnsupportedSuite, IntRange, InvalidValue, Rule).
pub enum DecodeError { /* … */ }

/// Why a value cannot be encoded: it breaks a limit, a CDDL constraint or a spec rule, or it is
/// ambiguous (an "unknown" slot holding a known value, a raw key shadowing a typed one).
/// Same variants as far as they apply; kept separate so callers can tell "peer sent garbage"
/// from "we built a bad value".
pub enum EncodeError { /* … */ }

/// Validated deterministic CBOR item, kept as bytes. Only this crate can construct it.
pub struct RawCbor(/* private */);
impl RawCbor {
    pub fn new(bytes: &[u8]) -> Result<Self, DecodeError>;
    pub fn as_bytes(&self) -> &[u8];
}

/// Implemented by every wire structure.
pub trait Wire: Sized {
    /// Upper bound for the encoded size (spec §2.4).
    const MAX_BYTES: usize;
    /// Strict decode of exactly one item; no trailing bytes; CDDL and C-02 rules checked.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError>;
    /// Canonical encoding.
    fn encode(&self) -> Result<Vec<u8>, EncodeError>;
}

/// `#6.24(bstr .cbor T)`: the embedded bytes exactly as received, plus the decoded value.
/// Hashes and signatures are always computed over `raw` (spec §2.6), never over a re-encoding.
pub struct Embedded<T> {
    raw: Vec<u8>, // private: only `decode` or `Embedded::new(&T)` (which encodes) set it
    value: T,
}
impl<T: Wire> Embedded<T> {
    pub fn new(value: T) -> Result<Self, EncodeError>; // encodes once, keeps the bytes
    pub fn raw(&self) -> &[u8];
    pub fn value(&self) -> &T;
}

/// Spec signed object `[#6.24(bstr .cbor T), signature …]`, e.g. `SignedCommit`.
pub struct Signed<T> {
    pub content: Embedded<T>,
    pub signatures: Vec<Signature>, // one for SignedCommit; a list for SignedChainEntry
}
// Verification lives in pr-crypto and takes `content.raw()`; `H(signed object)` is
// `H(content.raw())` and never covers a signature.

pub struct Record { /* closed */ }
pub struct Commit { /* closed */ }
pub struct ItemBody {
    pub schema_version: u64,
    pub item_type: String,
    pub name: String,
    pub created_at: u64,
    pub modified_at: u64,
    /* … optional typed keys … */
    pub unknown: BTreeMap<RawCbor, RawCbor>, // uint keys only
}

// crate-private building blocks, same shape as the spike:
//   reader::Reader<'a>  – uint(), u32(), bytes(), fixed::<N>(), text(), bool(), array(),
//                         array_exact(n), map(), key(&mut prev) [uint or id16],
//                         ukey(&mut prev) [uint only], raw(depth), end()
//                         depth: top level 1, +1 per container element, tag 24 = one level
//   writer::Writer      – uint, bytes, text, array, map, bool, null, raw
//   open_map::OpenMap   – put(key, …), opt(key, &Option<T>, …), finish(&unknown, typed_keys)
//   rules               – check_record, check_commit, check_item_body (the C-02 rules above)
```

Signing and hashing always run over bytes that came out of `encode` or went successfully through
`decode`; for signed objects, over `Embedded::raw`. `H(Record)` in a commit is computed over the
received bytes, which `decode` has proven canonical.

Each structure gets, generated from one macro or helper: a round-trip test, rejection vectors, the
two property tests, the spec-vector cross-check and a fuzz target.

### Acceptance criteria for C-02 (from this spike)

1. Every spec CBOR vector gives the expected verdict: profile check for all structures, typed
   decode for every structure `pr-format` implements (including `fails: "rule"`), and
   `encode(decode(b)) == b` for every valid one. The test reads `spec/vectors/manifest.json`, so
   new vectors are covered without code changes.
2. An **independent oracle** runs in CI: a structured fuzz target with its own encoder and
   single-defect injection (the reviewer's `structured.rs`), and the spec vectors from F-02's
   Python reference decoder. The differential target against minicbor stays, but does not count
   as independent.
3. Each fuzz target (strict outer decode, preserving `ItemBody` decode, structured, differential)
   runs one hour without a finding before release, and in short runs in CI.
4. The vectors also run on wasm32 (`05` §2.3).

## Decisions taken inside the spike

| Point | Chosen | Status |
|---|---|---|
| `struct_type` | text, as in the spec (`"record"`, `"commit"`) | spec |
| `Sealed` | array `[commit: hash32, nonce: nonce24, ct]` (`AeadSealed`, `sealed-key`, `sealed-body`) | spec (was a map in the first spike version) |
| Map keys | uint, or 16-byte ids only in named maps; never mixed; open maps `* uint => any` | spec (the first version also allowed byte-string keys of any length; see below) |
| Tag 24 | content must be a byte string holding one item of the profile, validated recursively | spec |
| Simple values | only `false`, `true`, `null` | spec |
| Known inner key with an unexpected type | rejected (`WrongType`) | spec §2.2 |
| `Field.kind`, `Uri.match` | text names; unknown text preserved; `linked` target in `value` | spec (were integer codes) |
| Suite | 0 only (`UnsupportedSuite` for 1) | spec, until release 1.0 |
| Depth | spec §2.1 rule 8 | spec |
| Limits not in the spec | heads ≤ 4096, record ≤ 320 KiB, 256 KiB applies to the `ItemBody` encoding | provisional; F-02 |
| Error for a string longer than the input | `Truncated`; for an array/map count that cannot fit: `LengthExceeded` | both fail before any allocation |
| Commit signature | outside `Commit`, in `SignedCommit = [#6.24(Commit), signature]` | spec; `Signed<T>` not built in the spike |

### Alignment with the spec (critique round)

The F-03f critique found no decoder break, byte-exact preservation and 98.84 % line coverage,
and six disagreements with the spec draft. All were fixed in the spike:

- **M1** `Sealed` is the `AeadSealed` array; all four valid spec `Record` vectors decode.
- **M2** `Field.kind` and `Uri.match` are text.
- **M3** Key rule. The first version of this ADR read `08` §1 as "unsigned integers or byte
  strings" for keys inside preserved values. That was wrong: the spec allows byte-string keys only
  as 16-byte ids, only in named maps for typed structures, never mixed; open maps are
  `* uint => any`.
- **M4** Depth convention: identical to spec rule 8 (verified by vectors and boundary inputs).
- **M5** CDDL constraints: suite 0, revision ≥ 1, `author_chain_seq` ≤ 9999, ciphertext sizes 48
  and 528…278 544, required keys, `schema_version: uint`; rule ownership in the table above.
- **M6** Independent oracles: spec-vector cross-check and the structured fuzz target adopted;
  the "two independent implementations" claim corrected.

## Caveats

- The error variant is exact for inputs that break one rule. When an input breaks several, which
  rule is reported is not specified and may differ between backends; accept/reject never differs.
- `ItemBody` keys 14–18 and 99 are schema-checked but not typed; typing them is C-04 work.
  Account-vault bodies (`VaultKeysBody`, …) and `SignedCommit` were not built.
- Fuzz inputs are capped at 4096 bytes (`-max_len=4096`), so the 500-op limit, the size limits
  and the large padding steps are exercised by unit tests and spec vectors, not by the fuzzer.
- Tests and fuzzing ran natively (aarch64). For wasm32 the spike proves the `no_std` build and a
  decode/encode round trip of the optimised module under Node; running the spec vectors on WASM is
  open for C-02.
- The fuzz hour of the first version predates the alignment; after it, each target ran 10 minutes
  (`RESULTS.md`). The hour is required again for C-02 (criterion 3).
- minicbor's licence (BlueOak-1.0.0) is permissive but must be added to the `cargo deny` allow
  list, even as a dev-dependency.
- A hand-written codec means we own its bugs; criteria 1–3 above are the safeguard.
