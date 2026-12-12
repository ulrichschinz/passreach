//! Cross-check against the F-02 spec vectors (`spec/vectors/`), for all three backends.
//!
//! Adopted from the F-03f critique (`critique.rs::spec_vectors`, which read a TSV export)
//! and turned into assertions.
//!
//! * Profile: every CBOR vector of every structure goes through `validate`. A vector must be
//!   accepted unless the spec marks it `fails: "encoding"`.
//! * Typed: the structures this spike decodes (`Record`, `Commit`, `ItemBody`, and `Field`,
//!   `Uri`, `VaultHead`, `AeadSealed`, the `ItemBody` elements wrapped into a minimal body,
//!   heads map or record) must reach exactly the spec verdict, including `fails: "rule"`,
//!   and every accepted vector must re-encode to the same bytes.
//!
//! Source: `$F03F_SPEC_DIR` (a directory containing `vectors/manifest.json`), else
//! `../../../spec` relative to this crate (the repository's `spec/` once F-02 is merged),
//! else the copy in `tests/spec-vectors/` (subset, see `SOURCE` there). The profile check
//! over all structures needs the full set and says so when it is not found.

mod common;
use common::*;
use f03f::cib::Cib;
use f03f::mini::Mini;
use f03f::own::Own;
use f03f::{Backend, Codec, Error};
use serde_json::Value;
use std::path::{Path, PathBuf};

struct Vector {
    structure: String,
    id: String,
    valid: bool,
    fails: String,
    cbor: Vec<u8>,
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn spec_dir() -> Option<PathBuf> {
    let candidates = [
        std::env::var_os("F03F_SPEC_DIR").map(PathBuf::from),
        Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../spec")),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|d| d.join("vectors/manifest.json").is_file())
}

fn local_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/spec-vectors")
}

fn read_file(path: &Path) -> Vec<Vector> {
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    if doc["format"].as_str() != Some("cbor") {
        return Vec::new();
    }
    let structure = doc["structure"].as_str().unwrap().to_string();
    doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| Vector {
            structure: structure.clone(),
            id: v["id"].as_str().unwrap().to_string(),
            valid: v["valid"].as_bool().unwrap(),
            fails: v["fails"].as_str().unwrap_or("-").to_string(),
            cbor: hex(v["cbor"].as_str().unwrap()),
        })
        .collect()
}

/// All CBOR vectors of the full spec set, or of the local copy.
fn vectors() -> (Vec<Vector>, bool) {
    match spec_dir() {
        Some(dir) => {
            let manifest: Value = serde_json::from_str(
                &std::fs::read_to_string(dir.join("vectors/manifest.json")).unwrap(),
            )
            .unwrap();
            let all = manifest["structures"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|s| s["format"].as_str() == Some("cbor"))
                .flat_map(|s| read_file(&dir.join("vectors").join(s["file"].as_str().unwrap())))
                .collect();
            (all, true)
        }
        None => {
            let mut files: Vec<PathBuf> = std::fs::read_dir(local_dir())
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().is_some_and(|x| x == "json"))
                .collect();
            files.sort();
            (files.iter().flat_map(|p| read_file(p)).collect(), false)
        }
    }
}

fn validate_all(b: &[u8]) -> Result<(), Error> {
    let r = Codec::<Own>::validate(b);
    assert_eq!(r, Codec::<Mini>::validate(b), "own vs minicbor");
    assert_eq!(r, Codec::<Cib>::validate(b), "own vs ciborium-ll");
    r
}

#[test]
fn spec_vectors_profile() {
    let (vs, full) = vectors();
    assert!(!vs.is_empty());
    let mut wrong = Vec::new();
    let mut encoding = 0;
    for v in &vs {
        let want_ok = v.valid || v.fails != "encoding";
        encoding += usize::from(v.fails == "encoding");
        let got = validate_all(&v.cbor);
        if got.is_ok() != want_ok {
            wrong.push(format!(
                "{}/{} valid={} fails={}: validate {got:?}",
                v.structure, v.id, v.valid, v.fails
            ));
        }
    }
    println!(
        "profile: {} CBOR vectors ({} source, {} encoding failures), {} disagreements",
        vs.len(),
        if full { "full spec" } else { "local subset" },
        encoding,
        wrong.len()
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Minimal valid body with `extra` entries added (keys must not collide with 1, 2, 3, 10, 11).
fn body_with(extra: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    let mut p = vec![
        (u(1), u(1)),
        (u(2), t("login")),
        (u(3), t("x")),
        (u(10), u(0)),
        (u(11), u(0)),
    ];
    p.extend(extra);
    p.sort();
    map(&p)
}

/// Decode `b` as `structure` (wrapping element structures), re-encode, compare bytes.
fn typed<B: Backend>(structure: &str, b: &[u8]) -> Option<Result<(), Error>> {
    fn rt<T, E: PartialEq + std::fmt::Debug>(
        b: &[u8],
        d: impl Fn(&[u8]) -> Result<T, Error>,
        e: impl Fn(&T) -> Result<Vec<u8>, E>,
    ) -> Result<(), Error> {
        let x = d(b)?;
        assert_eq!(e(&x).ok().as_deref(), Some(b), "encode(decode(b)) != b");
        Ok(())
    }
    let body = |key: u64, list: bool| {
        let v = if list { arr(&[b.to_vec()]) } else { b.to_vec() };
        rt(
            &body_with(vec![(u(key), v)]),
            Codec::<B>::decode_item_body,
            Codec::<B>::encode_item_body,
        )
    };
    Some(match structure {
        "Record" => rt(b, Codec::<B>::decode_record, Codec::<B>::encode_record),
        "Commit" => rt(b, Codec::<B>::decode_commit, Codec::<B>::encode_commit),
        "ItemBody" => rt(
            b,
            Codec::<B>::decode_item_body,
            Codec::<B>::encode_item_body,
        ),
        "Field" => body(4, true),
        "Uri" => body(5, true),
        "PasswordHistoryEntry" => body(14, true),
        "Attachment" => body(15, true),
        "SigilOverride" => body(16, false),
        "AppLink" => body(17, true),
        "Passkey" => body(18, true),
        "Conflict" => body(99, true),
        "VaultHead" => rt(
            &map(&[(super_id(), b.to_vec())]),
            Codec::<B>::decode_vault_heads,
            Codec::<B>::encode_vault_heads,
        ),
        // as the wrapped item key of a record (the vector's ct is a sealed 32-byte key)
        "AeadSealed" => rt(
            &arr(&with(&record_items(), 8, b.to_vec())),
            Codec::<B>::decode_record,
            Codec::<B>::encode_record,
        ),
        _ => return None,
    })
}

fn super_id() -> Vec<u8> {
    b(&[0x5a; 16])
}

#[test]
fn spec_vectors_typed() {
    let dir = spec_dir().map(|d| d.join("vectors"));
    let mut vs = Vec::new();
    for f in std::fs::read_dir(local_dir()).unwrap() {
        let p = f.unwrap().path();
        if p.extension().is_some_and(|x| x == "json") {
            let name = p.file_name().unwrap().to_owned();
            // Prefer the live spec copy of the same structure when it is available.
            let live = dir.as_ref().and_then(|d| {
                ["vault", "item", "common"]
                    .iter()
                    .map(|sub| d.join(sub).join(&name))
                    .find(|p| p.is_file())
            });
            vs.extend(read_file(&live.unwrap_or(p)));
        }
    }
    let mut wrong = Vec::new();
    let mut checked = 0;
    for v in &vs {
        let Some(own) = typed::<Own>(&v.structure, &v.cbor) else {
            continue;
        };
        checked += 1;
        assert_eq!(
            own,
            typed::<Mini>(&v.structure, &v.cbor).unwrap(),
            "{}/{}",
            v.structure,
            v.id
        );
        assert_eq!(
            own,
            typed::<Cib>(&v.structure, &v.cbor).unwrap(),
            "{}/{}",
            v.structure,
            v.id
        );
        if own.is_ok() != v.valid {
            wrong.push(format!(
                "{}/{} valid={} fails={}: decoder {own:?}",
                v.structure, v.id, v.valid, v.fails
            ));
        }
    }
    println!(
        "typed: {checked} vectors of {} structures, {} disagreements",
        vs.iter()
            .map(|v| &v.structure)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        wrong.len()
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Spec `protocol.md` §2.1 rule 8 boundaries, independent of the vector files.
#[test]
fn spec_depth_convention() {
    let arrays = |d: usize| [vec![0x81; d], vec![0x00]].concat();
    let tags = |k: usize| {
        let mut x = u(0);
        for _ in 0..k {
            x = tag(24, b(&x));
        }
        x
    };
    // top level is depth 1: 31 arrays around a 0 put the 0 at depth 32
    assert_eq!(validate_all(&arrays(31)), Ok(()));
    assert_eq!(validate_all(&arrays(32)), Err(Error::DepthExceeded));
    // tag 24 counts exactly one level
    assert_eq!(validate_all(&tags(31)), Ok(()));
    assert_eq!(validate_all(&tags(32)), Err(Error::DepthExceeded));
    // mixed: 16 arrays, tag 24, 14 arrays, 0 -> depth 1 + 16 + 1 + 14 = 32
    let mixed = |inner: usize| {
        let mut x = [vec![0x81; inner], vec![0x00]].concat();
        x = tag(24, b(&x));
        [vec![0x81; 16], x].concat()
    };
    assert_eq!(validate_all(&mixed(14)), Ok(()));
    assert_eq!(validate_all(&mixed(15)), Err(Error::DepthExceeded));
}
