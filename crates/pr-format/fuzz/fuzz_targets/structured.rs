// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

#![no_main]
//! Written by the F-03f reviewer (critique round) and adopted here: an oracle that does not
//! use the code under test. Generate structured values, encode them canonically with an
//! independent encoder (optionally injecting exactly one defect), and check the spike's
//! verdicts: canonical => accepted iff within depth (spec `protocol.md` §2.1 rule 8);
//! defect => rejected; as an ItemBody unknown value => preserved byte-identically across
//! modify. Map keys follow profile rule 5: all unsigned integers or all 16-byte ids.
//!
//! Every structure decoder sees both encodings too: the canonical one goes through the
//! round-trip oracle of all 129 decoders (`pr_format_fuzz::check`), and the one with a
//! defect must be rejected by every decoder, so a decoder that skips part of the profile
//! is caught on any shape, not only as an `ItemBody` value.
use libfuzzer_sys::arbitrary::{Result as AResult, Unstructured};
use libfuzzer_sys::fuzz_target;
use pr_format::{ItemBody, Roundtrip, STRUCTURES, Wire, roundtrip, validate};
use std::sync::OnceLock;

/// `REPORT` set: print what each input did (read once, not per execution).
fn report() -> bool {
    static REPORT: OnceLock<bool> = OnceLock::new();
    *REPORT.get_or_init(|| std::env::var_os("REPORT").is_some())
}

#[derive(Debug, Clone)]
enum V {
    U(u64),
    N(u64),
    B(Vec<u8>),
    T(String),
    A(Vec<V>),
    M(bool, Vec<(Vec<u8>, V)>), // bool: id16 keys; keys stored as raw key payload (uint as 8 bytes)
    Bool(bool),
    Null,
    Tag(Box<V>),
}

fn int(u: &mut Unstructured) -> AResult<u64> {
    // bias to width boundaries
    Ok(match u.int_in_range(0u8..=9)? {
        0 => u.int_in_range(0..=30)?,
        1 => *u.choose(&[
            23u64,
            24,
            255,
            256,
            65535,
            65536,
            0xffff_ffff,
            1 << 32,
            u64::MAX,
        ])?,
        2 => u.int_in_range(0..=0xffff)?,
        _ => u.arbitrary()?,
    })
}

fn generate(u: &mut Unstructured, depth: u32) -> AResult<V> {
    let max = if depth > 40 { 5 } else { 9 };
    Ok(match u.int_in_range(0u8..=max)? {
        0 => V::U(int(u)?),
        1 => V::N(int(u)?),
        2 => V::B(u.arbitrary::<Vec<u8>>()?.into_iter().take(40).collect()),
        3 => V::T(u.arbitrary::<String>()?.chars().take(20).collect()),
        4 => V::Bool(u.arbitrary()?),
        5 => V::Null,
        6 => {
            let n = u.int_in_range(0..=4)?;
            let mut v = Vec::new();
            for _ in 0..n {
                v.push(generate(u, depth + 1)?);
            }
            V::A(v)
        }
        7 | 8 => {
            let id = u.arbitrary::<bool>()?;
            let n = u.int_in_range(0..=4)?;
            let mut v = Vec::new();
            for _ in 0..n {
                let k = if id {
                    u.bytes(16)?.to_vec()
                } else {
                    int(u)?.to_be_bytes().to_vec()
                };
                v.push((k, generate(u, depth + 1)?));
            }
            V::M(id, v)
        }
        _ => V::Tag(Box::new(generate(u, depth + 1)?)),
    })
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Defect {
    Widen,    // non-shortest head on this node
    SwapKeys, // first two map entries swapped
    DupKey,   // first map entry repeated
    Trailing, // tag24: trailing byte inside content
    Indef,    // array/map: indefinite length
    Float,    // replace scalar by half float
    WidenKey, // non-shortest head on the first key of a map
}

struct Ctx {
    target: usize,
    counter: usize,
    defect: Defect,
    applied: bool,
}

fn head(out: &mut Vec<u8>, major: u8, v: u64, widen: bool) -> bool {
    let m = major << 5;
    let w = if v < 24 {
        0
    } else if v <= 0xff {
        1
    } else if v <= 0xffff {
        2
    } else if v <= 0xffff_ffff {
        3
    } else {
        4
    };
    let cant = widen && w == 4;
    let w = if widen && !cant { w + 1 } else { w };
    match w {
        0 => out.push(m | v as u8),
        1 => {
            out.push(m | 24);
            out.push(v as u8)
        }
        2 => {
            out.push(m | 25);
            out.extend((v as u16).to_be_bytes())
        }
        3 => {
            out.push(m | 26);
            out.extend((v as u32).to_be_bytes())
        }
        _ => {
            out.push(m | 27);
            out.extend(v.to_be_bytes())
        }
    }
    !cant
}

fn key_enc(id: bool, k: &[u8], widen: bool) -> Option<Vec<u8>> {
    let mut o = Vec::new();
    if id {
        if !head(&mut o, 2, 16, widen) {
            return None;
        }
        o.extend(k);
    } else {
        let x = u64::from_be_bytes(k.try_into().unwrap());
        if !head(&mut o, 0, x, widen) {
            return None;
        }
    }
    Some(o)
}

fn enc(v: &V, c: &mut Ctx, out: &mut Vec<u8>) {
    let me = c.counter;
    c.counter += 1;
    let hit = me == c.target && !c.applied;
    let mut widen = false;
    if hit {
        match (c.defect, v) {
            (Defect::Widen, _) => widen = true,
            (Defect::Float, V::U(_) | V::N(_) | V::Null | V::Bool(_)) => {
                out.extend([0xf9, 0x00, 0x00]);
                c.applied = true;
                return;
            }
            _ => {}
        }
    }
    match v {
        V::U(x) | V::N(x) => {
            let maj = if matches!(v, V::U(_)) { 0 } else { 1 };
            if head(out, maj, *x, widen) && widen {
                c.applied = true
            }
        }
        V::B(b) => {
            if head(out, 2, b.len() as u64, widen) && widen {
                c.applied = true
            }
            out.extend(b);
        }
        V::T(t) => {
            if head(out, 3, t.len() as u64, widen) && widen {
                c.applied = true
            }
            out.extend(t.as_bytes());
        }
        V::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        V::Null => out.push(0xf6),
        V::A(xs) => {
            if hit && c.defect == Defect::Indef {
                out.push(0x9f);
                c.applied = true;
            } else if head(out, 4, xs.len() as u64, widen) && widen {
                c.applied = true
            }
            for x in xs {
                enc(x, c, out)
            }
            if hit && c.defect == Defect::Indef {
                out.push(0xff)
            }
        }
        V::M(id, kvs) => {
            // canonical: encode keys, dedupe, sort
            let mut es: Vec<(Vec<u8>, &V)> = Vec::new();
            for (k, x) in kvs {
                let ke = key_enc(*id, k, false).unwrap();
                if !es.iter().any(|(e, _)| *e == ke) {
                    es.push((ke, x))
                }
            }
            es.sort_by(|a, b| a.0.cmp(&b.0));
            let mut n = es.len() as u64;
            let dup = hit && c.defect == Defect::DupKey && !es.is_empty();
            if dup {
                n += 1
            }
            let swap = hit && c.defect == Defect::SwapKeys && es.len() >= 2;
            if swap {
                es.swap(0, 1)
            }
            let indef = hit && c.defect == Defect::Indef;
            if indef {
                out.push(0xbf)
            } else if head(out, 5, n, widen) && widen {
                c.applied = true
            }
            let mut first = true;
            for (ke, x) in &es {
                if first && hit && c.defect == Defect::WidenKey {
                    let (raw_k, _) = kvs
                        .iter()
                        .find(|(k, _)| key_enc(*id, k, false).as_ref() == Some(ke))
                        .unwrap();
                    if let Some(w) = key_enc(*id, raw_k, true) {
                        out.extend(w);
                        c.applied = true
                    } else {
                        out.extend(ke)
                    }
                } else {
                    out.extend(ke);
                }
                enc(x, c, out);
                if first && dup {
                    out.extend(ke);
                    let mut c2 = Ctx {
                        target: usize::MAX,
                        counter: 0,
                        defect: Defect::Widen,
                        applied: false,
                    };
                    enc(x, &mut c2, out);
                }
                first = false;
            }
            if indef {
                out.push(0xff)
            }
            if dup || swap || indef {
                c.applied = true
            }
        }
        V::Tag(x) => {
            out.extend([0xd8, 0x18]);
            let mut inner = Vec::new();
            enc(x, c, &mut inner);
            if hit && c.defect == Defect::Trailing {
                inner.push(0);
                c.applied = true
            }
            if head(out, 2, inner.len() as u64, widen) && widen {
                c.applied = true
            }
            out.extend(inner);
        }
    }
}

/// Max depth per spec rule 8 (top level = `d`, tag 24 counts one level).
fn depth(v: &V, d: u32) -> u32 {
    match v {
        V::A(xs) => xs.iter().map(|x| depth(x, d + 1)).max().unwrap_or(d),
        V::M(_, kvs) => {
            let mut seen: Vec<&Vec<u8>> = Vec::new();
            let mut m = d;
            for (k, x) in kvs {
                if seen.contains(&k) {
                    continue;
                }
                seen.push(k);
                m = m.max(depth(x, d + 1));
            }
            m
        }
        V::Tag(x) => depth(x, d + 1),
        _ => d,
    }
}

fn canon(v: &V) -> Vec<u8> {
    let mut c = Ctx {
        target: usize::MAX,
        counter: 0,
        defect: Defect::Widen,
        applied: false,
    };
    let mut o = Vec::new();
    enc(v, &mut c, &mut o);
    o
}

/// `{1: 1, 2: "l", 3: "n", 10: 0, 11: 0, 20: <value follows>`
const BODY_PREFIX: [u8; 14] = [
    0xa6, 0x01, 0x01, 0x02, 0x61, b'l', 0x03, 0x61, b'n', 0x0a, 0x00, 0x0b, 0x00, 0x14,
];

fn run(u: &mut Unstructured) -> AResult<()> {
    let v = generate(u, 0)?;
    let good = canon(&v);
    let within = depth(&v, 1) <= 32;
    let r = validate(&good);
    assert_eq!(
        r.is_ok(),
        within,
        "canonical value verdict {r:?} depth {}",
        depth(&v, 1)
    );
    pr_format_fuzz::check(STRUCTURES, &good);

    // As unknown ItemBody value under key 20, after the required keys 1, 2, 3, 10, 11
    let mut body = BODY_PREFIX.to_vec();
    body.extend(&good);
    let within_body = depth(&v, 2) <= 32;
    match ItemBody::decode(&body) {
        Ok(d) => {
            assert!(within_body);
            assert_eq!(d.encode().unwrap(), body, "preservation");
            let mut m = d.clone();
            m.name = "changed name".into();
            m.favorite = Some(true);
            let re = m.encode().unwrap();
            let mut tail = vec![0x14];
            tail.extend(&good);
            assert!(
                re.ends_with(&tail),
                "unknown value not byte-identical after modify"
            );
            assert_eq!(ItemBody::decode(&re).unwrap().unknown, d.unknown);
        }
        Err(e) => assert!(!within_body, "body rejected: {e:?}"),
    }

    // Exactly one defect
    let n_nodes = {
        let mut c = Ctx {
            target: usize::MAX,
            counter: 0,
            defect: Defect::Widen,
            applied: false,
        };
        let mut o = Vec::new();
        enc(&v, &mut c, &mut o);
        c.counter
    };
    let defect = *u.choose(&[
        Defect::Widen,
        Defect::SwapKeys,
        Defect::DupKey,
        Defect::Trailing,
        Defect::Indef,
        Defect::Float,
        Defect::WidenKey,
    ])?;
    let target = u.int_in_range(0..=n_nodes.saturating_sub(1))?;
    let mut c = Ctx {
        target,
        counter: 0,
        defect,
        applied: false,
    };
    let mut bad = Vec::new();
    enc(&v, &mut c, &mut bad);
    if report() {
        eprintln!(
            "REPORT applied={} defect={:?} within={}",
            c.applied, defect, within
        );
    }
    if c.applied {
        assert_ne!(bad, good);
        let r = validate(&bad);
        assert!(
            r.is_err(),
            "defect {defect:?} at node {target} accepted: {}",
            bad.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let mut body = BODY_PREFIX.to_vec();
        body.extend(&bad);
        assert!(
            ItemBody::decode(&body).is_err(),
            "defect {defect:?} accepted in body"
        );
        for name in STRUCTURES {
            assert!(
                matches!(roundtrip(name, &bad), Some(Roundtrip::Rejected(_))),
                "defect {defect:?} accepted by {name}"
            );
        }
    } else {
        assert_eq!(bad, good);
    }
    // trailing byte at top level
    let mut t = good.clone();
    t.push(0);
    assert!(validate(&t).is_err());
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let _ = run(&mut u);
});
