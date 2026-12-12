//! Resource limits: a length prefix must never drive allocation.
//!
//! A counting global allocator measures the bytes requested while decoding
//! hostile inputs. One test function only, so no other thread allocates.

mod common;
use common::*;
use f03f::{Backend, Codec, Error};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counting;
static BYTES: AtomicUsize = AtomicUsize::new(0);
static LARGEST: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        BYTES.fetch_add(l.size(), Relaxed);
        LARGEST.fetch_max(l.size(), Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        BYTES.fetch_add(n, Relaxed);
        LARGEST.fetch_max(n, Relaxed);
        System.realloc(p, l, n)
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Bytes requested from the allocator while running `f`.
fn measure<T>(f: impl FnOnce() -> T) -> (T, usize) {
    BYTES.store(0, Relaxed);
    let out = f();
    (out, BYTES.load(Relaxed))
}

fn run<B: Backend>() {
    let ri = record_items();
    let ci = commit_items(2);
    let mut cases: Vec<(String, u8, Vec<u8>, Error)> = Vec::new();
    for n in [1u64 << 60, u64::MAX, 1 << 32, 1 << 31] {
        let tag = format!("claim {n:#x}");
        cases.push((
            format!("record array {tag}"),
            0,
            [head(4, n), ri.concat()].concat(),
            Error::LengthExceeded,
        ));
        cases.push((
            format!("vault_id bstr {tag}"),
            0,
            arr(&with(&ri, 2, [head(2, n), vec![0x11; 16]].concat())),
            Error::Truncated,
        ));
        cases.push((
            format!("struct_type text {tag}"),
            0,
            arr(&with(&ri, 1, [head(3, n), b"record".to_vec()].concat())),
            Error::Truncated,
        ));
        cases.push((
            format!("sealed array {tag}"),
            0,
            arr(&with(&ri, 8, head(4, n))),
            Error::LengthExceeded,
        ));
        cases.push((
            format!("ct bstr {tag}"),
            0,
            arr(&with(
                &ri,
                9,
                [vec![0x83], b(&[0; 32]), b(&[0; 24]), head(2, n)].concat(),
            )),
            Error::Truncated,
        ));
        cases.push((
            format!("ops array {tag}"),
            1,
            arr(&with(&ci, 9, head(4, n))),
            Error::LengthExceeded,
        ));
        cases.push((
            format!("purged array {tag}"),
            1,
            arr(&with(&ci, 10, head(4, n))),
            Error::LengthExceeded,
        ));
        cases.push((
            format!("heads map {tag}"),
            2,
            head(5, n),
            Error::LengthExceeded,
        ));
        cases.push((
            format!("body map {tag}"),
            3,
            head(5, n),
            Error::LengthExceeded,
        ));
        cases.push((
            format!("fields array {tag}"),
            3,
            map(&[(u(4), head(4, n))]),
            Error::LengthExceeded,
        ));
        cases.push((
            format!("tags array {tag}"),
            3,
            map(&[(u(6), head(4, n))]),
            Error::LengthExceeded,
        ));
        cases.push((
            format!("password_history array {tag}"),
            3,
            map(&[(u(14), head(4, n))]),
            Error::LengthExceeded,
        ));
        cases.push((
            format!("conflicts array {tag}"),
            3,
            map(&[(u(99), head(4, n))]),
            Error::LengthExceeded,
        ));
        cases.push((
            format!("unknown array {tag}"),
            3,
            map(&[(u(20), head(4, n))]),
            Error::LengthExceeded,
        ));
        cases.push((
            format!("unknown bstr {tag}"),
            3,
            map(&[(u(20), head(2, n))]),
            Error::Truncated,
        ));
        cases.push((
            format!("embedded bstr {tag}"),
            3,
            map(&[(u(20), [vec![0xd8, 0x18], head(2, n)].concat())]),
            Error::Truncated,
        ));
    }
    for (name, which, bytes, want) in &cases {
        let (got, allocated) = measure(|| match which {
            0 => Codec::<B>::decode_record(bytes).map(drop),
            1 => Codec::<B>::decode_commit(bytes).map(drop),
            2 => Codec::<B>::decode_vault_heads(bytes).map(drop),
            _ => Codec::<B>::decode_item_body(bytes).map(drop),
        });
        assert_eq!(got, Err(*want), "{}: {name}", B::NAME);
        // Nothing but a few small fixed-size values may have been allocated before the error.
        assert!(
            allocated <= 256,
            "{}: {name}: {allocated} bytes allocated",
            B::NAME
        );
    }

    // A claim that the input *can* satisfy by count (one byte per element) must not
    // pre-allocate per-element storage: 200 000 claimed fields, all of them garbage.
    let bytes = map(&[(u(4), [head(4, 200_000), vec![0x00; 200_000]].concat())]);
    let (got, allocated) = measure(|| Codec::<B>::decode_item_body(&bytes).map(drop));
    assert_eq!(got, Err(Error::WrongType));
    assert!(
        allocated <= 16 * 1024,
        "{}: plausible claim: {allocated} bytes",
        B::NAME
    );

    // Same for a commit: 500 claimed ops (the maximum), first one malformed.
    let bytes = arr(&with(&ci, 9, [head(4, 500), vec![0x00; 500]].concat()));
    let (got, allocated) = measure(|| Codec::<B>::decode_commit(&bytes).map(drop));
    assert_eq!(got, Err(Error::WrongType));
    assert!(
        allocated <= 16 * 1024,
        "{}: ops claim: {allocated} bytes",
        B::NAME
    );

    // Deep nesting: rejected at the limit, no allocation, no stack growth beyond MAX_DEPTH frames.
    let deep = map(&[(u(20), [vec![0x81; 100_000], vec![0x00]].concat())]);
    let (got, allocated) = measure(|| Codec::<B>::decode_item_body(&deep).map(drop));
    assert_eq!(got, Err(Error::DepthExceeded));
    assert!(
        allocated <= 256,
        "{}: deep nesting: {allocated} bytes",
        B::NAME
    );

    // Accepted input: memory stays proportional to the input (bound: 4x + slack).
    let bytes = arr(&commit_items(500));
    LARGEST.store(0, Relaxed);
    let (got, allocated) = measure(|| Codec::<B>::decode_commit(&bytes).map(drop));
    got.unwrap();
    assert!(
        allocated <= 4 * bytes.len() + 4096,
        "{}: valid commit: {allocated} bytes for {} input bytes",
        B::NAME,
        bytes.len()
    );
    println!(
        "{}: {} hostile length claims rejected with <= 256 bytes allocated; valid 500-op commit ({} B) allocates {} B",
        B::NAME,
        cases.len(),
        bytes.len(),
        allocated
    );
}

#[test]
fn length_claims_do_not_allocate() {
    for_backends!(run);
}
