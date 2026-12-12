//! Encode/decode speed for a 500-record commit, per backend.
//!
//! `cargo run --profile bench-speed --example bench`
//! Reports the median of many runs in microseconds (whole batch) and MiB/s.

use f03f::{cib::Cib, mini::Mini, own::Own, *};
use std::hint::black_box;
use std::time::Instant;

fn median_us(mut f: impl FnMut()) -> f64 {
    for _ in 0..20 {
        f();
    }
    let mut t: Vec<f64> = (0..301)
        .map(|_| {
            let s = Instant::now();
            f();
            s.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    t.sort_by(|a, b| a.partial_cmp(b).unwrap());
    t[t.len() / 2]
}

fn id(i: usize, salt: u8) -> [u8; 16] {
    let mut x = [salt; 16];
    x[..8].copy_from_slice(&(i as u64).to_be_bytes());
    x
}

fn run<B: Backend>() {
    let records: Vec<Record> = (0..500)
        .map(|i| Record {
            suite: Suite::Draft,
            vault_id: [0x11; 16],
            item_id: id(i, 0x22),
            revision: i as u64 + 1,
            base_revision: (i > 0).then_some(i as u64),
            kind: RecordKind::Item,
            epoch: 3,
            wrapped_item_key: Sealed {
                commit: [1; 32],
                nonce: [2; 24],
                ct: vec![3; 48],
            },
            // smallest padding step (512 B) plus tag
            sealed_body: Sealed {
                commit: [4; 32],
                nonce: [5; 24],
                ct: vec![6; 528],
            },
        })
        .collect();
    let commit = Commit {
        suite: Suite::Draft,
        vault_id: [0x11; 16],
        counter: 1234,
        parent_hash: [7; 32],
        epoch: 3,
        author_account_id: [8; 16],
        author_device_id: [9; 16],
        author_chain_seq: 17,
        ops: (0..500)
            .map(|i| Op {
                item_id: id(i, 0x22),
                revision: i as u64 + 1,
                record_hash: [i as u8; 32],
            })
            .collect(),
        purged: vec![],
        state_root: [10; 32],
        time: 1_797_000_000,
    };
    let body_bytes =
        std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../fuzz/seeds/body")).unwrap();
    let body = Codec::<B>::decode_item_body(&body_bytes).unwrap();

    let commit_bytes = Codec::<B>::encode_commit(&commit).unwrap();
    let record_bytes: Vec<Vec<u8>> = records
        .iter()
        .map(|r| Codec::<B>::encode_record(r).unwrap())
        .collect();
    let total: usize = commit_bytes.len() + record_bytes.iter().map(Vec::len).sum::<usize>();

    let enc_commit = median_us(|| {
        black_box(Codec::<B>::encode_commit(black_box(&commit)).unwrap());
    });
    let dec_commit = median_us(|| {
        black_box(Codec::<B>::decode_commit(black_box(&commit_bytes)).unwrap());
    });
    let enc_records = median_us(|| {
        for r in &records {
            black_box(Codec::<B>::encode_record(black_box(r)).unwrap());
        }
    });
    let dec_records = median_us(|| {
        for r in &record_bytes {
            black_box(Codec::<B>::decode_record(black_box(r)).unwrap());
        }
    });
    let enc_body = median_us(|| {
        for _ in 0..500 {
            black_box(Codec::<B>::encode_item_body(black_box(&body)).unwrap());
        }
    });
    let dec_body = median_us(|| {
        for _ in 0..500 {
            black_box(Codec::<B>::decode_item_body(black_box(&body_bytes)).unwrap());
        }
    });
    let mib = |us: f64| total as f64 / (1024.0 * 1024.0) / (us / 1e6);
    println!(
        "| {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.0} | {:.0} | {:.1} | {:.1} |",
        B::NAME,
        enc_commit,
        dec_commit,
        enc_records,
        dec_records,
        mib(enc_commit + enc_records),
        mib(dec_commit + dec_records),
        enc_body / 500.0,
        dec_body / 500.0,
    );
    if B::NAME == "own" {
        eprintln!(
            "commit {} B, 500 records {} B, item body {} B",
            commit_bytes.len(),
            total - commit_bytes.len(),
            body_bytes.len()
        );
    }
}

fn main() {
    println!(
        "| backend | encode commit (500 ops) µs | decode commit µs | encode 500 records µs | decode 500 records µs | encode MiB/s | decode MiB/s | encode item body µs | decode item body µs |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    run::<Own>();
    run::<Mini>();
    run::<Cib>();
}
