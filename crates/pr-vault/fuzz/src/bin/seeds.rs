// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Writes seed inputs for the fuzz targets into `seeds/<target>/`: honest
//! pages, snapshot pages, records, pushes and the genesis bundle for
//! `verify`, a few edit scripts for `tamper`, body triples for `merge`.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "seed writer, not shipped"
)]

use std::fs;
use std::path::Path;

use pr_format::{CommitPushRequest, ItemBody, SecretString, SnapshotResponse, VaultGenesis, Wire};
use pr_vault_fuzz::normal::spelled;
use pr_vault_fuzz::{chain_bytes, fixture};

fn write(dir: &Path, name: &str, bytes: &[u8]) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(name), bytes).unwrap();
}

/// An input of `merge`: base and local with their lengths, then remote.
fn triple(base: &[u8], local: &[u8], remote: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [base, local] {
        out.push(u8::try_from(part.len()).expect("small body"));
        out.extend_from_slice(part);
    }
    out.extend_from_slice(remote);
    out
}

fn main() {
    let root = Path::new(std::env::args().nth(1).as_deref().unwrap_or("seeds")).to_owned();
    let fx = fixture();
    let n = fx.chain.len();
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("chain.bin"), chain_bytes(fx)).unwrap();
    let v = root.join("verify");
    for from in 0..n {
        for to in from..n {
            let mut b = vec![0u8];
            b.extend(fx.page(from, to).encode().unwrap());
            write(&v, &format!("page-{from}-{to}"), &b);
        }
    }
    let last = &fx.chain[n - 1];
    let mut records: Vec<_> = fx.page(0, n - 1).records;
    records.sort_by_key(|r| r.item_id);
    let snap = SnapshotResponse {
        head_commit: last.commit.clone(),
        records: records.clone(),
        next: None,
    };
    write(
        &v,
        "snapshot",
        &[&[1u8][..], &snap.encode().unwrap()].concat(),
    );
    for (i, r) in records.iter().enumerate() {
        write(
            &v,
            &format!("record-{i}"),
            &[&[2u8][..], &r.encode().unwrap()].concat(),
        );
    }
    for (i, c) in fx.chain.iter().enumerate() {
        let p = CommitPushRequest {
            commit: c.commit.clone(),
            records: c.records.clone(),
        };
        write(
            &v,
            &format!("push-{i}"),
            &[&[3u8][..], &p.encode().unwrap()].concat(),
        );
    }
    let g = VaultGenesis {
        commit: fx.chain[0].commit.clone(),
        records: fx.chain[0].records.clone(),
    };
    write(&v, "genesis", &[&[4u8][..], &g.encode().unwrap()].concat());

    let t = root.join("tamper");
    for (i, s) in [[0u8, 4, 0, 0], [0, 4, 1, 1], [1, 2, 2, 2], [0, 3, 0, 3]]
        .iter()
        .enumerate()
    {
        write(&t, &format!("script-{i}"), s);
    }

    let m = root.join("merge");
    let mut base = ItemBody::new("login".into(), SecretString::from("b"), 1, 1);
    base.notes = Some(SecretString::from("n"));
    let mut l = base.clone();
    l.name = SecretString::from("l");
    let mut r = base.clone();
    r.name = SecretString::from("r");
    r.tags = Some(vec![SecretString::from("t")]);
    let (bb, lb, rb) = (
        base.encode().unwrap(),
        l.encode().unwrap(),
        r.encode().unwrap(),
    );
    write(&m, "triple", &triple(&bb, &lb, &rb));
    // The same bodies with every default written out.
    let [bs, ls, rs] = [&base, &l, &r].map(|x| spelled(x).encode().unwrap());
    write(&m, "defaults", &triple(&bs, &ls, &rs));
}
