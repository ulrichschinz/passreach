// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Writes seed inputs into `seeds/<target>/`: honest chain pages, bootstrap
//! responses, single entries, kit link and ASK text and envelopes for
//! `verify`; edit scripts for `tamper`. Also checks the fixture against the
//! reference model, so a run never starts from a broken oracle.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "seed writer, not shipped"
)]

use std::fs;
use std::path::Path;

use pr_account::{AccountSecretKey, ChainState};
use pr_account_fuzz::{SIG, edit, fixture, model_accepts};
use pr_crypto::h;
use pr_format::{
    BootstrapResponse, ChainHead, ChainListResponse, KdfParams, KeyEnvelope, PwEnvelope, Sealed,
    Wire,
};

fn write(dir: &Path, name: &str, mode: u8, bytes: &[u8]) {
    fs::create_dir_all(dir).unwrap();
    let mut b = vec![mode];
    b.extend_from_slice(bytes);
    fs::write(dir.join(name), b).unwrap();
}

fn main() {
    let root = Path::new(std::env::args().nth(1).as_deref().unwrap_or("seeds")).to_owned();
    let f = fixture();
    let n = f.entries.len();
    // The oracle must accept the honest chain and refuse simple breaks.
    assert!(model_accepts(&f.entries, &f.genesis));
    assert!(ChainState::verify_full(&f.entries, &f.genesis, &SIG).is_ok());
    assert!(!model_accepts(&f.entries[1..], &f.genesis));
    let v = root.join("verify");
    let head = |i: usize| ChainHead {
        seq: i as u64,
        entry_hash: h(f.entries[i].hash_input()),
    };
    for from in 0..n {
        for to in [from, (from + 4).min(n - 1), n - 1] {
            let page = ChainListResponse {
                entries: f.entries[from..=to].to_vec(),
                head: head(n - 1),
            };
            write(&v, &format!("page-{from}-{to}"), 0, &page.encode().unwrap());
            write(
                &v,
                &format!("entry-{from}"),
                2,
                &f.entries[from].encode().unwrap(),
            );
        }
    }
    let pw = PwEnvelope {
        account_id: pr_account_fuzz::ACCOUNT,
        kdf: KdfParams {
            m_kib: 65_536,
            t: 3,
        },
        salt: [4; 32],
        created_at: 1,
        envelope_version: 1,
        sealed_urk: Sealed {
            commit: [0; 32],
            nonce: [0; 24],
            ct: vec![0; 48],
        },
    };
    let ke = KeyEnvelope {
        account_id: pr_account_fuzz::ACCOUNT,
        epoch: 2,
        sealed_identity: Sealed {
            commit: [0; 32],
            nonce: [0; 24],
            ct: vec![0; 182],
        },
    };
    for to in [0, 7, n - 1] {
        let b = BootstrapResponse {
            chain: f.entries[..=to].to_vec(),
            pw_envelope: pw.clone(),
            key_envelope: ke.clone(),
            head_seq: (n - 1) as u64,
            recovery_envelope: None,
        };
        write(&v, &format!("bootstrap-{to}"), 1, &b.encode().unwrap());
    }
    write(&v, "pw-envelope", 7, &pw.encode().unwrap());
    write(&v, "key-envelope", 7, &ke.encode().unwrap());
    let ask = AccountSecretKey::from_bytes(&[7; 32]);
    write(&v, "ask-text", 6, ask.to_text().as_bytes());
    write(&v, "ask-compact", 6, ask.to_compact().as_bytes());
    let kit = "passreach:kit?u=https%3A%2F%2Fpassreach.tail1234.ts.net,https%3A%2F%2F192.168.1.10%3A8443&f=74IYKO6K3HOYOLTDPQ5LBITMVSU4Y4BT5TYRXKY3ZJDPFHKETIBA&a=5ES6DEQWWIJ3JQXI5CDYBLYTPE&g=5DIDOVRW53ZTTKC76G5THCZLY2VIBT32ZZUR7NGRWI2IOXRJIOWA&k=F2KZ4TJUE4D5TTBSXVVIVHPX2X3YUMVNHVLELU6ODKYYFAXLPNLA";
    write(&v, "kit-link", 6, kit.as_bytes());

    let t = root.join("tamper");
    let scripts: &[(&str, u8, &[u8])] = &[
        ("honest", 0, &[]),
        ("honest-split", 0x26, &[]),
        ("drop", 0, &[0, 5, 0, 0]),
        ("swap", 0, &[2, 3, 4, 0]),
        ("signer", 1, &[3, 6, 2, 0]),
        ("tweak-resign", 1, &[4, 7, 3, 0x81]),
        ("seq", 0, &[5, 9, 1, 0]),
        ("prev", 0, &[6, 9, 1, 1]),
        ("account", 1, &[7, 9, 0, 0]),
        ("replace", 1, &[8, 10, 4, 0x11]),
        ("sig", 0, &[9, 2, 0, 3]),
        ("relink", 0, &[0, 3, 0, 0, 10, 1, 0, 0]),
        ("resign", 0, &[11, 4, 0, 0]),
        ("insert", 1, &[12, 9, 0, 0x21]),
        ("insert-begin", 1, &[12, 12, 8, 0x13]),
    ];
    for (name, flags, ops) in scripts {
        let _ = edit(ops, flags & 1 == 1);
        fs::create_dir_all(&t).unwrap();
        let mut b = vec![*flags];
        b.extend_from_slice(ops);
        fs::write(t.join(name), b).unwrap();
    }
    println!(
        "seeds: {} verify, {} tamper",
        fs::read_dir(&v).unwrap().count(),
        scripts.len()
    );
}
