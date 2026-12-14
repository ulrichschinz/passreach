// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Three item bodies from raw bytes (two with a one-byte length prefix), merged with and
//! without base. Nothing may panic; the merge of valid bodies must succeed,
//! give a valid body, and be idempotent.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_format::{ItemBody, Wire};
use pr_vault::{Side, merge_items};

fn take<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (&n, rest) = data.split_first()?;
    let n = usize::from(n).min(rest.len());
    let (a, b) = rest.split_at(n);
    *data = b;
    Some(a)
}

fuzz_target!(|data: &[u8]| {
    let mut d = data;
    let (Some(b), Some(l)) = (take(&mut d), take(&mut d)) else {
        return;
    };
    let (Ok(b), Ok(l), Ok(r)) = (
        ItemBody::decode(b),
        ItemBody::decode(l),
        ItemBody::decode(d),
    ) else {
        return;
    };
    for base in [Some(&b), None] {
        let m = merge_items(
            base,
            Side {
                body: &l,
                device_id: [1; 16],
            },
            Side {
                body: &r,
                device_id: [2; 16],
            },
        )
        .expect("valid bodies merge");
        let bytes = m.body.encode().expect("merged body encodes");
        assert_eq!(
            ItemBody::decode(&bytes).expect("merged body decodes"),
            m.body
        );
        let again = merge_items(
            base,
            Side {
                body: &l,
                device_id: [1; 16],
            },
            Side {
                body: &m.body,
                device_id: [2; 16],
            },
        )
        .expect("valid bodies merge");
        assert_eq!(again.body, m.body, "merge is not idempotent");
        let same = merge_items(
            base,
            Side {
                body: &l,
                device_id: [1; 16],
            },
            Side {
                body: &l,
                device_id: [1; 16],
            },
        )
        .expect("valid bodies merge");
        assert_eq!(same.body, l);
    }
});
