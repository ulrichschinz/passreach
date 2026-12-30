// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Three item bodies from raw bytes (two with a one-byte length prefix), merged with and
//! without base. Nothing may panic; the merge of valid bodies must succeed,
//! give a valid body, and be idempotent. An absent key and its explicit default
//! are the same value (`spec/protocol.md` §7.1): the merge writes the defaults
//! as absent, and its result does not depend on how the inputs spell them.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_format::{ItemBody, Wire};
use pr_vault::{Merged, Side, merge_items};
use pr_vault_fuzz::normal::{normal, spelled};

fn take<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (&n, rest) = data.split_first()?;
    let n = usize::from(n).min(rest.len());
    let (a, b) = rest.split_at(n);
    *data = b;
    Some(a)
}

/// The merge of `l` and `r`, written by the devices 1 and 2.
fn merge(base: Option<&ItemBody>, l: &ItemBody, r: &ItemBody) -> Merged {
    let side = |body, device| Side {
        body,
        device_id: [device; 16],
    };
    merge_items(base, side(l, 1), side(r, 2)).expect("valid bodies merge")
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
    let short = [&b, &l, &r].map(normal);
    let long = [&b, &l, &r].map(spelled);
    for base in [true, false] {
        let known = |b| base.then_some(b);
        let m = merge(known(&b), &l, &r);
        let bytes = m.body.encode().expect("merged body encodes");
        assert_eq!(
            ItemBody::decode(&bytes).expect("merged body decodes"),
            m.body
        );
        let again = merge(known(&b), &l, &m.body);
        assert_eq!(again.body, m.body, "merge is not idempotent");
        let same = merge(known(&b), &l, &l);
        assert_eq!(same.body, short[1], "merge with itself changes a value");
        let swapped = merge(known(&b), &r, &l);
        for [b, l, r] in [&short, &long] {
            assert_eq!(merge(known(b), l, r), m, "spelling of a default counts");
            assert_eq!(
                merge(known(b), r, l),
                swapped,
                "spelling of a default counts"
            );
        }
    }
});
