// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The PassReach export PRX1 (ADR 0685). The first byte chooses:
//!
//! - `J`: the rest is the decrypted JSON payload;
//! - `S`: a script; chosen items are sealed and opened again, then the file
//!   is edited;
//! - anything else: the input is the file.
//!
//! Argon2id is not run: its output is a constant (`open_derived`).
//!
//! Oracles: nothing panics; a file that parses encodes back to itself;
//! payloads and sealed files round-trip; an edited file does not open.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_crypto::KdfParams;
use pr_format::Wire;
use pr_fuzz_support::Cursor;
use pr_import::passreach::{
    ExportAttachment, ExportField, ExportItem, ExportUri, PAD_BLOCK, decode_payload,
    encode_payload, is_prx1, open_derived, parse_file, seal_derived,
};
use pr_import_fuzz::check_error;
use zeroize::Zeroizing;

const ARGON: [u8; 32] = [0x5a; 32];

fn file(data: &[u8]) {
    let parsed = parse_file(data);
    assert_eq!(parsed.is_ok(), is_prx1(data));
    match parsed {
        Ok((f, _)) => {
            assert_eq!(f.encode().unwrap(), data);
            // Nobody knows the key of a file the harness did not write.
            if let Ok(items) = open_derived(data, &ARGON) {
                round_trip(&items);
            }
            assert!(open_derived(data, &ARGON[1..]).is_err());
        }
        Err(e) => {
            check_error(&e);
            assert!(open_derived(data, &ARGON).is_err());
        }
    }
}

fn round_trip(items: &[ExportItem]) {
    let bytes = encode_payload(items).unwrap();
    assert!(bytes.len().is_multiple_of(PAD_BLOCK));
    assert_eq!(decode_payload(&bytes).unwrap(), items);
}

fn item(c: &mut Cursor<'_>) -> ExportItem {
    let (counts, flags) = (c.u16(), c.byte());
    let n = |shift: u32| (counts >> shift) & 3;
    ExportItem {
        template: c.text(),
        name: c.text(),
        fields: (0..n(0))
            .map(|_| ExportField {
                kind: c.text(),
                label: c.text(),
                section: (flags & 8 != 0).then(|| c.text()),
                sensitive: flags & 16 != 0,
                value: Zeroizing::new(c.text()),
            })
            .collect(),
        uris: (0..n(2))
            .map(|_| ExportUri {
                uri: c.text(),
                match_mode: c.text(),
            })
            .collect(),
        tags: (0..n(4)).map(|_| c.text()).collect(),
        notes: Zeroizing::new(c.text()),
        favorite: flags & 1 != 0,
        reprompt: flags & 2 != 0,
        archived: flags & 4 != 0,
        attachments: (0..n(6))
            .map(|_| ExportAttachment {
                name: c.text(),
                size: c.u64(),
            })
            .collect(),
        password_history: (0..n(8)).map(|_| Zeroizing::new(c.text())).collect(),
    }
}

fn script(data: &[u8]) {
    let mut c = Cursor(data);
    let (at, xor) = (usize::from(c.u16()), c.byte());
    let mut items = Vec::new();
    while !c.is_empty() && items.len() < 8 {
        items.push(item(&mut c));
    }
    round_trip(&items);
    let mut sealed = seal_derived(&items, &KdfParams::PIN, [7; 32], &ARGON).unwrap();
    assert_eq!(open_derived(&sealed, &ARGON).unwrap(), items);
    if xor != 0 {
        // The head of the file (parameters, salt, commitment, nonce) as well
        // as the ciphertext.
        let at = if at & 1 == 0 { at % 200 } else { at };
        let at = at % sealed.len();
        sealed[at] ^= xor;
        assert!(open_derived(&sealed, &ARGON).is_err(), "byte {at} ^ {xor}");
    }
}

fuzz_target!(|data: &[u8]| {
    match data.split_first() {
        Some((b'J', rest)) => match decode_payload(rest) {
            Ok(items) => round_trip(&items),
            Err(e) => check_error(&e),
        },
        Some((b'S', rest)) => script(rest),
        _ => file(data),
    }
});
