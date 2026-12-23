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
use pr_import::Records;
use pr_import::passreach::{
    Export, ExportAppLink, ExportAttachment, ExportField, ExportHistory, ExportItem, ExportPasskey,
    ExportSigil, ExportUri, PAD_BLOCK, decode_payload, encode_payload, is_prx1, open_derived,
    parse_file, seal_derived,
};
use pr_import_fuzz::{check_error, check_records};
use zeroize::Zeroizing;

const ARGON: [u8; 32] = [0x5a; 32];

fn file(data: &[u8]) {
    let parsed = parse_file(data);
    assert_eq!(parsed.is_ok(), is_prx1(data));
    match parsed {
        Ok((f, _)) => {
            assert_eq!(f.encode().unwrap(), data);
            // Nobody knows the key of a file the harness did not write.
            if let Ok(export) = open_derived(data, &ARGON) {
                round_trip(&export);
            }
            assert!(open_derived(data, &ARGON[1..]).is_err());
        }
        Err(e) => {
            check_error(&e);
            assert!(open_derived(data, &ARGON).is_err());
        }
    }
}

fn round_trip(export: &Export) {
    let bytes = encode_payload(export).unwrap();
    assert!(bytes.len().is_multiple_of(PAD_BLOCK));
    assert_eq!(&decode_payload(&bytes).unwrap(), export);
    check_records(&Records::from(export.clone()));
}

fn item(c: &mut Cursor<'_>) -> ExportItem {
    let (counts, flags, more) = (c.u16(), c.byte(), c.byte());
    let n = |shift: u32| (counts >> shift) & 3;
    let time = |c: &mut Cursor<'_>, bit: u8| (more & bit != 0).then(|| c.u64());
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
                link: (flags & 32 != 0).then(|| usize::from(c.byte()) % usize::from(n(0))),
                is_bool: flags & 64 != 0,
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
        password_history: (0..n(8))
            .map(|_| ExportHistory {
                value: Zeroizing::new(c.text()),
                replaced_at: time(c, 1),
            })
            .collect(),
        created_at: time(c, 2),
        modified_at: time(c, 4),
        trashed_at: time(c, 8),
        passkeys: (0..n(10))
            .map(|_| ExportPasskey {
                credential_id: c.text().into_bytes(),
                rp_id: c.text(),
                user_handle: c.text().into_bytes(),
                user_name: c.text(),
                display_name: (more & 16 != 0).then(|| c.text()),
                alg: if more & 32 == 0 { -7 } else { -8 },
                private_key: Zeroizing::new(c.text().into_bytes()),
                created_at: c.u64(),
            })
            .collect(),
        app_links: (0..n(12))
            .map(|_| ExportAppLink {
                package: c.text(),
                cert_sha256: [c.byte(); 32],
                verified_by: c.text(),
            })
            .collect(),
        sigil: (more & 64 != 0).then(|| ExportSigil {
            text: c.text(),
            color: c.u64(),
        }),
        omitted: (0..n(14)).map(|_| c.text()).collect(),
    }
}

fn script(data: &[u8]) {
    let mut c = Cursor(data);
    let (at, xor) = (usize::from(c.u16()), c.byte());
    let mut items = Vec::new();
    while !c.is_empty() && items.len() < 8 {
        items.push(item(&mut c));
    }
    let export = Export {
        items,
        omitted: Vec::new(),
    };
    round_trip(&export);
    let mut sealed = seal_derived(&export, &KdfParams::PIN, [7; 32], &ARGON).unwrap();
    assert_eq!(open_derived(&sealed, &ARGON).unwrap(), export);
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
            Ok(export) => round_trip(&export),
            Err(e) => check_error(&e),
        },
        Some((b'S', rest)) => script(rest),
        _ => file(data),
    }
});
