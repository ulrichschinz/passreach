// SPDX-FileCopyrightText: PassReach contributors
// SPDX-FileCopyrightText: 2021 IETF Trust and the persons identified as the document authors of RFC 9106
// SPDX-License-Identifier: MPL-2.0 AND LicenseRef-IETF-Trust-Legal-Provisions

//! Test vectors of RFC 9106 §5 (Argon2 version 0x13), copied from the RFC
//! text: <https://www.rfc-editor.org/rfc/rfc9106#section-5>.
//! All three use m = 32 KiB, t = 3, p = 4, a 32-byte tag, a secret and
//! associated data, so they exercise every input of H0.

use crate::{Input, Variant};

pub struct Vector {
    pub name: &'static str,
    pub variant: Variant,
    pub tag: [u8; 32],
}

pub const PASSWORD: [u8; 32] = [0x01; 32];
pub const SALT: [u8; 16] = [0x02; 16];
pub const SECRET: [u8; 8] = [0x03; 8];
pub const AD: [u8; 12] = [0x04; 12];

pub const VECTORS: [Vector; 3] = [
    Vector {
        name: "RFC 9106 §5.1 Argon2d",
        variant: Variant::D,
        tag: [
            0x51, 0x2b, 0x39, 0x1b, 0x6f, 0x11, 0x62, 0x97, 0x53, 0x71, 0xd3, 0x09, 0x19, 0x73,
            0x42, 0x94, 0xf8, 0x68, 0xe3, 0xbe, 0x39, 0x84, 0xf3, 0xc1, 0xa1, 0x3a, 0x4d, 0xb9,
            0xfa, 0xbe, 0x4a, 0xcb,
        ],
    },
    Vector {
        name: "RFC 9106 §5.2 Argon2i",
        variant: Variant::I,
        tag: [
            0xc8, 0x14, 0xd9, 0xd1, 0xdc, 0x7f, 0x37, 0xaa, 0x13, 0xf0, 0xd7, 0x7f, 0x24, 0x94,
            0xbd, 0xa1, 0xc8, 0xde, 0x6b, 0x01, 0x6d, 0xd3, 0x88, 0xd2, 0x99, 0x52, 0xa4, 0xc4,
            0x67, 0x2b, 0x6c, 0xe8,
        ],
    },
    Vector {
        name: "RFC 9106 §5.3 Argon2id",
        variant: Variant::Id,
        tag: [
            0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b,
            0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9,
            0x6b, 0x01, 0xe6, 0x59,
        ],
    },
];

impl Vector {
    pub fn input(&self) -> Input<'static> {
        Input {
            variant: self.variant,
            password: &PASSWORD,
            salt: &SALT,
            secret: &SECRET,
            ad: &AD,
            m_kib: 32,
            t: 3,
            p: 4,
        }
    }
}
