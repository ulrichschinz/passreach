// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Argon2.

use pr_crypto::hazmat::{self, Argon2Variant};
use sha2::Digest;

use crate::files::load;
use crate::{Ctx, hx, num, same, st};

/// RFC 9106 §5: Argon2d, Argon2i, Argon2id v1.3 with secret and associated
/// data, through the crate's own block memory.
pub(crate) fn rfc9106(c: &mut Ctx) {
    let file = match load("ietf/rfc9106-argon2.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for v in file["vectors"].as_array().into_iter().flatten() {
        c.case(format!("{}", v["name"]), |t| {
            let variant = match st(v, "type")? {
                "Argon2d" => Argon2Variant::D,
                "Argon2i" => Argon2Variant::I,
                "Argon2id" => Argon2Variant::Id,
                other => return Err(format!("unknown type {other}")),
            };
            let want = hx(v, "tag")?;
            let mut out = vec![0u8; want.len()];
            let p32 = |k: &str| -> Result<u32, String> {
                u32::try_from(num(v, k)?).map_err(|_| k.to_owned())
            };
            hazmat::argon2(
                variant,
                &hx(v, "password")?,
                &hx(v, "salt")?,
                &hx(v, "secret")?,
                &hx(v, "ad")?,
                p32("m_kib")?,
                p32("t")?,
                p32("p")?,
                &mut out,
            )
            .map_err(|e| e.to_string())?;
            t.update(&out);
            same(&out, &want, "tag")
        });
    }
}
