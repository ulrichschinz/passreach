// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `example/sha2`: the example suite of the harness, in the `pr-vectors/1`
//! layout. It is the template for new suites and the case the negative
//! control of the drivers corrupts (README "Negative control").

use crate::json::Value;
use crate::{Case, Suite, hex};
use alloc::format;
use alloc::string::String;
use sha2::{Digest, Sha256, Sha512};

/// SHA-256 and SHA-512 of the FIPS 180-4 example messages.
pub struct Sha2;

/// Upper bound of `repeat`, so that a typo cannot make a run take hours.
const MAX_REPEAT: u64 = 10_000_000;

fn digest<D: Digest>(message: &[u8], repeat: u64) -> String {
    // Hash `message` repeated `repeat` times, in chunks of whole copies so
    // that a long repetition of a short message does not take one call per
    // copy.
    let per_chunk = (4096 / message.len().max(1)).max(1) as u64;
    let chunk = message.repeat(usize::try_from(per_chunk.min(repeat)).unwrap_or(1));
    let mut h = D::new();
    let mut left = repeat;
    while left >= per_chunk {
        h.update(&chunk);
        left -= per_chunk;
    }
    for _ in 0..left {
        h.update(message);
    }
    hex::encode(&h.finalize())
}

impl Suite for Sha2 {
    fn name(&self) -> &'static str {
        "example/sha2"
    }

    fn inputs(&self) -> &'static [&'static str] {
        &["tools/vectors/vectors/example-sha2.json"]
    }

    fn min_cases(&self) -> usize {
        10
    }

    fn check(&self, case: &Case) -> Result<(), String> {
        let d = &case.data;
        let text = |k: &str| {
            d.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing string \"{k}\""))
        };
        let message = hex::decode(text("message_hex")?)?;
        let repeat = d
            .get("repeat")
            .and_then(Value::as_u64)
            .filter(|r| (1..=MAX_REPEAT).contains(r))
            .ok_or_else(|| format!("\"repeat\" must be an integer from 1 to {MAX_REPEAT}"))?;
        let got = match text("algorithm")? {
            "sha-256" => digest::<Sha256>(&message, repeat),
            "sha-512" => digest::<Sha512>(&message, repeat),
            other => return Err(format!("unknown algorithm \"{other}\"")),
        };
        let want = text("digest_hex")?;
        if got == want {
            Ok(())
        } else {
            Err(format!("digest {got}, expected {want}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Sha2;
    use crate::{Case, Suite, json};

    fn case(body: &str) -> Case {
        Case {
            id: "x".into(),
            data: json::parse(body).unwrap(),
        }
    }

    #[test]
    fn checks_and_refusals() {
        let abc = r#""message_hex": "616263", "repeat": 1"#;
        let ok = format!(
            r#"{{"algorithm": "sha-256", {abc}, "digest_hex": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}}"#
        );
        assert!(Sha2.check(&case(&ok)).is_ok());
        let bad = [
            (
                format!(r#"{{"algorithm": "sha-256", {abc}, "digest_hex": "00"}}"#),
                "expected 00",
            ),
            (
                format!(r#"{{"algorithm": "md5", {abc}, "digest_hex": "00"}}"#),
                "unknown algorithm",
            ),
            (
                format!(r#"{{{abc}, "digest_hex": "00"}}"#),
                "missing string \"algorithm\"",
            ),
            (
                String::from(
                    r#"{"algorithm": "sha-256", "message_hex": "61", "repeat": 0, "digest_hex": "00"}"#,
                ),
                "\"repeat\" must be",
            ),
            (
                String::from(
                    r#"{"algorithm": "sha-256", "message_hex": "6", "repeat": 1, "digest_hex": "00"}"#,
                ),
                "odd length",
            ),
        ];
        for (body, want) in bad {
            let e = Sha2.check(&case(&body)).unwrap_err();
            assert!(e.contains(want), "{body}: {e}");
        }
    }
}
