// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Hashes, HMAC, hex, base64url and the mock's random generator.

use sha2::{Digest, Sha512};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::{SystemTime, UNIX_EPOCH};

/// SHA-512.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(&Sha512::digest(data));
    out
}

/// `H(x)` = SHA-512 truncated to 32 bytes (protocol.md §1.2).
pub fn h(data: &[u8]) -> [u8; 32] {
    let full = sha512(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// HMAC-SHA-512 (RFC 2104).
pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    const BLOCK: usize = 128;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..64].copy_from_slice(&sha512(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha512::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(msg);
    let inner = inner.finalize();
    let mut outer = Sha512::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner);
    let mut out = [0u8; 64];
    out.copy_from_slice(&outer.finalize());
    out
}

/// Constant-time equality of two byte strings of equal length.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Lowercase hex.
pub fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0xf)]));
    }
    s
}

/// Parses lowercase hex only (ids in paths and queries, api.md §1.1).
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| Some((digit(p[0])? << 4) | digit(p[1])?))
        .collect()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding.
pub fn b64url(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            let idx = (n >> (18 - 6 * i)) & 0x3f;
            s.push(char::from(B64[idx as usize]));
        }
    }
    s
}

/// Parses base64url without padding; rejects padding, other alphabets and
/// non-canonical trailing bits.
pub fn unb64url(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| B64.iter().position(|&x| x == c).map(|p| p as u32);
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        let produced = chunk.len() - 1;
        let all = n.to_be_bytes();
        out.extend_from_slice(&all[1..=produced]);
        // Non-canonical encodings leave bits set beyond the produced bytes.
        let used_bits = 8 * produced;
        let mask = if used_bits >= 24 {
            0
        } else {
            (1u32 << (24 - used_bits)) - 1
        };
        if n & mask != 0 {
            return None;
        }
    }
    Some(out)
}

/// Writes one line to standard error and goes on if that fails, where
/// `eprintln!` would panic, which ends a release build: a log on a full disk
/// must not stop the server.
pub fn log_line(line: &str) {
    use std::io::Write;
    let _ = std::io::stderr().write_all(format!("{line}\n").as_bytes());
}

/// Seconds since 1970-01-01 UTC of the host clock.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Random generator of the mock: SHA-512 in counter mode over a seed.
///
/// The seed comes from the standard library's per-process random hash keys
/// and the clock. Good enough for a test double; it is **not** a CSPRNG
/// for production secrets (ADR 0500). A fixed seed makes runs reproducible.
#[derive(Clone, Debug)]
pub struct Rng {
    seed: [u8; 64],
    counter: u64,
    external: Option<ExternalRng>,
}

/// A real CSPRNG supplied by the embedding binary (passreachd: pr-crypto's
/// OS randomness). Replaces the counter-mode generator entirely.
#[derive(Clone)]
pub struct ExternalRng(pub std::sync::Arc<FillFn>);

/// The function behind an [`ExternalRng`].
pub type FillFn = dyn Fn(&mut [u8]) + Send + Sync;

impl std::fmt::Debug for ExternalRng {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExternalRng")
    }
}

impl Rng {
    /// Seeded from the process environment.
    pub fn from_entropy() -> Rng {
        let mut material = Vec::new();
        for i in 0..4u64 {
            let mut hasher = RandomState::new().build_hasher();
            hasher.write_u64(i);
            material.extend_from_slice(&hasher.finish().to_le_bytes());
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        material.extend_from_slice(&nanos.to_le_bytes());
        material.extend_from_slice(&std::process::id().to_le_bytes());
        Rng {
            seed: sha512(&material),
            counter: 0,
            external: None,
        }
    }

    /// Seeded deterministically.
    pub fn from_seed(seed: &[u8]) -> Rng {
        Rng {
            seed: sha512(seed),
            counter: 0,
            external: None,
        }
    }

    /// Draws every byte from `source`.
    pub fn external(source: ExternalRng) -> Rng {
        Rng {
            seed: [0; 64],
            counter: 0,
            external: Some(source),
        }
    }

    /// Fills `out` with pseudo-random bytes.
    pub fn fill(&mut self, out: &mut [u8]) {
        if let Some(ext) = &self.external {
            (ext.0)(out);
            return;
        }
        for chunk in out.chunks_mut(64) {
            let mut input = self.seed.to_vec();
            input.extend_from_slice(&self.counter.to_le_bytes());
            self.counter += 1;
            let block = sha512(&input);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }

    /// `N` pseudo-random bytes.
    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }

    /// A pseudo-random number below `bound` (0 if `bound` is 0).
    pub fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            return 0;
        }
        u64::from_le_bytes(self.array::<8>()) % bound
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_roundtrip() {
        for n in 0..40usize {
            let data: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(unb64url(&b64url(&data)).unwrap(), data);
        }
        assert_eq!(b64url(b"\xfb\xff"), "-_8");
        assert!(unb64url("-_9").is_none(), "non-canonical trailing bits");
        assert!(unb64url("AA==").is_none(), "padding");
    }

    #[test]
    fn hmac_rfc4231_case_2() {
        let mac = hmac_sha512(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(&hex(&mac)[..32], "164b7a7bfcf819e2e395fbe73b56e0a3");
    }

    #[test]
    fn hex_roundtrip() {
        assert_eq!(
            unhex(&hex(&[0, 1, 0xab, 0xff])).unwrap(),
            vec![0, 1, 0xab, 0xff]
        );
        assert!(unhex("AB").is_none());
    }
}
