//! Tests of the spike. `fp` is test-only arithmetic mod 2^130-5 for the attack demonstrations.

mod attack;
mod basic;
mod fp;
mod vectors;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

/// Plain XChaCha20-Poly1305 (RFC 8439 AEAD with the XChaCha nonce extension), no wrapper.
pub(crate) fn raw_open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Option<Vec<u8>> {
    XChaCha20Poly1305::new(<&Key>::from(key))
        .decrypt(
            <&XNonce>::from(nonce),
            Payload {
                msg: ct_and_tag,
                aad,
            },
        )
        .ok()
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Deterministic test bytes: SHA-512 in counter mode over a seed string.
pub(crate) fn bytes<const N: usize>(seed: &str) -> [u8; N] {
    use sha2::{Digest, Sha512};
    let mut out = [0u8; N];
    for (i, chunk) in out.chunks_mut(64).enumerate() {
        let d = Sha512::new()
            .chain_update(seed.as_bytes())
            .chain_update((i as u32).to_be_bytes())
            .finalize();
        chunk.copy_from_slice(&d[..chunk.len()]);
    }
    out
}
