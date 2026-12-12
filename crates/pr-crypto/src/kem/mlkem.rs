// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! ML-KEM-1024 (FIPS 203) on `libcrux-ml-kem` (ADR 0301), the PQ half of
//! the hybrid KEM. There is no bare ML-KEM anywhere in PassReach.
//!
//! - Built with the portable backend only (`.cargo/config.toml`,
//!   `just simd-gate`).
//! - `encaps` always runs `validate_public_key` (FIPS 203 §7.2 modulus
//!   check) first; libcrux's `encapsulate` does not check the key itself.
//! - Private keys exist only as the 64-byte seed `d ‖ z`, expanded at use;
//!   libcrux wipes its private key type and its seed argument on drop.

use libcrux_ml_kem::mlkem1024::{
    MlKem1024Ciphertext, MlKem1024PublicKey, decapsulate, encapsulate, generate_key_pair,
    validate_public_key,
};
use zeroize::Zeroizing;

/// ML-KEM-1024 encapsulation key length.
pub(crate) const EK_LEN: usize = 1568;
/// ML-KEM-1024 ciphertext length.
pub(crate) const CT_LEN: usize = 1568;
/// Seed `d ‖ z` of `ML-KEM.KeyGen_internal`.
pub(crate) const SEED_LEN: usize = 64;
/// Shared secret length.
pub(crate) const SS_LEN: usize = 32;

/// `ek = ML-KEM-1024.KeyGen_internal(d, z).ek`.
pub(crate) fn ek_from_seed(seed: &[u8; SEED_LEN]) -> [u8; EK_LEN] {
    // libcrux takes the seed by value and wipes its copy; the key pair's
    // private half is wiped on drop.
    let kp = generate_key_pair(*seed);
    *kp.pk()
}

/// FIPS 203 §7.2 encapsulation key check (modulus check).
pub(crate) fn validate_ek(ek: &[u8; EK_LEN]) -> bool {
    validate_public_key(&MlKem1024PublicKey::from(ek))
}

/// `ML-KEM.Encaps_internal(ek, m)` after the key check; `None` if the key
/// fails it.
pub(crate) fn encaps(
    ek: &[u8; EK_LEN],
    m: &[u8; 32],
) -> Option<([u8; CT_LEN], Zeroizing<[u8; SS_LEN]>)> {
    let ek = MlKem1024PublicKey::from(ek);
    if !validate_public_key(&ek) {
        return None;
    }
    let (ct, ss) = encapsulate(&ek, *m);
    let ss = Zeroizing::new(ss);
    Some((*ct.as_slice(), ss))
}

/// `ML-KEM.Decaps(dk, ct)` with `dk` expanded from `d ‖ z`. Implicit
/// rejection: never fails, a modified ciphertext gives a pseudorandom secret.
pub(crate) fn decaps(seed: &[u8; SEED_LEN], ct: &[u8; CT_LEN]) -> Zeroizing<[u8; SS_LEN]> {
    let kp = generate_key_pair(*seed);
    let ct = MlKem1024Ciphertext::from(ct);
    Zeroizing::new(decapsulate(kp.private_key(), &ct))
}
