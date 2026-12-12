// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Links libcrux-ml-kem through pr-crypto for the SIMD gate
//! (`tools/ci/check-libcrux-portable.sh`, ADR 0301, ADR 0542): one
//! key generation, encapsulation and decapsulation, so that every ML-KEM
//! code path ends up in the binary whose symbols the gate inspects.

#![forbid(unsafe_code)]

fn main() -> Result<(), pr_crypto::Error> {
    let sk = pr_crypto::KemPrivateKey::generate()?;
    let (ss, ct) = pr_crypto::kem_encap(sk.public_key())?;
    let again = pr_crypto::kem_decap(&sk, &ct)?;
    if ss.as_bytes() != again.as_bytes() {
        return Err(pr_crypto::Error::Decrypt);
    }
    println!("ML-KEM-1024 round trip through pr-crypto: ok");
    Ok(())
}
