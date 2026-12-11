// Fuzz target written by the independent F-03c security critique and taken
// over into the spike (only adapted to the fallible `from_seed`).
#![no_main]
use f03c::*;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
static SK: OnceLock<RecipientPrivateKey> = OnceLock::new();
fuzz_target!(|data: &[u8]| {
    let sk = SK.get_or_init(|| RecipientPrivateKey::from_seed(&[7u8; 32]).unwrap());
    if data.len() < 4 {
        return;
    }
    let il = (u16::from_le_bytes([data[0], data[1]]) as usize) % 5000;
    let kl = (u16::from_le_bytes([data[2], data[3]]) as usize) % 1700;
    let rest = &data[4..];
    let il = il.min(rest.len());
    let (info, rest) = rest.split_at(il);
    let kl = kl.min(rest.len());
    let (kem_ct, sealed) = rest.split_at(kl);
    match open_from(sk, info, kem_ct, sealed) {
        Ok(_) => panic!("forged open"),
        Err(e) => assert_eq!(e, Error::Decrypt),
    }
    let _ = kem_decap(sk, kem_ct);
});
