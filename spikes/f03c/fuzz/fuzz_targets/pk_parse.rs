// Fuzz target written by the independent F-03c security critique and taken
// over into the spike (only adapted to the fallible `from_seed`).
#![no_main]
use f03c::*;
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let mut buf = vec![0u8; 1665];
    // keep a valid ML-KEM part (zeros are valid coefficients) and fuzz the P-384 tail plus some PQ bytes
    let n = data.len().min(1665);
    buf[1665 - n.min(97)..].copy_from_slice(&data[..n.min(97)]);
    if let Ok(pk) = RecipientPublicKey::from_bytes(&buf) {
        assert_eq!(
            &pk.to_bytes()[..],
            &buf[..],
            "non-canonical public key accepted"
        );
        assert_eq!(buf[1568], 4);
    }
    if data.len() == 1665 {
        if let Ok(pk) = RecipientPublicKey::from_bytes(data) {
            assert_eq!(&pk.to_bytes()[..], data);
        }
    }
});
