// Fuzz target written by the independent F-03c security critique and taken
// over into the spike (only adapted to the fallible `from_seed`).
#![no_main]
use f03c::*;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
struct Fx {
    sk: RecipientPrivateKey,
    info: Vec<u8>,
    kem_ct: Vec<u8>,
    sealed: Vec<u8>,
}
static FX: OnceLock<Fx> = OnceLock::new();
struct Ctr(u64);
impl rand_core::TryRng for Ctr {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0 += 1;
        Ok(self.0 as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        Ok(self.0)
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Self::Error> {
        for b in d {
            *b = (self.try_next_u64()? >> 33) as u8;
        }
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Ctr {}
fuzz_target!(|data: &[u8]| {
    let fx = FX.get_or_init(|| {
        let sk = RecipientPrivateKey::from_seed(&[9u8; 32]).unwrap();
        let pk = sk.public_key();
        let info = b"passreach/v1/seal/rekey test".to_vec();
        let s = seal_to_with_rng(&pk, &info, &[0x42; 64], &mut Ctr(1)).unwrap();
        Fx {
            sk,
            info,
            kem_ct: s.kem_ct.to_vec(),
            sealed: s.sealed,
        }
    });
    // data: sequence of (u16 pos, u8 xor) patches over info||kem_ct||sealed, plus truncation selector
    let mut buf = [fx.info.clone(), fx.kem_ct.clone(), fx.sealed.clone()].concat();
    for c in data.chunks_exact(3) {
        let pos = u16::from_le_bytes([c[0], c[1]]) as usize % buf.len();
        buf[pos] ^= c[2];
    }
    let orig = [fx.info.clone(), fx.kem_ct.clone(), fx.sealed.clone()].concat();
    let changed = buf != orig;
    let (i, r) = buf.split_at(fx.info.len());
    let (k, s) = r.split_at(1665);
    let res = open_from(&fx.sk, i, k, s);
    if changed {
        assert_eq!(res, Err(Error::Decrypt));
    } else {
        assert_eq!(res.unwrap(), vec![0x42; 64]);
    }
});
