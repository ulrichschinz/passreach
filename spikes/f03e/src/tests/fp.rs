//! Minimal, variable-time arithmetic in GF(2^130 - 5). Test-only (attacker's calculator).

const MASK: u64 = (1 << 26) - 1;
const P: [u64; 5] = [MASK - 4, MASK, MASK, MASK, MASK];

/// Field element, five 26-bit limbs, always canonical (< p).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fe([u64; 5]);

fn normalize(mut d: [u64; 5]) -> Fe {
    loop {
        let mut c = 0u64;
        for limb in &mut d {
            *limb += c;
            c = *limb >> 26;
            *limb &= MASK;
        }
        d[0] += c * 5;
        if c == 0 && d[0] <= MASK {
            break;
        }
    }
    let ge = (0..5)
        .rev()
        .find_map(|i| (d[i] != P[i]).then_some(d[i] > P[i]))
        .unwrap_or(true);
    if ge {
        let mut borrow = 0i64;
        for i in 0..5 {
            let v = d[i] as i64 - P[i] as i64 - borrow;
            borrow = i64::from(v < 0);
            d[i] = (v + (borrow << 26)) as u64;
        }
        assert_eq!(borrow, 0);
    }
    Fe(d)
}

impl Fe {
    pub const ZERO: Fe = Fe([0; 5]);
    pub const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    /// `lo + hi * 2^128`, reduced mod p.
    pub fn new(lo: u128, hi: u64) -> Fe {
        let m = u128::from(MASK);
        normalize([
            (lo & m) as u64,
            ((lo >> 26) & m) as u64,
            ((lo >> 52) & m) as u64,
            ((lo >> 78) & m) as u64,
            ((lo >> 104) as u64) + (hi << 24),
        ])
    }

    /// Canonical value as `(low 128 bits, bits 128..130)`.
    pub fn parts(self) -> (u128, u64) {
        let l = self.0;
        let lo = u128::from(l[0])
            | u128::from(l[1]) << 26
            | u128::from(l[2]) << 52
            | u128::from(l[3]) << 78
            | u128::from(l[4] & 0xff_ffff) << 104;
        (lo, l[4] >> 24)
    }

    pub fn add(self, o: Fe) -> Fe {
        normalize(core::array::from_fn(|i| self.0[i] + o.0[i]))
    }

    pub fn sub(self, o: Fe) -> Fe {
        normalize(core::array::from_fn(|i| self.0[i] + 2 * P[i] - o.0[i]))
    }

    pub fn mul(self, o: Fe) -> Fe {
        let mut d = [0u64; 9];
        for i in 0..5 {
            for j in 0..5 {
                d[i + j] += self.0[i] * o.0[j];
            }
        }
        // 2^130 = 5 (mod p)
        normalize(core::array::from_fn(|k| {
            d[k] + if k < 4 { 5 * d[k + 5] } else { 0 }
        }))
    }

    /// Inverse by Fermat: self^(p-2), p-2 = 2^130 - 7 (bit 0 and bits 3..130 set).
    pub fn inv(self) -> Fe {
        assert_ne!(self, Fe::ZERO);
        let mut acc = Fe::ONE;
        for bit in (0..130).rev() {
            acc = acc.mul(acc);
            if bit == 0 || bit >= 3 {
                acc = acc.mul(self);
            }
        }
        acc
    }
}

/// One-time Poly1305 key split into clamped `r` and `s`.
#[derive(Clone, Copy)]
pub struct PolyKey {
    pub r: Fe,
    pub s: u128,
}

impl PolyKey {
    pub fn from_bytes(k: &[u8; 32]) -> PolyKey {
        let r = u128::from_le_bytes(k[..16].try_into().unwrap())
            & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
        let s = u128::from_le_bytes(k[16..].try_into().unwrap());
        PolyKey {
            r: Fe::new(r, 0),
            s,
        }
    }

    /// Poly1305 over full 16-byte blocks given as integers (the 2^128 marker is added here).
    pub fn hash_blocks(&self, blocks: &[u128]) -> Fe {
        blocks
            .iter()
            .fold(Fe::ZERO, |h, &b| h.add(Fe::new(b, 1)).mul(self.r))
    }

    pub fn tag(&self, blocks: &[u128]) -> [u8; 16] {
        self.hash_blocks(blocks)
            .parts()
            .0
            .wrapping_add(self.s)
            .to_le_bytes()
    }
}

/// The Poly1305 input of the RFC 8439 AEAD as 16-byte blocks:
/// `aad ‖ pad16 ‖ ct ‖ pad16 ‖ le64(len(aad)) ‖ le64(len(ct))`.
pub fn aead_mac_blocks(aad: &[u8], ct: &[u8]) -> Vec<u128> {
    let mut data = Vec::new();
    for part in [aad, ct] {
        data.extend_from_slice(part);
        data.resize(data.len().div_ceil(16) * 16, 0);
    }
    data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    data.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    data.chunks(16)
        .map(|c| u128::from_le_bytes(c.try_into().unwrap()))
        .collect()
}

#[test]
fn field_arithmetic_self_check() {
    let a = Fe::new(0x0123_4567_89ab_cdef_0fed_cba9_8765_4321, 2);
    let b = Fe::new(u128::MAX, 3); // >= p, gets reduced
    assert_eq!(b.parts(), (4, 0)); // 2^130 - 1 = 4 (mod p)
    assert_eq!(a.mul(a.inv()), Fe::ONE);
    assert_eq!(a.sub(a), Fe::ZERO);
    assert_eq!(a.add(b).sub(b), a);
    assert_eq!(a.mul(b), a.add(a).add(a).add(a));
    assert_eq!(Fe::new(u128::MAX - 4, 3), Fe::ZERO); // p itself
}

/// RFC 8439 §2.5.2 Poly1305 test vector, to make sure the attacker's calculator is right.
#[test]
fn poly1305_rfc8439_vector() {
    let key: [u8; 32] = [
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06,
        0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49,
        0xf5, 0x1b,
    ];
    let msg = b"Cryptographic Forum Research Group";
    let pk = PolyKey::from_bytes(&key);
    // two full blocks, then a 2-byte tail block handled by hand (0x01 marker after the data)
    let full: Vec<u128> = msg[..32]
        .chunks(16)
        .map(|c| u128::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let h = pk.hash_blocks(&full);
    let mut tail = [0u8; 16];
    tail[..2].copy_from_slice(&msg[32..]);
    tail[2] = 1;
    let h = h.add(Fe::new(u128::from_le_bytes(tail), 0)).mul(pk.r);
    let tag = h.parts().0.wrapping_add(pk.s).to_le_bytes();
    assert_eq!(crate::tests::hex(&tag), "a8061dc1305136c6c22b8baf0c0127a9");
}
