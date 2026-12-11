#!/usr/bin/env python3
"""Independent check of vectors.json: pure-Python XChaCha20-Poly1305 (RFC 8439 +
draft-irtf-cfrg-xchacha) and HKDF-SHA-512 from hashlib/hmac. Shares no code with the Rust crate.

Checks every positive vector (all intermediates, ct, and that open returns the plaintext) and
every negative vector (open must fail, at the stated check: "commit" or "tag").

Usage: python3 tools/verify_vectors.py [vectors.json]
"""
import hashlib, hmac, json, struct, sys

M = 0xFFFFFFFF
def rotl(v, n): return ((v << n) & M) | (v >> (32 - n))

def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M; s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M; s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M; s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M; s[b] = rotl(s[b] ^ s[c], 7)

def rounds(s):
    for _ in range(10):
        qr(s, 0, 4, 8, 12); qr(s, 1, 5, 9, 13); qr(s, 2, 6, 10, 14); qr(s, 3, 7, 11, 15)
        qr(s, 0, 5, 10, 15); qr(s, 1, 6, 11, 12); qr(s, 2, 7, 8, 13); qr(s, 3, 4, 9, 14)

CONST = list(struct.unpack('<4I', b'expand 32-byte k'))

def hchacha20(key, nonce16):
    s = CONST + list(struct.unpack('<8I', key)) + list(struct.unpack('<4I', nonce16))
    rounds(s)
    return struct.pack('<8I', *(s[0:4] + s[12:16]))

def chacha20_block(key, counter, nonce12):
    init = CONST + list(struct.unpack('<8I', key)) + [counter] + list(struct.unpack('<3I', nonce12))
    s = init[:]
    rounds(s)
    return struct.pack('<16I', *((a + b) & M for a, b in zip(s, init)))

def chacha20_xor(key, counter, nonce12, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha20_block(key, counter + i // 64, nonce12)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)

def poly1305(key, msg):
    r = int.from_bytes(key[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:], 'little')
    p, h = (1 << 130) - 5, 0
    for i in range(0, len(msg), 16):
        h = (h + int.from_bytes(msg[i:i + 16] + b'\x01', 'little')) * r % p
    return ((h + s) & ((1 << 128) - 1)).to_bytes(16, 'little')

def pad16(b): return b'\x00' * (-len(b) % 16)

def xchacha20poly1305_seal(key, nonce24, pt, aad):
    sub = hchacha20(key, nonce24[:16])
    n12 = b'\x00' * 4 + nonce24[16:]
    otk = chacha20_block(sub, 0, n12)[:32]
    ct = chacha20_xor(sub, 1, n12, pt)
    mac = aad + pad16(aad) + ct + pad16(ct) + struct.pack('<QQ', len(aad), len(ct))
    return ct + poly1305(otk, mac)

def hkdf_extract(salt, ikm):
    return hmac.new(salt or b'\x00' * 64, ikm, hashlib.sha512).digest()

def hkdf_expand32(prk, info):  # one block suffices for 32 bytes
    return hmac.new(prk, info + b'\x01', hashlib.sha512).digest()[:32]

def seal(key, nonce, aad, pt):
    h_aad = hashlib.sha512(aad).digest()[:32]
    prk = hkdf_extract(b'', key)
    ctx = b'\x00' + nonce + h_aad
    k_enc = hkdf_expand32(prk, b'passreach/v1/aead/enc' + ctx)
    commit = hkdf_expand32(prk, b'passreach/v1/aead/commit' + ctx)
    return h_aad, prk, k_enc, commit, xchacha20poly1305_seal(k_enc, nonce, pt, h_aad + commit)

class Decrypt(Exception):
    def __init__(self, stage): self.stage = stage

def xchacha20poly1305_open(key, nonce24, ct_tag, aad):
    if len(ct_tag) < 16: raise Decrypt('tag')
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    sub = hchacha20(key, nonce24[:16])
    n12 = b'\x00' * 4 + nonce24[16:]
    otk = chacha20_block(sub, 0, n12)[:32]
    mac = aad + pad16(aad) + ct + pad16(ct) + struct.pack('<QQ', len(aad), len(ct))
    if not hmac.compare_digest(poly1305(otk, mac), tag): raise Decrypt('tag')
    return chacha20_xor(sub, 1, n12, ct)

def open_(key, aad, commit, nonce, ct):
    """aead_open of ANALYSIS.md section 9; raises Decrypt(stage) on failure."""
    if len(key) != 32: raise ValueError('key must be 32 bytes')
    if len(commit) != 32 or len(nonce) != 24 or len(ct) < 16 or len(ct) - 16 > 64 << 20:
        raise Decrypt('length')
    h_aad = hashlib.sha512(aad).digest()[:32]
    prk = hkdf_extract(b'', key)
    ctx = b'\x00' + nonce + h_aad
    k_enc = hkdf_expand32(prk, b'passreach/v1/aead/enc' + ctx)
    commit2 = hkdf_expand32(prk, b'passreach/v1/aead/commit' + ctx)
    if not hmac.compare_digest(commit2, commit): raise Decrypt('commit')
    return xchacha20poly1305_open(k_enc, nonce, ct, h_aad + commit2)

def self_test():
    # draft-irtf-cfrg-xchacha-03 A.3.1 (XChaCha20-Poly1305 AEAD example)
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
          b"sunscreen would be it.")
    out = xchacha20poly1305_seal(bytes(range(0x80, 0xa0)), bytes(range(0x40, 0x58)), pt,
                                 bytes.fromhex('50515253c0c1c2c3c4c5c6c7'))
    assert out[:16].hex() == 'bd6d179d3e83d43b9576579493c0e939', out[:16].hex()
    assert out[-16:].hex() == 'c0875924c1c7987947deafd8780acf49', out[-16:].hex()
    # RFC 5869-style check of HKDF-SHA-512 against hashlib's own HMAC is implicit; check extract shape
    assert len(hkdf_extract(b'', b'k')) == 64

def main():
    self_test()
    path = sys.argv[1] if len(sys.argv) > 1 else 'vectors.json'
    doc = json.load(open(path))
    for v in doc['vectors']:
        g = lambda k: bytes.fromhex(v[k])
        h_aad, prk, k_enc, commit, ct = seal(g('key'), g('nonce'), g('aad'), g('plaintext'))
        for name, val in [('h_aad', h_aad), ('prk', prk), ('k_enc', k_enc), ('commit', commit), ('ct', ct)]:
            if val.hex() != v[name]:
                sys.exit(f"MISMATCH in {v['name']!r}: {name}")
        if open_(g('key'), g('aad'), g('commit'), g('nonce'), g('ct')) != g('plaintext'):
            sys.exit(f"OPEN MISMATCH in {v['name']!r}")
        print('ok  ', v['name'])
    negs = doc.get('negative', [])
    for v in negs:
        g = lambda k: bytes.fromhex(v[k])
        if v['expect'] != 'Decrypt':
            sys.exit(f"unknown expectation in {v['name']!r}")
        try:
            open_(g('key'), g('aad'), g('commit'), g('nonce'), g('ct'))
            sys.exit(f"NEGATIVE VECTOR OPENED: {v['name']!r}")
        except Decrypt as e:
            if e.stage != v['rejected_at']:
                sys.exit(f"WRONG STAGE in {v['name']!r}: {e.stage} != {v['rejected_at']}")
        print('ok  ', v['name'], f"(Decrypt at {v['rejected_at']})")
    if len(negs) < 4:
        sys.exit('expected at least 4 negative vectors')
    print(f"{len(doc['vectors'])} positive and {len(negs)} negative vectors verified "
          "by the independent implementation")

if __name__ == '__main__':
    main()
