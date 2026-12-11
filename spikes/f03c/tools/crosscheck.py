#!/usr/bin/env python3
"""Second, independent computation of the seal_to construction.

Recomputes with the Python standard library only (hashlib, hmac, integers):

  * SHAKE256 seed expansion                 seed -> seed_PQ (64) || seed_T (48)
  * P-384 key generation and ECDH           (own affine arithmetic)
  * C2PRICombiner = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")
  * RFC 9180 KeySchedule (mode_base) with HKDF-SHA-512
  * ChaCha20-Poly1305 (RFC 8439), sealing and comparing
  * the RFC 9180 key schedule, nonces, encryptions and exports of the
    official DHKEM(P-521)/HKDF-SHA512/ChaCha20Poly1305 vector (from its
    shared_secret; P-521 itself is not recomputed)

The one thing Python cannot do here is ML-KEM-1024; `ss_PQ` is taken from the
vector file (computed in Rust by the `ml-kem` crate).

usage: python3 -I tools/crosscheck.py vectors
"""
import hashlib
import hmac
import json
import struct
import sys

# --- P-384 (SP 800-186) ----------------------------------------------------
P = 2**384 - 2**128 - 2**96 + 2**32 - 1
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
G = (0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
     0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F)


def on_curve(pt):
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x - 3 * x + B)) % P == 0


def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def mul(k, pt):
    acc = None
    while k:
        if k & 1:
            acc = add(acc, pt)
        pt = add(pt, pt)
        k >>= 1
    return acc


def enc_point(pt):
    return b"\x04" + pt[0].to_bytes(48, "big") + pt[1].to_bytes(48, "big")


def dec_point(b):
    assert len(b) == 97 and b[0] == 4
    pt = (int.from_bytes(b[1:49], "big"), int.from_bytes(b[49:], "big"))
    assert on_curve(pt)
    return pt


def random_scalar(seed48):
    k = int.from_bytes(seed48, "big")
    assert 0 < k < N, "rejection sampling failed"
    return k


# --- hybrid KEM ------------------------------------------------------------
LABEL = b"MLKEM1024-P384"


def combiner(ss_pq, ss_t, ct_t, ek_t):
    return hashlib.sha3_256(ss_pq + ss_t + ct_t + ek_t + LABEL).digest()


# --- HPKE key schedule (RFC 9180 section 5.1), HKDF-SHA-512 ----------------
def extract(salt, ikm):
    return hmac.new(salt or b"\x00" * 64, ikm, hashlib.sha512).digest()


def expand(prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        out += t
        i += 1
    return out[:length]


def key_schedule_full(kem_id, kdf_id, aead_id, shared_secret, info):
    """RFC 9180 KeySchedule, mode_base. Returns all intermediate values and an
    exporter function `export(exporter_context, L)` (RFC 9180 section 5.3)."""
    suite = b"HPKE" + struct.pack(">HHH", kem_id, kdf_id, aead_id)

    def lex(salt, label, ikm):
        return extract(salt, b"HPKE-v1" + suite + label + ikm)

    def lexp(prk, label, inf, length):
        return expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite + label + inf, length)

    ctx = b"\x00" + lex(b"", b"psk_id_hash", b"") + lex(b"", b"info_hash", info)
    secret = lex(shared_secret, b"secret", b"")
    exporter_secret = lexp(secret, b"exp", ctx, 64)
    return {
        "key_schedule_context": ctx,
        "secret": secret,
        "key": lexp(secret, b"key", ctx, 32),
        "base_nonce": lexp(secret, b"base_nonce", ctx, 12),
        "exporter_secret": exporter_secret,
        "export": lambda exp_ctx, length: lexp(exporter_secret, b"sec", exp_ctx, length),
    }


def key_schedule(kem_id, kdf_id, aead_id, shared_secret, info):
    ks = key_schedule_full(kem_id, kdf_id, aead_id, shared_secret, info)
    return ks["key"], ks["base_nonce"]


# --- ChaCha20-Poly1305 (RFC 8439) ------------------------------------------
M32 = 0xFFFFFFFF


def rotl(v, n):
    return ((v << n) & M32) | (v >> (32 - n))


def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M32; s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32; s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32; s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32; s[b] = rotl(s[b] ^ s[c], 7)


def chacha_block(key, counter, nonce):
    init = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key)) \
        + [counter] + list(struct.unpack("<3I", nonce))
    s = init[:]
    for _ in range(10):
        qr(s, 0, 4, 8, 12); qr(s, 1, 5, 9, 13); qr(s, 2, 6, 10, 14); qr(s, 3, 7, 11, 15)
        qr(s, 0, 5, 10, 15); qr(s, 1, 6, 11, 12); qr(s, 2, 7, 8, 13); qr(s, 3, 4, 9, 14)
    return struct.pack("<16I", *[(a + b) & M32 for a, b in zip(s, init)])


def chacha_xor(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha_block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)


def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc, p = 0, (1 << 130) - 5
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def pad16(b):
    return b"\x00" * (-len(b) % 16)


def aead_seal(key, nonce, aad, pt):
    otk = chacha_block(key, 0, nonce)[:32]
    ct = chacha_xor(key, 1, nonce, pt)
    mac = aad + pad16(aad) + ct + pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct + poly1305(otk, mac)


def rfc8439_selftest():
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for "
          b"the future, sunscreen would be it.")
    out = aead_seal(key, nonce, aad, pt)
    assert out[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691", "RFC 8439 2.8.2 tag"
    assert out[:16].hex() == "d31a8d34648e60db7b86afbc53ef7ec2", "RFC 8439 2.8.2 ct"


# --- checks ----------------------------------------------------------------
def hx(s):
    return bytes.fromhex(s)


def main(vec_dir):
    rfc8439_selftest()
    assert on_curve(G) and mul(N, G) is None

    self_vec = json.load(open(vec_dir + "/f03c-selfcheck.json"))
    upstream = json.load(open(vec_dir + "/concrete-hybrid-kems-test-vectors.json"))["mlkem1024_p384"]

    # 1. official KEM vectors: key expansion, P-384 leg, combiner
    for v, aux in zip(upstream, self_vec["upstream_kem_intermediates"], strict=True):
        full = hashlib.shake_256(hx(v["seed"])).digest(112)
        assert full[:64] == hx(v["decapsulation_key_pq"])
        assert full[64:] == hx(v["decapsulation_key_t"])
        ek, ct, rnd = hx(v["encapsulation_key"]), hx(v["ciphertext"]), hx(v["randomness"])
        dk_t = random_scalar(full[64:])
        ek_t = enc_point(mul(dk_t, G))
        assert ek_t == ek[1568:]
        sk_e = random_scalar(rnd[32:])
        ct_t = enc_point(mul(sk_e, G))
        assert ct_t == ct[1568:]
        ss_t = mul(sk_e, dec_point(ek_t))[0].to_bytes(48, "big")
        assert ss_t == mul(dk_t, dec_point(ct_t))[0].to_bytes(48, "big") == hx(aux["ss_t"])
        assert combiner(hx(aux["ss_pq"]), ss_t, ct_t, ek_t) == hx(v["shared_secret"])
    print(f"official MLKEM1024-P384 vectors: {len(upstream)} ok "
          "(seed expansion, P-384 leg, combiner; ss_PQ taken from Rust)")

    # 2. seal_to self-consistency vectors, end to end
    ids = (self_vec["kem_id"], self_vec["kdf_id"], self_vec["aead_id"])
    assert ids == (0x51, 3, 3)
    for v in self_vec["seal_to"]:
        full = hashlib.shake_256(hx(v["seed"])).digest(112)
        assert full[:64] == hx(v["seed_pq"]) and full[64:] == hx(v["seed_t"])
        ek, ct, rnd = hx(v["encapsulation_key"]), hx(v["kem_ct"]), hx(v["randomness"])
        assert len(ek) == 1665 and len(ct) == 1665
        dk_t = random_scalar(full[64:])
        ek_t = enc_point(mul(dk_t, G))
        assert ek_t == ek[1568:]
        sk_e = random_scalar(rnd[32:])
        ct_t = enc_point(mul(sk_e, G))
        assert ct_t == ct[1568:]
        ss_t = mul(sk_e, dec_point(ek_t))[0].to_bytes(48, "big")
        assert ss_t == hx(v["ss_t"])
        ss = combiner(hx(v["ss_pq"]), ss_t, ct_t, ek_t)
        assert ss == hx(v["shared_secret"])
        key, base_nonce = key_schedule(*ids, ss, hx(v["info"]))
        assert key == hx(v["key"]) and base_nonce == hx(v["base_nonce"])
        sealed = aead_seal(key, base_nonce, b"", hx(v["plaintext"]))
        assert sealed == hx(v["sealed"])
        assert len(sealed) == len(hx(v["plaintext"])) + 16
    print(f"seal_to self-check vectors: {len(self_vec['seal_to'])} ok "
          "(P-384 leg, combiner, HPKE key schedule, ChaCha20-Poly1305)")

    # 3. RFC 9180 A.6.1 vector (DHKEM(P-521), HKDF-SHA512, ChaCha20Poly1305):
    #    the official check of the KDF/AEAD half of our suite. Starts from the
    #    vector's shared_secret; the P-521 DHKEM itself is not recomputed.
    rfc = json.load(open(vec_dir + "/rfc9180-p521-hkdfsha512-chacha20poly1305.json"))
    assert len(rfc) == 1
    v = rfc[0]
    assert (v["mode"], v["kem_id"], v["kdf_id"], v["aead_id"]) == (0, 0x12, 3, 3)
    ks = key_schedule_full(v["kem_id"], v["kdf_id"], v["aead_id"],
                           hx(v["shared_secret"]), hx(v["info"]))
    for field in ("key_schedule_context", "secret", "key", "base_nonce", "exporter_secret"):
        assert ks[field] == hx(v[field]), field
    for seq, e in enumerate(v["encryptions"]):
        nonce = (int.from_bytes(ks["base_nonce"], "big") ^ seq).to_bytes(12, "big")
        assert nonce == hx(e["nonce"])
        assert aead_seal(ks["key"], nonce, hx(e["aad"]), hx(e["pt"])) == hx(e["ct"])
    for x in v["exports"]:
        assert ks["export"](hx(x["exporter_context"]), x["L"]) == hx(x["exported_value"])
    print(f"RFC 9180 P-521/HKDF-SHA512/ChaCha20Poly1305 vector: ok "
          f"(key schedule incl. context, secret, exporter_secret; "
          f"{len(v['encryptions'])} encryptions; {len(v['exports'])} exports)")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "vectors")
