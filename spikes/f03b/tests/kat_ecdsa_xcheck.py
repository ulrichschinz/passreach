# Independent pure-Python check of the ECDSA half of vectors/passreach-f03b-kat.json:
# M', RFC 6979 section 3.2 nonce with section 3.6 additional data (HMAC-SHA-384),
# r, s, low-S/high-S DER and the P-384 public key. No third-party modules.
# Usage: python3 -I tests/kat_ecdsa_xcheck.py vectors/passreach-f03b-kat.json
import json, hashlib, hmac, sys
v = json.load(open(sys.argv[1]))
p = 2**384 - 2**128 - 2**96 + 2**32 - 1
n = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
a = p - 3
Gx = int("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7", 16)
Gy = int("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", 16)
def add(P, Q):
    if P is None: return Q
    if Q is None: return P
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0: return None
    if P == Q: l = (3*P[0]*P[0] + a) * pow(2*P[1], -1, p) % p
    else: l = (Q[1]-P[1]) * pow(Q[0]-P[0], -1, p) % p
    x = (l*l - P[0] - Q[0]) % p
    return (x, (l*(P[0]-x) - P[1]) % p)
def mul(k, P):
    R = None
    while k:
        if k & 1: R = add(R, P)
        P = add(P, P); k >>= 1
    return R
H = lambda k, m: hmac.new(k, m, hashlib.sha384).digest()
d = int(v["p384_seed"], 16); xb = d.to_bytes(48, "big")
mp = bytes.fromhex(v["m_prime"])
# M' from scratch
M = v["label"].encode() + b"\0" + bytes.fromhex(v["msg"])
ctx = v["ctx"].encode()
mp2 = b"CompositeAlgorithmSignatures2025" + b"COMPSIG-MLDSA87-ECDSA-P384-SHA512" + bytes([len(ctx)]) + ctx + hashlib.sha512(M).digest()
assert mp == mp2, "M'"
h1 = hashlib.sha384(mp).digest(); e = int.from_bytes(h1, "big")
hb = (e % n).to_bytes(48, "big")
extra = bytes.fromhex(v["rnd"])[32:80]
V = b"\1"*48; K = b"\0"*48
K = H(K, V + b"\0" + xb + hb + extra); V = H(K, V)
K = H(K, V + b"\1" + xb + hb + extra); V = H(K, V)
while True:
    V = H(K, V); k = int.from_bytes(V, "big")
    if 1 <= k < n: break
    K = H(K, V + b"\0"); V = H(K, V)
assert k.to_bytes(48, "big").hex() == v["ecdsa_k"], "k"
r = mul(k, (Gx, Gy))[0] % n
s = pow(k, -1, n) * (e + r*d) % n
s_low = min(s, n - s)
Q = mul(d, (Gx, Gy))
pk = bytes.fromhex(v["public_key"])
assert pk[2592:] == b"\4" + Q[0].to_bytes(48,"big") + Q[1].to_bytes(48,"big"), "pk"
def der(r, s):
    def i(x):
        b = x.to_bytes((x.bit_length()+7)//8, "big")
        if b[0] & 0x80: b = b"\0" + b
        return b"\2" + bytes([len(b)]) + b
    body = i(r) + i(s); return b"\x30" + bytes([len(body)]) + body
t = {x["name"]: bytes.fromhex(x["sig"]) for x in v["tests"]}
assert t["valid"][4627:] == der(r, s_low), "low-S DER"
assert t["high-s"][4627:] == der(r, n - s_low), "high-S DER"
assert t["high-s"][:4627] == t["valid"][:4627]
print("independent Python check OK: M', k, r, s, low-S/high-S DER, ECDSA public key; s was", "high" if s > n//2 else "low", "before normalisation")
