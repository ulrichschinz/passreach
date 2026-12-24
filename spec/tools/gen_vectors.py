#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Generate the draft test vectors in spec/vectors/ (work package F-02).

Deterministic: running it twice produces identical files. Signature,
ciphertext, key and MAC bytes are PLACEHOLDERS of the correct length (no
cryptography exists yet); hashes that only depend on encodings (record hashes,
state roots, chain links) are real SHA-512/256-bit-truncated values.

The encoder below is intentionally separate from tools/strict_cbor.py (the
decoder used by validate.py).

Usage: python3 spec/tools/gen_vectors.py
"""
import copy
import hashlib
import hmac
import json
import os
import shutil
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(HERE), "vectors")


# --------------------------------------------------------------- encoder ----
class Raw:
    """Bytes inserted verbatim (used to build malformed encodings)."""

    def __init__(self, data):
        self.data = bytes(data)


class T24:
    """Tag 24 around the encoding of `value`."""

    def __init__(self, value):
        self.value = value


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    if n < 1 << 8:
        return bytes([major << 5 | 24, n])
    if n < 1 << 16:
        return bytes([major << 5 | 25]) + struct.pack(">H", n)
    if n < 1 << 32:
        return bytes([major << 5 | 26]) + struct.pack(">I", n)
    return bytes([major << 5 | 27]) + struct.pack(">Q", n)


def enc(v):
    if isinstance(v, Raw):
        return v.data
    if isinstance(v, T24):
        inner = enc(v.value)
        return b"\xd8\x18" + head(2, len(inner)) + inner
    if v is None:
        return b"\xf6"
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        pairs = sorted((enc(k), enc(x)) for k, x in v.items())
        return head(5, len(pairs)) + b"".join(k + x for k, x in pairs)
    raise TypeError(type(v))


def H(data):
    return hashlib.sha512(data).digest()[:32]


PLACEHOLDERS = {}

# "provisional" in a vector file names why its structure is not part of the G0 freeze (SCR-12,
# protocol.md 15). Signatures, seal_to and the AEAD layout are settled, so placeholder bytes alone
# ("crypto": "placeholder") no longer make a structure provisional.
RESERVED = "reserved, not part of the G0 freeze (SCR-12): "


def P(cat, label, n):
    """Placeholder for bytes that real cryptography will produce later."""
    data = hashlib.shake_256(("placeholder/" + cat + "/" + label).encode()).digest(n)
    PLACEHOLDERS[data] = cat
    return data


def R(label, n=16):
    """Deterministic stand-in for a random identifier or an opaque hash."""
    return hashlib.shake_256(("example/" + label).encode()).digest(n)


def placeholder_cats(v):
    if isinstance(v, T24):
        return placeholder_cats(v.value)
    if isinstance(v, bytes):
        return {PLACEHOLDERS[v]} if v in PLACEHOLDERS else set()
    if isinstance(v, list):
        return set().union(*[placeholder_cats(x) for x in v]) if v else set()
    if isinstance(v, dict):
        return set().union(*[placeholder_cats(x) for x in v.values()]) if v else set()
    return set()


# ------------------------------------------------------------- mutation -----
def _walk(v, path):
    for p in path:
        v = v.value if p == "~" else v[p]
    return v


def put(v, path, x):
    v = copy.deepcopy(v)
    parent = _walk(v, path[:-1])
    if path[-1] == "~":
        parent.value = x
    else:
        parent[path[-1]] = x
    return v


def drop(v, path):
    v = copy.deepcopy(v)
    del _walk(v, path[:-1])[path[-1]]
    return v


def app(v, path, x):
    v = copy.deepcopy(v)
    _walk(v, path).append(x)
    return v


def wrong_type(x):
    """A value of a different CBOR major type than x."""
    if isinstance(x, (bytes, str, list, dict, T24)) or x is None or isinstance(x, bool):
        return 7
    return b"\x00"


FLOAT_1 = Raw(b"\xf9\x3c\x00")          # half-precision 1.0
UNDEFINED = Raw(b"\xf7")
TAG_1 = Raw(b"\xc1\x00")                # tag 1 (epoch time) around 0


def enc_mutations(v):
    """Encoding-level violations: (id, reason, bytes)."""
    good = enc(v)
    out = [("trailing-byte", "one extra byte (0x00) after the top-level item", good + b"\x00")]
    if isinstance(v, (list, dict)) and len(v) < 24:
        major = 4 if isinstance(v, list) else 5
        out.append(("non-shortest-length",
                    "top-level length uses a one-byte argument although it is below 24 (not shortest form)",
                    bytes([major << 5 | 24, len(v)]) + good[1:]))
        out.append(("indefinite-length", "top-level container uses indefinite length",
                    bytes([major << 5 | 31]) + good[1:] + b"\xff"))
    if isinstance(v, list) and v:
        # replace the last element (arity unchanged), so that only the encoding rule is violated
        out.append(("float-element", "the last element is replaced by a floating-point number (floats are forbidden)",
                    enc(v[:-1] + [FLOAT_1])))
        out.append(("foreign-tag", "the last element is replaced by tag 1 (only tag 24 is allowed)",
                    enc(v[:-1] + [TAG_1])))
        out.append(("undefined-element", "the last element is replaced by the simple value 'undefined'",
                    enc(v[:-1] + [UNDEFINED])))
    if isinstance(v, dict):
        pairs = sorted((enc(k), enc(x)) for k, x in v.items())
        if len(pairs) >= 2:
            rev = list(reversed(pairs))
            out.append(("map-keys-descending", "map keys are not in ascending bytewise order",
                        head(5, len(rev)) + b"".join(k + x for k, x in rev)))
        if pairs:
            dup = pairs + [pairs[-1]]
            out.append(("duplicate-map-key", "the last map key occurs twice",
                        head(5, len(dup)) + b"".join(k + x for k, x in dup)))
            out.append(("text-map-key", "a map key is a text string (keys are integers or 16-byte ids)",
                        head(5, len(pairs) + 1) + b"".join(k + x for k, x in pairs) + enc("x") + enc(0)))
            k0, x0 = pairs[0]
            if len(k0) == 1 and k0[0] < 24:
                out.append(("non-shortest-map-key",
                            "first map key is encoded with a one-byte argument (not shortest form)",
                            head(5, len(pairs)) + b"\x18" + k0 + x0 + b"".join(k + x for k, x in pairs[1:])))
        if v:
            out.append(("float-value", "the value of the highest key is replaced by a floating-point number",
                        enc({**v, max(v): FLOAT_1})))
    return out


# ------------------------------------------------------------ registry ------
STRUCTS = []


def add(name, group, valid, invalid, provisional=None, rules=(), auto=None, n_enc=2, open_schema=False):
    """valid: [(id, description, value)], invalid: [(id, reason, fails, value-or-bytes)]."""
    base = valid[0][2]
    inv = list(invalid)
    # automatic schema-level negatives
    if auto is None:
        if isinstance(base, list):
            headed = len(base) >= 2 and base[0] == 0 and isinstance(base[1], str)
            auto = ("suite", "type", "extra", "short") if headed else ("extra", "short", "type0")
        elif isinstance(base, dict):
            auto = ("drop", "type") if open_schema else ("unknown", "drop", "type")
            if not base:
                auto = ("unknown",)
    for a in auto:
        if a == "suite":
            inv.append(("wrong-suite", "suite_id is 1; only the draft suite 0 is valid before release 1.0",
                        "cddl", put(base, [0], 1)))
        elif a == "type":
            if isinstance(base, list):
                inv.append(("wrong-struct-type", "struct_type names a different structure", "cddl",
                            put(base, [1], base[1] + "-x")))
            else:
                k = min(base)
                inv.append(("wrong-value-type", "value of key %d has the wrong CBOR type" % k, "cddl",
                            put(base, [k], wrong_type(base[k]))))
        elif a == "extra":
            inv.append(("extra-element", "one element too many (closed schema)", "cddl", base + [0]))
        elif a == "short":
            inv.append(("missing-last-element", "the last element is missing", "cddl", base[:-1]))
        elif a == "type0":
            inv.append(("wrong-first-element-type", "first element has the wrong CBOR type", "cddl",
                        put(base, [0], wrong_type(base[0]))))
        elif a == "unknown":
            inv.append(("unknown-key", "unknown key 250 (closed schema: unknown keys are rejected)", "cddl",
                        {**base, 250: 0}))
        elif a == "drop":
            k = min(base)
            inv.append(("missing-key", "required key %d is missing" % k, "cddl", drop(base, [k])))
    # automatic encoding-level negatives, rotated so that every rule is exercised somewhere
    muts = [m for m in enc_mutations(base) if m]
    start = int.from_bytes(hashlib.sha256(name.encode()).digest()[:4], "big")
    for i in range(min(n_enc, len(muts))):
        mid, reason, data = muts[(start + i) % len(muts)]
        inv.append((mid, reason, "encoding", data))
    STRUCTS.append(dict(name=name, group=group, valid=valid, invalid=inv, provisional=provisional,
                        rules=list(rules), open_schema=open_schema))


# Rule vectors whose defect cannot avoid breaking a further rule (ADR 0128 item 4 as amended by
# SCR-08 critique round 1). validate.py runs every rule check and requires that the rules a vector
# breaks besides its rule_id are exactly these.
ALSO_BREAKS = {
    # swapping the two entries necessarily also breaks their adjacency (seq, prev_hash)
    ("RekeyRequest", "entries-swapped"): ["rekey-atomic"],
    # an unpadded body changes the record's hash, so it matches no op of the signed commit
    ("CommitsResponse", "record-unpadded"): ["commits-records-match"],
    # the identity_rotate that must follow is by the same signer, which the begin just excluded;
    # a history-only vector cannot end in the unpaired begin (that is the page rule)
    ("ChainListResponse", "signer-not-remaining"): ["chain-signer-valid"],
}


def emit():
    if os.path.isdir(OUT):
        for entry in os.listdir(OUT):
            p = os.path.join(OUT, entry)
            if os.path.isdir(p):
                shutil.rmtree(p)
    manifest = []
    for s in STRUCTS:
        vectors = []
        seen = set()
        cats = set()
        for vid, desc, value in s["valid"]:
            assert vid not in seen, (s["name"], vid)
            seen.add(vid)
            cats |= placeholder_cats(value)
            vectors.append({"id": vid, "valid": True, "description": desc, "cbor": enc(value).hex()})
        for vid, reason, fails, value in s["invalid"]:
            assert vid not in seen, (s["name"], vid)
            seen.add(vid)
            data = value if isinstance(value, bytes) else enc(value)
            vec = {"id": vid, "valid": False, "fails": fails.split(":")[0], "reason": reason, "cbor": data.hex()}
            if ":" in fails:
                vec["rule_id"] = fails.split(":", 1)[1]
            # every rule vector names its rule (ADR 0528 item 3, SCR-08)
            assert vec["fails"] != "rule" or "rule_id" in vec, (s["name"], vid)
            if (s["name"], vid) in ALSO_BREAKS:
                vec["also_breaks"] = ALSO_BREAKS[(s["name"], vid)]
            vectors.append(vec)
        doc = {
            "structure": s["name"],
            "format": "cbor",
            "schema": "open" if s["open_schema"] else "closed",
            "crypto": "placeholder" if cats else "none",
            "provisional": [s["provisional"]] if s["provisional"] else [],
            "rules": s["rules"],
            "vectors": vectors,
        }
        d = os.path.join(OUT, s["group"])
        os.makedirs(d, exist_ok=True)
        rel = "%s/%s.json" % (s["group"], s["name"])
        with open(os.path.join(OUT, rel), "w") as f:
            json.dump(doc, f, indent=1)
            f.write("\n")
        manifest.append({"structure": s["name"], "file": rel, "format": "cbor"})
    return manifest


def add_text(name, group, fmt, valid, invalid, provisional=None):
    TEXTS.append(dict(name=name, group=group, fmt=fmt, valid=valid, invalid=invalid, provisional=provisional))


TEXTS = []


def emit_text(manifest):
    for s in TEXTS:
        field = "hex" if s["fmt"] == "padded-plaintext" else "text"
        vectors = [{"id": v[0], "valid": True, "description": v[1], field: v[2], **(v[3] if len(v) > 3 else {})}
                   for v in s["valid"]]
        vectors += [{"id": i, "valid": False, "fails": "format", "reason": r, field: t} for i, r, t in s["invalid"]]
        doc = {"structure": s["name"], "format": s["fmt"], "crypto": "none",
               "provisional": [s["provisional"]] if s["provisional"] else [], "vectors": vectors}
        d = os.path.join(OUT, s["group"])
        os.makedirs(d, exist_ok=True)
        rel = "%s/%s.json" % (s["group"], s["name"])
        with open(os.path.join(OUT, rel), "w") as f:
            json.dump(doc, f, indent=1)
            f.write("\n")
        manifest.append({"structure": s["name"], "file": rel, "format": s["fmt"]})


# ====================================================================== data
T0 = 1796947200
ZERO32 = bytes(32)
AID = R("account")
DID, DID2, DID3 = R("device-1"), R("device-2"), R("device-3")
VID, AVID = R("vault-personal"), R("vault-account")
ITEMS = sorted(R("item-%d" % i) for i in range(6))
BLOB = R("blob")


def sig(label):
    return P("sig", "sig/" + label, 4729)   # 4627 + 102-byte DER ECDSA part


def sigpub(label):
    return P("sig", "sigpub/" + label, 2689)


def kempub(label):
    return P("kem", "kempub/" + label, 1665)


def kemct(label):
    return P("kem", "kemct/" + label, 1665)


def aead(label, n):
    return [P("aead", "commit/" + label, 32), P("aead", "nonce/" + label, 24), P("aead", "ct/" + label, n)]


def key(label):
    return P("key", label, 32)


def hkdf32(ikm, info):
    """HKDF-SHA-512 with an empty salt, 32 bytes (protocol.md 1.2)."""
    prk = hmac.new(bytes(64), ikm, hashlib.sha512).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:32]


def vault_root(urk, epoch, account=None):
    """VR[epoch] (protocol.md 4.3, SCR-22)."""
    return hkdf32(urk, b"passreach/v1/vault-root" + (account or AID) + struct.pack(">I", epoch))


def vault_key(root, vault):
    """VK[vault, epoch] of an account or personal vault (protocol.md 6.6, SCR-22)."""
    return hkdf32(root, b"passreach/v1/vault-key" + vault)


def root_input(root, epoch, account=None):
    return [0, "vault-root", account or AID, epoch, root]


def root_hash(root, epoch, account=None):
    """VC[epoch], the commitment in genesis and identity_rotate (protocol.md 4.3, SCR-22)."""
    return H(b"passreach/v1/vault-commitment\x00" + enc(root_input(root, epoch, account)))


def sealed_to(label, n=120):
    return [kemct(label), P("kem", "sealed/" + label, n)]


# ---------------------------------------------------------------- common ----
add("AeadSealed", "common", [("basic", "sealed 32-byte key (ct = 32 + 16 bytes)", aead("x", 48))], [
    ("short-commit", "commitment tag is 31 bytes", "cddl", put(aead("x", 48), [0], P("aead", "c31", 31))),
    ("short-nonce", "nonce is 23 bytes (XChaCha20 needs 24)", "cddl", put(aead("x", 48), [1], P("aead", "n23", 23))),
    ("ct-without-tag", "ciphertext is shorter than the 16-byte Poly1305 tag", "cddl",
     put(aead("x", 48), [2], P("aead", "c15", 15))),
])
add("SealedTo", "common", [("basic", "KEM ciphertext plus sealed bytes", sealed_to("x"))], [
    ("short-kem-ct", "KEM ciphertext has the wrong length", "cddl", put(sealed_to("x"), [0], P("kem", "s", 1664))),
    ("empty-sealed", "sealed part is empty", "cddl", put(sealed_to("x"), [1], b"")),
])
SEAL_INFO = [0, "seal-info", "passreach/v1/seal/rekey", H(kempub("dk-2")), AID, 1]
add("SealInfo", "common", [("rekey", "info for a rotation grant to a device key", SEAL_INFO)], [
    ("short-key-id", "recipient key is named by the 16-byte key_id instead of the full 32-byte H(pub)", "cddl",
     put(SEAL_INFO, [3], H(kempub("dk-2"))[:16])),
    ("unknown-label", "label is a signature label, not a seal_to label", "cddl", put(SEAL_INFO, [2], "passreach/v1/commit")),
    ("epoch-too-large", "epoch does not fit u32", "cddl", put(SEAL_INFO, [5], 1 << 32)),
])
VH = [3, R("commit-hash", 32)]
add("VaultHead", "common", [("basic", "counter 3", VH), ("genesis", "counter 0", [0, R("c0", 32)])], [
    ("negative-counter", "counter is negative", "cddl", [-1, VH[1]]),
    ("short-hash", "commit hash is 31 bytes", "cddl", [3, VH[1][:31]]),
])
CH = [4, R("entry-hash", 32)]
add("ChainHead", "common", [("basic", "seq 4", CH)], [
    ("seq-over-limit", "seq 10000 exceeds the chain limit of 10 000 entries", "cddl", [10000, CH[1]]),
    ("long-hash", "entry hash is 33 bytes", "cddl", [4, CH[1] + b"\x00"]),
])

# --------------------------------------------------------------- account ----
KDF = ["argon2id-v13", 131072, 3, 1]
add("KdfParams", "account", [("default", "m = 128 MiB, t = 3, p = 1", KDF),
                             ("floor", "m = 64 MiB (client floor)", ["argon2id-v13", 65536, 3, 1])], [
    ("memory-below-floor", "m = 32 MiB is below the 64 MiB floor (KDF downgrade)", "cddl", put(KDF, [1], 32768)),
    ("time-below-floor", "t = 2 is below the floor of 3", "cddl", put(KDF, [2], 2)),
    ("parallelism", "p = 4; only p = 1 is allowed", "cddl", put(KDF, [3], 4)),
    ("other-kdf", "PBKDF2 is not an allowed KDF", "cddl", put(KDF, [0], "pbkdf2-sha256")),
], auto=("extra", "short"))
PW_HEADER = [0, "pw-envelope", AID, KDF, R("salt", 32), T0, 1]
PW_ENV = PW_HEADER + [aead("pw", 48)]
add("PwEnvelopeHeader", "account", [("basic", "AAD of the password envelope", PW_HEADER)], [
    ("weak-kdf", "KDF memory below the floor", "cddl", put(PW_HEADER, [3, 1], 1024)),
    ("version-zero", "envelope_version starts at 1", "cddl", put(PW_HEADER, [6], 0)),
])
add("PwEnvelope", "account", [("basic", "URK sealed under K_unlock", PW_ENV)], [
    ("weak-kdf", "KDF memory below the floor (downgrade attempt)", "cddl", put(PW_ENV, [3, 1], 1024)),
    ("short-salt", "salt is 16 bytes instead of 32", "cddl", put(PW_ENV, [4], R("salt", 16))),
    ("ct-size", "ciphertext is not 48 bytes (32-byte URK + tag)", "cddl", put(PW_ENV, [7, 2], P("aead", "pw49", 49))),
])
KEY_HEADER = [0, "key-envelope", AID, 0]
KEY_ENV = KEY_HEADER + [aead("ke", 183)]
VR0, VR1 = vault_root(key("urk"), 0), vault_root(key("urk-new"), 1)
IDENTITY_KEYS = [0, "identity-keys", P("key", "ik-sig-priv", 80), P("key", "ik-kem-priv", 32), key("ask"), []]
IDENTITY_KEYS1 = IDENTITY_KEYS[:5] + [[VR0]]
assert [len(enc(IDENTITY_KEYS[:5] + [[VR0] * n])) for n in (0, 1, 23, 24, 255, 256, 4999)] == [
    167, 201, 949, 984, 8838, 8873, 170135]
VAULT_ROOT_INPUT = root_input(VR0, 0)
add("VaultRootInput", "account", [("epoch-0", "input of the commitment to the root of epoch 0 (SCR-22)", VAULT_ROOT_INPUT),
                                  ("epoch-1", "input of the commitment to the root of epoch 1", root_input(VR1, 1))], [
    ("short-root", "the root is 16 bytes", "cddl", put(VAULT_ROOT_INPUT, [4], VR0[:16])),
    ("no-account", "account_id is null: a root would count in every account", "cddl", put(VAULT_ROOT_INPUT, [2], None)),
    ("epoch-too-large", "epoch does not fit u32", "cddl", put(VAULT_ROOT_INPUT, [3], 1 << 32)),
])
add("KeyEnvelopeHeader", "account", [("basic", "AAD of the key envelope", KEY_HEADER)], [
    ("epoch-too-large", "epoch does not fit u32", "cddl", put(KEY_HEADER, [3], 1 << 32)),
])
add("KeyEnvelope", "account", [("basic", "identity keys sealed under HKDF(URK, identity)", KEY_ENV),
                               ("ten-rotations", "epoch 10: the roots of epochs 0 to 9 inside (SCR-22)",
                                [0, "key-envelope", AID, 10, aead("ke10", 523)])], [
    ("ct-size", "ciphertext length does not match IdentityKeys", "cddl", put(KEY_ENV, [4, 2], P("aead", "ke", 100))),
    ("no-vault-roots", "ciphertext has the length of the IdentityKeys before SCR-22 (182 bytes, no vault_roots)", "cddl",
     put(KEY_ENV, [4, 2], P("aead", "ke182", 182))),
    ("ct-over-largest", "ciphertext is one byte longer than that of 4999 vault roots", "cddl",
     put(KEY_ENV, [4, 2], P("aead", "ke-large", 170152))),
    ("short-account-id", "account_id is 8 bytes", "cddl", put(KEY_ENV, [2], AID[:8])),
])
add("IdentityKeys", "account", [("basic", "seeds of IK_sig and IK_kem, epoch 0: no older vault root", IDENTITY_KEYS),
                                ("one-root", "epoch 1: the vault root of epoch 0 (SCR-22)", IDENTITY_KEYS1),
                                ("lost-root", "epoch 2: the sealing device did not have the root of epoch 0 and wrote "
                                 "32 zero bytes", IDENTITY_KEYS[:5] + [[ZERO32, VR1]])], [
    ("short-sig-seed", "IK_sig seed has the wrong length", "cddl", put(IDENTITY_KEYS, [2], P("key", "s", 32))),
    ("split-kem-seeds", "IK_kem private key is 112 bytes (separate ML-KEM and P-384 seeds) instead of one 32-byte seed",
     "cddl", put(IDENTITY_KEYS, [3], P("key", "k112", 112))),
    ("swapped", "KEM seed and signature seed are swapped", "cddl",
     [0, "identity-keys", IDENTITY_KEYS[3], IDENTITY_KEYS[2], IDENTITY_KEYS[4], []]),
    ("no-ask", "ASK is missing (a rotation grant could not be checked against it)", "cddl",
     IDENTITY_KEYS[:4] + IDENTITY_KEYS[5:]),
    ("short-root", "a vault root is 16 bytes", "cddl", put(IDENTITY_KEYS1, [5, 0], VR0[:16])),
    ("too-many-roots", "5000 vault roots: a chain has room for 4999 rotations", "cddl",
     put(IDENTITY_KEYS, [5], [VR0] * 5000)),
])
REC_HEADER_ENV = [0, "recovery-envelope", AID, T0]
REC_ENV = REC_HEADER_ENV + [aead("rec", 48)]
add("RecoveryEnvelopeHeader", "account", [("basic", "AAD of the recovery envelope", REC_HEADER_ENV)], [
    ("negative-time", "created_at is negative", "cddl", put(REC_HEADER_ENV, [3], -1)),
])
add("RecoveryEnvelope", "account", [("basic", "URK sealed under the recovery code", REC_ENV)], [
    ("ct-size", "ciphertext is not 48 bytes", "cddl", put(REC_ENV, [4, 2], P("aead", "r", 47))),
])
REKEY_GRANT = [0, "rekey-grant", AID, 1, key("urk-new"), key("ask-new")]
add("RekeyGrant", "account", [("basic", "new URK and ASK for a remaining device", REKEY_GRANT)], [
    ("short-urk", "URK is 16 bytes", "cddl", put(REKEY_GRANT, [4], key("urk-new")[:16])),
    ("null-ask", "ASK must always be present (new or unchanged)", "cddl", put(REKEY_GRANT, [5], None)),
])


def cert(i, name="Laptop", platform="cli"):
    return {1: R("device-%d" % i), 2: sigpub("dk%d" % i), 3: kempub("dk%d" % i), 4: name, 5: platform}


CERT = cert(1)
add("DeviceCert", "account", [("basic", "device certificate", CERT)], [
    ("short-sig-pub", "DK_sig_pub has the wrong length", "cddl", put(CERT, [2], P("sig", "x", 2688))),
    ("empty-name", "device name is empty", "cddl", put(CERT, [4], "")),
    ("name-too-long", "device name is longer than 64 bytes", "cddl", put(CERT, [4], "x" * 65)),
    ("name-newline", "device name contains a line feed: it could forge a second line in a device list",
     "rule:device-name-text", put(CERT, [4], "x\n00000000  Phone")),
], rules=["device-name-text"])
GENESIS_PAYLOAD = {1: sigpub("ik"), 2: kempub("ik"), 3: CERT, 4: H(enc(PW_ENV)), 5: H(enc(KEY_ENV)), 6: AVID,
                   7: VID, 8: root_hash(VR0, 0)}
add("GenesisPayload", "account", [("basic", "identity keys, first device, envelope hashes, both vault ids, commitment to "
                                   "the first vault root", GENESIS_PAYLOAD)], [
    ("before-scr-22", "keys 1 to 6 only: an account of a test version before SCR-22", "cddl",
     {k: v for k, v in GENESIS_PAYLOAD.items() if k <= 6}),
    ("short-root-hash", "vault_root_hash is 31 bytes", "cddl", put(GENESIS_PAYLOAD, [8], bytes(31))),
    ("one-vault-twice", "account vault and personal vault have the same id", "rule:genesis-vault-ids",
     put(GENESIS_PAYLOAD, [7], AVID)),
    ("no-first-device", "first device certificate is missing", "cddl", drop(GENESIS_PAYLOAD, [3])),
    ("short-envelope-hash", "pw_envelope_hash is 31 bytes", "cddl", put(GENESIS_PAYLOAD, [4], bytes(31))),
    ("device-name-escape", "the first device's name contains ESC (U+001B)", "rule:device-name-text",
     put(GENESIS_PAYLOAD, [3, 4], "Laptop\x1b[2K")),
], rules=["device-name-text", "genesis-vault-ids"])
REVOKE_PAYLOAD = {1: DID2, 2: {VID: [3, R("commit-hash", 32)], AVID: [1, R("commit-hash-a", 32)]}}
add("DeviceRevokePayload", "account", [("basic", "revoked device and pinned heads of both vaults", REVOKE_PAYLOAD),
                                       ("no-vaults", "empty head map", {1: DID2, 2: {}})], [
    ("no-heads", "vault_heads is missing (commits of the revoked device could not be bounded)", "cddl",
     drop(REVOKE_PAYLOAD, [2])),
    ("head-without-hash", "a head carries only the counter", "cddl", put(REVOKE_PAYLOAD, [2, VID], [3])),
    ("short-vault-id", "a vault id key is 15 bytes", "encoding", put(REVOKE_PAYLOAD, [2], {VID[:15]: [3, bytes(32)]})),
    ("too-many-heads", "1025 vault heads (an account has at most 1024 vaults)", "rule:id-map-limit",
     {1: DID2, 2: {R("v-%d" % i): [0, bytes(32)] for i in range(1025)}}),
    ("vault-ids-unsorted", "vault id keys are not sorted bytewise", "encoding",
     enc({1: DID2, 2: Raw(b"\xa2" + b"".join(enc(k) + enc(v) for k, v in sorted(REVOKE_PAYLOAD[2].items(), reverse=True)))})),
])
RENAME_PAYLOAD = {1: DID, 2: "Office laptop"}
add("DeviceRenamePayload", "account", [
    ("basic", "the renamed device and its new name (SCR-10)", RENAME_PAYLOAD),
    ("longest-name", "64 bytes of UTF-8 in 32 characters: the bound counts bytes", {1: DID, 2: "\u00e4" * 32}),
    ("name-other-scripts", "Hebrew letters, a no-break space and an emoji joined with U+200D are allowed: only the "
     "characters of rule device-name-text are refused", {1: DID, 2: "\u05d1\u05d9\u05ea\u00a0\U0001f468\u200d\U0001f4bb"}),
], [
    ("empty-name", "device name is empty", "cddl", put(RENAME_PAYLOAD, [2], "")),
    ("name-too-long", "device name is longer than 64 bytes", "cddl", put(RENAME_PAYLOAD, [2], "x" * 65)),
    ("name-too-many-bytes", "33 two-byte characters: 66 bytes", "cddl", put(RENAME_PAYLOAD, [2], "\u00e4" * 33)),
    ("no-name", "name is missing", "cddl", drop(RENAME_PAYLOAD, [2])),
    ("name-bytes", "name is a byte string", "cddl", put(RENAME_PAYLOAD, [2], b"Office laptop")),
] + [
    ("name-" + vid, "device name contains %s (U+%04X)" % (what, ord(ch)), "rule:device-name-text",
     put(RENAME_PAYLOAD, [2], "Work" + ch + "laptop"))
    for vid, what, ch in (
        ("nul", "NUL", "\x00"), ("newline", "a line feed", "\n"), ("escape", "ESC", "\x1b"),
        ("unit-separator", "the last C0 control", "\x1f"), ("delete", "DEL", "\x7f"),
        ("c1-csi", "the C1 control CSI", "\x9b"), ("last-c1", "the last C1 control", "\x9f"),
        ("arabic-letter-mark", "the Arabic letter mark", "\u061c"),
        ("left-to-right-mark", "the left-to-right mark", "\u200e"),
        ("right-to-left-mark", "the right-to-left mark", "\u200f"),
        ("line-separator", "the line separator", "\u2028"),
        ("paragraph-separator", "the paragraph separator", "\u2029"),
        ("bidi-embedding", "the left-to-right embedding", "\u202a"),
        ("bidi-override", "the right-to-left override", "\u202e"),
        ("bidi-isolate", "the left-to-right isolate", "\u2066"),
        ("bidi-pop-isolate", "the pop directional isolate", "\u2069"))
], rules=["device-name-text"])
PWH_PAYLOAD = {1: H(enc(PW_ENV))}
add("PwEnvelopeHashPayload", "account", [("basic", "hash of the whole password envelope", PWH_PAYLOAD)], [
    ("long-hash", "hash is 64 bytes (untruncated SHA-512)", "cddl", {1: hashlib.sha512(enc(PW_ENV)).digest()}),
])
SEC_PAYLOAD = {1: 0, 2: 0}
add("SecurityStatePayload", "account", [("basic", "min_suite 0, no flags", SEC_PAYLOAD)], [
    ("min-suite-range", "min_suite 256 is out of range", "cddl", {1: 256, 2: 0}),
    ("negative-flags", "flags is negative", "cddl", {1: 0, 2: -1}),
])
KEY_ENV1 = [0, "key-envelope", AID, 1, aead("ke1", 217)]
ROT_PAYLOAD = {1: sigpub("ik2"), 2: kempub("ik2"), 3: H(enc(PW_ENV)), 4: H(enc(KEY_ENV1)), 5: 1,
               6: root_hash(VR1, 1)}
add("IdentityRotatePayload", "account", [("basic", "new identity keys, envelope hashes and vault root commitment, epoch 1",
                                           ROT_PAYLOAD)], [
    ("no-root-hash", "vault_root_hash is missing", "cddl", drop(ROT_PAYLOAD, [6])),
    ("no-key-envelope-hash", "key_envelope_hash is missing", "cddl", drop(ROT_PAYLOAD, [4])),
    ("short-kem-pub", "IK_kem_pub has the wrong length", "cddl", put(ROT_PAYLOAD, [2], P("kem", "x", 97))),
])
RECSET_PAYLOAD = {1: H(enc(REC_ENV))}
add("RecoverySetPayload", "account", [("basic", "hash of the recovery envelope", RECSET_PAYLOAD)], [
    ("short-hash", "hash is 16 bytes", "cddl", {1: bytes(16)}),
])
HEADS = {VID: [3, R("commit-hash", 32)], AVID: [1, R("commit-hash-a", 32)]}
ROTB_PAYLOAD = {1: 1, 2: sorted([DID, DID3]), 3: HEADS}
add("RotationBeginPayload", "account", [("basic", "epoch 1, two remaining devices", ROTB_PAYLOAD)], [
    ("no-devices", "list of remaining devices is empty", "cddl", {1: 1, 2: [], 3: HEADS}),
    ("devices-unsorted", "remaining devices are not sorted", "rule:rotation-devices-sorted-unique",
     {1: 1, 2: sorted([DID, DID3], reverse=True), 3: HEADS}),
    ("device-twice", "a device is listed twice", "rule:rotation-devices-sorted-unique", {1: 1, 2: [DID, DID], 3: HEADS}),
    ("no-vault-heads", "vault_heads are missing (commits of excluded devices could not be bounded)", "cddl",
     {1: 1, 2: [DID]}),
], rules=["rotation-devices-sorted-unique"])
ROTE_PAYLOAD = {1: 1}
add("RotationEndPayload", "account", [("basic", "epoch 1 complete", ROTE_PAYLOAD)], [
    ("epoch-too-large", "epoch does not fit u32", "cddl", {1: 1 << 32}),
    ("two-epochs", "epoch is an array", "cddl", {1: [1, 2]}),
])

CHAIN = []      # (name, entry)


def chain_add(structure, typ, payload, signer=DID):
    seq = len(CHAIN)
    prev = H(enc(CHAIN[-1][1])) if CHAIN else ZERO32
    entry = [0, "chain", AID, seq, prev, typ, payload, T0 + 60 * seq, signer]
    CHAIN.append((structure, entry))
    return entry


E_GENESIS = chain_add("ChainGenesis", "genesis", GENESIS_PAYLOAD)
E_ADD = chain_add("ChainDeviceAdd", "device_add", cert(2, "Browser", "extension-firefox"))
E_PWH = chain_add("ChainPwEnvelopeHash", "pw_envelope_hash", PWH_PAYLOAD)
E_SEC = chain_add("ChainSecurityState", "security_state", SEC_PAYLOAD)
E_REVOKE = chain_add("ChainDeviceRevoke", "device_revoke", REVOKE_PAYLOAD)
E_ROTB = chain_add("ChainRotationBegin", "rotation_begin", {1: 1, 2: [DID], 3: HEADS})
E_ROT = chain_add("ChainIdentityRotate", "identity_rotate", ROT_PAYLOAD)
E_ROTE = chain_add("ChainRotationEnd", "rotation_end", ROTE_PAYLOAD)
E_RECSET = chain_add("ChainRecoverySet", "recovery_set", RECSET_PAYLOAD)
E_RECREV = chain_add("ChainRecoveryRevoke", "recovery_revoke", {})
E_ADDREC = chain_add("ChainDeviceAddRecovery", "device_add_recovery", cert(3, "Rescue", "cli"), signer=None)
E_RENAME = chain_add("ChainDeviceRename", "device_rename", RENAME_PAYLOAD)

for structure, entry in CHAIN:
    typ = entry[5]
    extra = []
    rules = ["chain-prev-hash"]
    if typ == "device_rename":
        rules += ["chain-rename-self", "device-name-text"]
        extra.append(("name-newline", "the new name contains a line feed", "rule:device-name-text",
                      put(entry, [6, 2], "x\n00000000  Phone")))
        extra.append(("other-device", "device_id is not the signer: a device renames only itself (SCR-10)",
                      "rule:chain-rename-self", put(entry, [6, 1], DID2)))
    if typ == "genesis":
        extra += [
            ("seq-not-zero", "genesis must have seq 0", "cddl", put(entry, [3], 1)),
            ("prev-hash-not-zero", "genesis prev_hash must be 32 zero bytes", "rule:chain-prev-hash", put(entry, [4], R("x", 32))),
            ("identity-signer", "genesis signer must be the first device, not null", "cddl", put(entry, [8], None)),
        ]
    else:
        extra += [
            ("seq-zero", "seq 0 is reserved for genesis", "cddl", put(entry, [3], 0)),
            ("prev-hash-zero", "prev_hash of a non-genesis entry is all zero", "rule:chain-prev-hash", put(entry, [4], ZERO32)),
            ("payload-of-other-type", "payload belongs to a different entry type", "cddl",
             put(entry, [6], {1: 0, 2: 0} if typ != "security_state" else {1: bytes(32)})),
        ]
        if typ == "device_add_recovery":
            extra.append(("device-signer", "device_add_recovery is signed by the identity key only: signer must be null",
                          "cddl", put(entry, [8], DID)))
        else:
            extra.append(("null-signer", "signer must be a device id; only device_add_recovery has signer null",
                          "cddl", put(entry, [8], None)))
    add(structure, "account", [("basic", "entry type %s at seq %d" % (typ, entry[3]), entry)], extra, rules=rules)

add("ChainEntry", "account", [(e[5].replace("_", "-"), "entry type " + e[5], e) for _, e in CHAIN], [
    ("unknown-type", "unknown entry type (closed schema)", "cddl", put(E_ADD, [5], "device_relabel")),
    ("genesis-at-seq-3", "genesis entry at seq 3", "cddl", put(E_GENESIS, [3], 3)),
    ("seq-over-limit", "seq 10000 exceeds the chain limit", "cddl", put(E_ADD, [3], 10000)),
    ("genesis-prev-hash", "genesis prev_hash is not zero", "rule:chain-prev-hash", put(E_GENESIS, [4], R("x", 32))),
], rules=["chain-prev-hash"], auto=("suite", "extra", "short"))


def mock_sig(pub, msg, label=b"passreach/v1/chain"):
    """Placeholder signature that the validator can attribute to a key (ADR 0117). Not cryptography."""
    data = hashlib.shake_256(b"passreach-mock-sig\x00" + H(pub) + label + b"\x00" + msg).digest(4729)
    PLACEHOLDERS[data] = "sig"
    return data


IK0, IK1, IK2 = sigpub("ik"), sigpub("ik2"), sigpub("ik3")
DEVPUB = {R("device-%d" % i): sigpub("dk%d" % i) for i in range(1, 6)}


def sign_with(entry, pubs):
    return [T24(entry), [mock_sig(k, enc(entry)) for k in pubs]]


def signed(entry):
    """Sign an entry of the sample chain CHAIN with the keys the signing rules require."""
    typ, p, signer = entry[5], entry[6], entry[8]
    if typ == "genesis":
        return sign_with(entry, [p[1], p[3][2]])
    if typ == "identity_rotate":
        return sign_with(entry, [DEVPUB[signer], IK0, p[1]])
    if typ == "device_add_recovery":
        return sign_with(entry, [IK1 if entry[3] > E_ROT[3] else IK0])
    return sign_with(entry, [DEVPUB[signer]])


def build_chain(steps):
    """steps: (type, payload, signer, [signing pubs]). Returns signed entries with correct hash links."""
    out, prev = [], ZERO32
    for seq, (typ, payload, signer, pubs) in enumerate(steps):
        e = [0, "chain", AID, seq, prev, typ, payload, T0 + 60 * seq, signer]
        out.append(sign_with(e, pubs))
        prev = H(enc(e))
    return out


S_GENESIS, S_ADD, S_ROT, S_ADDREC, S_PWH = signed(E_GENESIS), signed(E_ADD), signed(E_ROT), signed(E_ADDREC), signed(E_PWH)
S_RENAME = signed(E_RENAME)
FULL = [signed(e) for _, e in CHAIN if e[5] != "device_rename"]     # up to device_add_recovery
add("SignedChainEntry", "account", [
    ("genesis", "genesis: signatures by IK_sig and by DK_sig of the first device", S_GENESIS),
    ("device-add", "device_add: one signature by DK_sig of the signer", S_ADD),
    ("identity-rotate", "identity_rotate: signatures by the device, the old IK_sig and the new IK_sig", S_ROT),
    ("device-add-recovery", "device_add_recovery: one signature by IK_sig", S_ADDREC),
    ("device-rename", "device_rename: one signature by DK_sig of the renamed device (SCR-10)", S_RENAME),
], [
    ("genesis-one-signature", "genesis carries only one signature (IK_sig and DK_sig are both required)", "cddl",
     put(S_GENESIS, [1], S_GENESIS[1][:1])),
    ("rotate-two-signatures", "identity_rotate carries two signatures instead of three", "cddl",
     put(S_ROT, [1], S_ROT[1][:2])),
    ("device-add-two-signatures", "device_add carries two signatures", "cddl", put(S_ADD, [1], S_GENESIS[1])),
    ("no-signature", "signature list is empty", "cddl", put(S_ADD, [1], [])),
    ("short-signature", "signature has the wrong length", "cddl", put(S_ADD, [1], [sig("x")[:100]])),
    ("entry-not-embedded", "entry is included as an array instead of embedded bytes (tag 24)", "cddl",
     [E_ADD, S_ADD[1]]),
    ("entry-untagged", "entry bytes lack tag 24", "cddl", [enc(E_ADD), S_ADD[1]]),
    ("embedded-extra-field", "embedded entry has an extra element (closed schema)", "cddl",
     put(S_ADD, [0, "~"], E_ADD + [0])),
    ("embedded-not-deterministic", "embedded entry uses a non-shortest integer for seq", "encoding",
     put(S_ADD, [0, "~"], Raw(enc(E_ADD).replace(enc(AID) + b"\x01", enc(AID) + b"\x18\x01", 1)))),
    ("embedded-trailing", "embedded bytes hold a second item after the entry", "encoding",
     put(S_ADD, [0, "~"], Raw(enc(E_ADD) + b"\x00"))),
    ("embedded-genesis-prev", "embedded genesis has a non-zero prev_hash", "rule:chain-prev-hash",
     sign_with(put(E_GENESIS, [4], R("x", 32)), [IK0, DEVPUB[DID]])),
    ("genesis-signer-mismatch", "genesis signer is not the device_id of the first DeviceCert", "rule:chain-genesis-signer",
     sign_with(put(E_GENESIS, [8], DID2), [IK0, DEVPUB[DID]])),
    ("genesis-wrong-ik-signature", "first genesis signature is by a device key instead of IK_sig", "rule:chain-signature",
     sign_with(E_GENESIS, [DEVPUB[DID], DEVPUB[DID]])),
    ("rename-other-device", "device_rename names another device than its signer", "rule:chain-rename-self",
     sign_with(put(E_RENAME, [6, 1], DID2), [DEVPUB[DID]])),
    ("rename-two-signatures", "device_rename carries two signatures", "cddl", put(S_RENAME, [1], S_RENAME[1] * 2)),
    ("rotate-new-ik-not-signing", "identity_rotate: third signature is not by the new IK_sig", "rule:chain-signature",
     sign_with(E_ROT, [DEVPUB[DID], IK0, IK0])),
], rules=["chain-prev-hash", "chain-genesis-signer", "chain-rename-self", "chain-signature"], auto=("extra", "short"))

# ----------------------------------------------------------------- vault ----
def record(item, rev, base, kind=0, padded=512, epoch=0, vault=None):
    tag = "%s/%d" % (item.hex()[:8], rev)
    return [0, "record", vault or VID, item, rev, base, kind, epoch, aead("ik/" + tag, 48),
            aead("body/" + tag, padded + 16)]


REC = record(ITEMS[0], 1, None)
REC2 = record(ITEMS[1], 3, 2, padded=1024)
REC_TOMB = record(ITEMS[2], 4, 3, kind=1)
REC_BIG = record(ITEMS[3], 2, 1, padded=32768)
for _name, _type in (("RecordKeyAad", "record-key"), ("RecordBodyAad", "record-body")):
    _aad = [0, _type, VID, ITEMS[0], 1, 0, 0]
    _other = "record-body" if _type == "record-key" else "record-key"
    add(_name, "vault", [("item", "AAD of an item record", _aad),
                         ("tombstone", "AAD of a tombstone", [0, _type, VID, ITEMS[2], 4, 1, 0])], [
        ("revision-zero", "revision starts at 1", "cddl", put(_aad, [4], 0)),
        ("unknown-kind", "kind 2 is not defined", "cddl", put(_aad, [5], 2)),
        ("short-item-id", "item_id is 15 bytes", "cddl", put(_aad, [3], ITEMS[0][:15])),
        ("other-seal-type", "struct type of the other seal of the record (the two AADs must not be interchangeable)",
         "cddl", put(_aad, [1], _other)),
        ("shared-record-type", "struct type record: both seals would share one AAD", "cddl", put(_aad, [1], "record")),
    ], auto=("suite", "extra", "short"))
add("Record", "vault", [
    ("new-item", "first revision of an item (base_revision null), body padded to 512 bytes", REC),
    ("update", "revision 3 based on revision 2, body padded to 1024 bytes", REC2),
    ("tombstone", "tombstone: kind 1, empty body padded to 512 bytes", REC_TOMB),
    ("large", "body padded to 32 KiB (multiple of 16 KiB)", REC_BIG),
], [
    ("revision-zero", "revision starts at 1", "cddl", put(REC, [4], 0)),
    ("unknown-kind", "kind 2 is not defined", "cddl", put(REC, [6], 2)),
    ("epoch-too-large", "epoch does not fit u32", "cddl", put(REC, [7], 1 << 32)),
    ("item-key-ct-size", "wrapped item key ciphertext is not 48 bytes", "cddl",
     put(REC, [8, 2], P("aead", "w", 64))),
    ("body-too-small", "body ciphertext is smaller than the smallest padding step plus tag", "cddl",
     put(REC, [9, 2], P("aead", "b", 100))),
    ("base-not-below-revision", "base_revision equals revision", "rule:record-base-below-revision", put(REC2, [5], 3)),
    ("body-not-padded", "body length 600 + 16 is not a padding step (length would leak content size)", "rule:record-padding-step",
     put(REC, [9, 2], P("aead", "b", 616))),
    ("body-odd-multiple", "body length 20000 + 16 is neither a power of two up to 16 KiB nor a multiple of 16 KiB",
     "rule:record-padding-step", put(REC, [9, 2], P("aead", "b", 20016))),
    ("tombstone-with-body", "tombstone whose body is larger than the empty padded body", "rule:record-tombstone-empty",
     put(REC_TOMB, [9, 2], P("aead", "b", 1040))),
], rules=["record-base-below-revision", "record-padding-step", "record-tombstone-empty"])


def op(rec):
    return [rec[3], rec[4], H(enc(rec))]


def state_root(ops):
    return H(enc(sorted(ops)))


def commit(counter, parent, ops, purged, state_ops, vault=None, epoch=0, chain_seq=None):
    # author_chain_seq: the genesis commits are made at account creation, when the chain is
    # only the genesis entry (seq 0); later sample commits are made at chain seq 1 (SCR-03).
    if chain_seq is None:
        chain_seq = 0 if counter == 0 else 1
    return [0, "commit", vault or VID, counter, parent, epoch, AID, DID, chain_seq, sorted(ops), sorted(purged),
            state_root(state_ops), T0 + 3600 * counter]


C0 = commit(0, ZERO32, [], [], [])
C1 = commit(1, H(enc(C0)), [op(REC), op(REC2), op(REC_TOMB)], [], [op(REC), op(REC2), op(REC_TOMB)])
C2 = commit(2, H(enc(C1)), [op(REC_BIG)], [ITEMS[2]], [op(REC), op(REC2), op(REC_BIG)])
AREC = record(ITEMS[4], 1, None, vault=AVID)
AC0 = commit(0, ZERO32, [], [], [], vault=AVID)
AC1 = commit(0, ZERO32, [op(AREC)], [], [op(AREC)], vault=AVID)
OP = op(REC)
add("CommitOp", "vault", [("basic", "item, revision, hash of its record", OP)], [
    ("revision-zero", "revision starts at 1", "cddl", put(OP, [1], 0)),
    ("short-hash", "record hash is 31 bytes", "cddl", put(OP, [2], OP[2][:31])),
])
add("Commit", "vault", [
    ("genesis", "founding commit: counter 0, zero parent, empty state", C0),
    ("three-ops", "commit 1 with three changed items", C1),
    ("purge", "commit 2 changes one item and purges a tombstone", C2),
], [
    ("op-without-hash", "an op lacks the record hash", "cddl", put(C1, [9, 0], C1[9][0][:2])),
    ("too-many-ops", "501 ops exceed the limit of 500 records per commit", "cddl",
     put(C1, [9], [[R("many-%d" % i), 1, bytes(32)] for i in range(501)])),
    ("chain-seq-over-limit", "author_chain_seq exceeds the chain limit", "cddl", put(C1, [8], 10000)),
    ("short-state-root", "state_root is 31 bytes", "cddl", put(C1, [11], C1[11][:31])),
    ("ops-unsorted", "ops are not sorted by item_id", "rule:commit-ops-sorted-unique", put(C1, [9], list(reversed(C1[9])))),
    ("op-twice", "the same item appears twice in ops", "rule:commit-ops-sorted-unique", put(C1, [9], sorted(C1[9] + [C1[9][0]]))),
    ("purged-and-changed", "an item is both changed and purged in the same commit", "rule:commit-purged-disjoint",
     put(C1, [10], [C1[9][0][0]])),
    ("purged-unsorted", "purged is not sorted", "rule:commit-purged-sorted-unique", put(C2, [10], [ITEMS[5], ITEMS[4]])),
    ("genesis-with-parent", "counter 0 with a non-zero parent_hash", "rule:commit-parent-hash", put(C0, [4], R("x", 32))),
    ("zero-parent", "counter 1 with an all-zero parent_hash", "rule:commit-parent-hash", put(C1, [4], ZERO32)),
], rules=["commit-ops-sorted-unique", "commit-purged-sorted-unique", "commit-purged-disjoint", "commit-parent-hash"])


def signed_commit(c):
    return [T24(c), sig("commit/%s/%d" % (c[2].hex()[:6], c[3]))]


SC0, SC1, SC2, SAC0 = signed_commit(C0), signed_commit(C1), signed_commit(C2), signed_commit(AC0)
add("SignedCommit", "vault", [("genesis", "signed founding commit", SC0), ("commit-1", "signed commit 1", SC1)], [
    ("two-signatures", "signature is wrapped in a list", "cddl", [SC1[0], [SC1[1]]]),
    ("short-signature", "signature lacks the ECDSA part (ML-DSA part only)", "cddl", [SC1[0], SC1[1][:4627]]),
    ("long-signature", "signature is longer than ML-DSA part plus the largest strict-DER ECDSA part", "cddl",
     [SC1[0], SC1[1] + b"\x00\x00"]),
    ("commit-untagged", "commit bytes lack tag 24", "cddl", [enc(C1), SC1[1]]),
    ("embedded-wrong-type", "embedded structure is a record, not a commit", "cddl", [T24(REC), SC1[1]]),
    ("embedded-indefinite", "embedded commit uses an indefinite-length array", "encoding",
     [T24(Raw(b"\x9f" + enc(C1)[1:] + b"\xff")), SC1[1]]),
    ("embedded-ops-unsorted", "embedded commit has unsorted ops", "rule:commit-ops-sorted-unique",
     [T24(put(C1, [9], list(reversed(C1[9])))), SC1[1]]),
], rules=["commit-ops-sorted-unique", "commit-purged-sorted-unique", "commit-purged-disjoint", "commit-parent-hash"],
    auto=("extra", "short"))
STATE = sorted([op(REC), op(REC2), op(REC_BIG)])
add("StateList", "vault", [("three-items", "state after commit 2 (state_root = H of these bytes)", STATE),
                           ("empty", "empty vault: state_root = H(0x80)", [])], [
    ("entry-without-hash", "an entry lacks the record hash", "cddl", put(STATE, [1], STATE[1][:2])),
    ("entry-is-map", "an entry is a map", "cddl", put(STATE, [0], {1: 0})),
    ("revision-zero", "an entry has revision 0", "cddl", put(STATE, [0, 1], 0)),
    ("unsorted", "entries are not sorted by item_id (state_root would differ between clients)", "rule:state-list-sorted-unique",
     list(reversed(STATE))),
    ("item-twice", "an item appears twice", "rule:state-list-sorted-unique", sorted(STATE + [STATE[0]])),
], rules=["state-list-sorted-unique"], auto=())
ACHUNK = [0, "attachment-chunk", BLOB, 0, False]
add("AttachmentChunkAad", "vault", [("first", "AAD of chunk 0 of a multi-chunk attachment", ACHUNK),
                                    ("last", "AAD of the final chunk 7", put(put(ACHUNK, [3], 7), [4], True))], [
    ("final-as-int", "final flag is the integer 1 instead of true", "cddl", put(ACHUNK, [4], 1)),
    ("index-over-limit", "chunk index 1601 exceeds the 100 MiB limit", "cddl", put(ACHUNK, [3], 1601)),
    ("short-blob-id", "blob_id is 8 bytes", "cddl", put(ACHUNK, [2], BLOB[:8])),
], provisional=RESERVED + "attachments (C-12, ADR 0110)")

# ------------------------------------------------------------------ item ----
FIELD_USER = {1: R("f1", 8), 2: "username", 3: "Username", 4: "uli", 5: False}
FIELD_PW = {1: R("f2", 8), 2: "password", 3: "Password", 4: "correct horse battery staple", 5: True, 6: None}
FIELD_LINK = {1: R("f3", 8), 2: "linked", 3: "Recovery mail", 4: R("f1", 8), 5: False, 6: "Recovery"}
FIELD_FUTURE = {1: R("f4", 8), 2: "geo_point", 3: "Location", 4: [52, 13], 5: False, 40: "kept"}
add("Field", "item", [
    ("username", "plain field", FIELD_USER),
    ("password", "sensitive field with explicit null section", FIELD_PW),
    ("linked", "kind linked: value is the target field_id", FIELD_LINK),
    ("unknown-kind-and-key", "unknown kind and unknown key 40: must be preserved", FIELD_FUTURE),
], [
    ("short-field-id", "field_id is 7 bytes", "cddl", put(FIELD_USER, [1], R("f1", 7))),
    ("kind-not-text", "kind is an integer", "cddl", put(FIELD_USER, [2], 3)),
    ("sensitive-missing", "required key 5 (sensitive) is missing", "cddl", drop(FIELD_USER, [5])),
    ("section-wrong-type", "section is a number", "cddl", put(FIELD_PW, [6], 1)),
], open_schema=True, auto=())
URI = {1: "https://example.com/login", 2: "host"}
add("Uri", "item", [("host", "explicit host mode", URI), ("default", "match mode omitted (default host)", {1: URI[1]}),
                    ("future-mode", "unknown match mode is preserved (and never matches)", {1: URI[1], 2: "glob", 7: 1})], [
    ("uri-missing", "uri is missing", "cddl", {2: "host"}),
    ("uri-bytes", "uri is a byte string", "cddl", {1: b"https://example.com"}),
    ("mode-number", "match mode is a number", "cddl", {1: URI[1], 2: 0}),
], open_schema=True, auto=())
PWH = {1: "old password", 2: T0 - 86400}
add("PasswordHistoryEntry", "item", [("basic", "former value and time", PWH)], [
    ("time-text", "time is a text string", "cddl", {1: "old", 2: "2026-12-10"}),
    ("value-missing", "value is missing", "cddl", {2: T0}),
    ("value-bytes", "value is a byte string", "cddl", {1: b"old", 2: T0}),
], open_schema=True, auto=())
ATT = {1: BLOB, 2: "scan.pdf", 3: 482113, 4: key("attachment"), 5: R("blob-hash", 32), 6: "application/pdf"}
add("Attachment", "item", [("basic", "attachment reference", ATT)], [
    ("short-key", "attachment key is 16 bytes", "cddl", put(ATT, [4], key("attachment")[:16])),
    ("no-hash", "ciphertext hash is missing (blob downloads are not signed; the hash is the only integrity anchor)",
     "cddl", drop(ATT, [5])),
    ("negative-size", "size is negative", "cddl", put(ATT, [3], -1)),
], open_schema=True, auto=(), provisional=RESERVED + "attachments (C-12, ADR 0110)")
SIGIL = {1: "UL", 2: 4}
add("SigilOverride", "item", [("letters", "two letters on tile colour 4", SIGIL)], [
    ("empty-glyph", "glyph is empty", "cddl", {1: "", 2: 4}),
    ("colour-text", "tile colour is a text string", "cddl", {1: "UL", 2: "red"}),
    ("no-colour", "tile colour is missing", "cddl", {1: "UL"}),
], open_schema=True, auto=())
APPLINK = {1: "com.example.app", 2: R("cert", 32), 3: "assetlinks"}
add("AppLink", "item", [("basic", "package bound to a signing certificate", APPLINK)], [
    ("short-cert-hash", "certificate hash is 20 bytes (SHA-1) instead of SHA-256", "cddl", put(APPLINK, [2], R("c", 20))),
    ("no-cert", "certificate hash is missing (package name alone can be spoofed)", "cddl", drop(APPLINK, [2])),
    ("package-bytes", "package is a byte string", "cddl", put(APPLINK, [1], b"com.example")),
], open_schema=True, auto=())
PASSKEY = {1: R("cred", 32), 2: "example.com", 3: R("user", 16), 4: "uli@example.com", 5: "Uli", 6: -7,
           7: P("key", "passkey-priv", 32), 8: T0}
add("Passkey", "item", [("es256", "discoverable ES256 credential", PASSKEY)], [
    ("empty-credential-id", "credential id is empty", "cddl", put(PASSKEY, [1], b"")),
    ("alg-text", "algorithm is a text string", "cddl", put(PASSKEY, [6], "ES256")),
    ("no-private-key", "private key is missing", "cddl", drop(PASSKEY, [7])),
], open_schema=True, auto=())
CONFLICT = {1: 3, 2: "Name on phone", 3: DID2, 4: T0}
CONFLICT_F = {1: R("f2", 8), 2: "other password", 3: DID2, 4: T0}
add("Conflict", "item", [("scalar-key", "losing value of ItemBody key 3 (name)", CONFLICT),
                         ("field", "losing value of a field, referenced by field_id", CONFLICT_F)], [
    ("ref-text", "ref is a text string", "cddl", put(CONFLICT, [1], "name")),
    ("ref-wrong-length", "ref is a 16-byte string (neither key nor 8-byte field_id)", "cddl", put(CONFLICT, [1], DID)),
    ("no-device", "device_id is missing", "cddl", drop(CONFLICT, [3])),
], open_schema=True, auto=())
ITEM = {1: 1, 2: "login", 3: "Example", 4: [FIELD_USER, FIELD_PW], 5: [URI], 6: ["work"], 7: "note text",
        8: True, 9: False, 10: T0 - 1000, 11: T0, 12: None, 13: False, 14: [PWH], 15: [ATT], 16: None,
        17: [APPLINK], 18: [PASSKEY]}
ITEM_MIN = {1: 1, 2: "note", 3: "Minimal", 10: T0, 11: T0}
ITEM_FUTURE = {**ITEM_MIN, 2: "starship", 4: [FIELD_FUTURE], 19: {1: "from a newer client"}, 77: [1, 2, 3],
               99: [CONFLICT, CONFLICT_F]}
def nest_arrays(n):
    """n nested arrays, innermost empty."""
    v = []
    for _ in range(n - 1):
        v = [v]
    return v


def nest_tags(n):
    """n nested tag-24 items around the integer 0."""
    v = 0
    for _ in range(n):
        v = T24(v)
    return v


# Depth convention (protocol.md 2.1 rule 8): top-level item depth 1, container elements +1,
# tag 24 counts one level. The ItemBody map is depth 1, the value of key 60 depth 2.
DEEP_ARRAYS_OK = {**ITEM_MIN, 60: nest_arrays(31)}        # innermost array at depth 32
DEEP_ARRAYS_BAD = {**ITEM_MIN, 60: nest_arrays(32)}       # innermost array at depth 33
DEEP_TAGS_OK = {**ITEM_MIN, 60: nest_tags(30)}            # tags at depths 2..31, the 0 at depth 32
DEEP_TAGS_BAD = {**ITEM_MIN, 60: nest_tags(31)}           # the 0 at depth 33
add("ItemBody", "item", [
    ("login-full", "login with every known key", ITEM),
    ("depth-32-arrays", "unknown key holds nested arrays reaching depth 32 exactly (the limit)", DEEP_ARRAYS_OK),
    ("depth-32-tags", "unknown key holds nested tag-24 items whose innermost item is at depth 32 (the limit)",
     DEEP_TAGS_OK),
    ("minimal", "only the required keys", ITEM_MIN),
    ("unknown-keys", "unknown type, unknown keys 19 and 77, unknown field kind, conflicts: all must be preserved",
     ITEM_FUTURE),
], [
    ("name-missing", "required key 3 (name) is missing", "cddl", drop(ITEM_MIN, [3])),
    ("fields-not-array", "fields is a map", "cddl", put(ITEM_MIN, [4], {1: 1})),
    ("known-key-wrong-type", "favorite (key 8) is a number; the open schema does not relax known keys", "cddl",
     put(ITEM_MIN, [8], 1)),
    ("history-too-long", "password_history has 21 entries (limit 20)", "cddl", put(ITEM_MIN, [14], [PWH] * 21)),
    ("field-without-id", "a field lacks its field_id", "cddl", put(ITEM_MIN, [4], [drop(FIELD_USER, [1])])),
    ("duplicate-field-id", "two fields share a field_id (merge is keyed by field_id)", "rule:item-field-ids-unique",
     put(ITEM_MIN, [4], [FIELD_USER, FIELD_USER])),
    ("text-key", "a map key is a text string", "encoding", enc(ITEM_MIN)[:0] + b"\xa6" + enc(ITEM_MIN)[1:] + enc("x") + enc(1)),
    ("float-in-unknown-key", "an unknown key holds a float (floats are forbidden everywhere)", "encoding",
     enc({**ITEM_MIN, 50: FLOAT_1})),
    ("depth-33-arrays", "nested arrays reach depth 33 (one over the limit)", "encoding", DEEP_ARRAYS_BAD),
    ("depth-33-tags", "nested tag-24 items put the innermost item at depth 33 (one over the limit)", "encoding",
     DEEP_TAGS_BAD),
], open_schema=True, auto=(), rules=["item-field-ids-unique"])
MATCHC = {1: VID, 2: ITEMS[0], 3: "login.example.org", 4: T0}
add("MatchConfirmation", "item", [("basic", "user confirmed filling this item on a related host", MATCHC)], [
    ("host-missing", "host is missing", "cddl", drop(MATCHC, [3])),
    ("short-item-id", "item_id is 8 bytes", "cddl", put(MATCHC, [2], ITEMS[0][:8])),
    ("time-negative", "time is negative", "cddl", put(MATCHC, [4], -5)),
], open_schema=True, auto=())
ASB = {1: 1, 2: "account-settings", 3: "Settings", 10: T0, 11: T0, 30: [["example.de", "example.com"]], 31: [MATCHC],
       32: {1: 900}}
add("AccountSettingsBody", "item", [("basic", "equivalent domains, one match confirmation, one setting", ASB)], [
    ("group-of-one", "an equivalent-domain group has a single entry", "cddl", put(ASB, [30], [["example.de"]])),
    ("confirmations-not-array", "match confirmations is a map", "cddl", put(ASB, [31], {1: MATCHC})),
    ("wrong-type", "type is not account-settings", "cddl", put(ASB, [2], "settings")),
], open_schema=True, auto=())
CONTACT = {1: 1, 2: "contact", 3: "Anna", 10: T0, 11: T0, 40: R("account-anna"), 41: R("genesis-anna", 32),
           42: sigpub("anna"), 43: kempub("anna"), 44: 2}
add("ContactBody", "item", [("basic", "pinned contact", CONTACT)], [
    ("no-genesis-pin", "pinned genesis hash is missing", "cddl", drop(CONTACT, [41])),
    ("short-sig-pub", "pinned IK_sig_pub has the wrong length", "cddl", put(CONTACT, [42], b"\x00" * 64)),
    ("wrong-type", "type is not contact", "cddl", put(CONTACT, [2], "login")),
], open_schema=True, auto=(), provisional=RESERVED + "sharing (Phase 4, SH-01)")

# --------------------------------------------------------------- pairing ----
PS = P("key", "pairing-secret", 20)
PAIRING_ID = H(b"passreach/v1/pairing-id\x00" + PS)[:16]
NEW = cert(2, "Browser", "extension-firefox")
MAC_INPUT = [0, "pairing-mac", NEW[1], NEW[2], NEW[3], NEW[4], NEW[5]]
MAC = P("mac", "pairing-mac", 64)
add("PairingMacInput", "pairing", [("basic", "MAC input for the new device's hello", MAC_INPUT)], [
    ("keys-swapped", "KEM key and signature key are swapped", "cddl", put(put(MAC_INPUT, [3], NEW[3]), [4], NEW[2])),
    ("empty-platform", "platform is empty", "cddl", put(MAC_INPUT, [6], "")),
    ("name-newline", "device name contains a line feed", "rule:device-name-text", put(MAC_INPUT, [5], "a\nb")),
], rules=["device-name-text"])
SAS_INPUT = [0, "sas", PS, NEW[2], NEW[3], H(enc(E_GENESIS)), AID]
CONFIRM_INPUT = [0, "pairing-confirm", PAIRING_ID, MAC, True]
add("PairingConfirmMacInput", "pairing", [("accept", "MAC input of the new device's confirmation (ADR 0124)",
                                           CONFIRM_INPUT),
                                          ("reject", "MAC input of the new device's rejection",
                                           put(CONFIRM_INPUT, [4], False))], [
    ("short-hello-mac", "hello_mac is 32 bytes", "cddl", put(CONFIRM_INPUT, [3], MAC[:32])),
    ("accept-as-number", "accept is 1 instead of true", "cddl", put(CONFIRM_INPUT, [4], 1)),
    ("secret-instead-of-id", "the 20-byte pairing secret instead of the 16-byte pairing id", "cddl",
     put(CONFIRM_INPUT, [2], PS)),
])
add("SasInput", "pairing", [("basic", "safety number input", SAS_INPUT)], [
    ("short-secret", "pairing secret is 16 bytes instead of 20", "cddl", put(SAS_INPUT, [2], PS[:16])),
    ("no-genesis-hash", "genesis hash is null", "cddl", put(SAS_INPUT, [5], None)),
])
KEMCT = kemct("pairing")
TRANSCRIPT = [0, "pairing-transcript", AID, H(enc(E_GENESIS)), PAIRING_ID, NEW[1], NEW[2], NEW[3], NEW[4], NEW[5],
              MAC, DID, KEMCT]
add("PairingTranscript", "pairing", [("basic", "transcript bound as AAD of the hand-over", TRANSCRIPT)], [
    ("short-mac", "mac is 32 bytes instead of 64", "cddl", put(TRANSCRIPT, [10], MAC[:32])),
    ("no-existing-device", "existing device id is null", "cddl", put(TRANSCRIPT, [11], None)),
    ("name-newline", "device name contains a line feed", "rule:device-name-text", put(TRANSCRIPT, [8], "a\nb")),
], rules=["device-name-text"])
PAYLOAD = [0, "pairing-payload", AID, key("urk"), key("ask"), [1, H(enc(E_ADD))],
           {VID: [2, H(enc(C2))], AVID: [0, H(enc(AC0))]}, DID]
add("PairingPayload", "pairing", [("basic", "URK, ASK and the known heads of chain and vaults", PAYLOAD)], [
    ("no-chain-head", "chain head is null (the new device could be rolled back)", "cddl", put(PAYLOAD, [5], None)),
    ("heads-as-list", "vault heads is a list instead of a map keyed by vault_id", "cddl",
     put(PAYLOAD, [6], [[VID, 2, H(enc(C2))]])),
    ("short-ask", "ASK is 16 bytes", "cddl", put(PAYLOAD, [4], key("ask")[:16])),
    ("vault-key-not-id", "a vault head key is 8 bytes long", "encoding", put(PAYLOAD, [6], {VID[:8]: [2, bytes(32)]})),
])
SERVER_ID = H(sigpub("srv"))
AUTH_INPUT = [0, "auth", SERVER_ID, DID, R("nonce", 32)]
add("AuthSigInput", "session", [("basic", "signed by DK_sig to open a session", AUTH_INPUT)], [
    ("short-nonce", "nonce is 16 bytes instead of 32", "cddl", put(AUTH_INPUT, [4], R("nonce", 16))),
    ("with-time", "a timestamp was added (no time in the signed part)", "cddl", AUTH_INPUT + [T0]),
])
ID_AUTH_INPUT = [0, "auth-identity", SERVER_ID, AID, R("nonce", 32)]
add("IdentityAuthSigInput", "session", [("basic", "signed by the current IK_sig to obtain an enroll token",
                                         ID_AUTH_INPUT)], [
    ("device-auth-type", "struct_type of the device login (the two inputs must not be interchangeable)", "cddl",
     put(ID_AUTH_INPUT, [1], "auth")),
    ("short-account-id", "account_id is 8 bytes", "cddl", put(ID_AUTH_INPUT, [3], AID[:8])),
    ("short-nonce", "nonce is 16 bytes", "cddl", put(ID_AUTH_INPUT, [4], R("nonce", 16))),
])
RESP_INPUT = [0, "server-response", "POST", "/v1/vaults/%s/commits" % VID.hex(), R("req", 32), 409, R("resp", 32),
              R("cnonce", 16)]
BAD_NONCE_INPUT = [0, "server-response", "GET", "/v1/account", H(b""), 400,
                   H(enc({1: "BadRequest", 2: "PassReach-Nonce missing or invalid"})), bytes(16)]
add("ServerResponseSigInput", "session", [
    ("post", "response to a commit push", RESP_INPUT),
    ("get-query", "GET with query string", put(put(RESP_INPUT, [2], "GET"), [3], "/v1/account/chain?after=3")),
    ("bad-nonce", "400 BadRequest to a GET whose PassReach-Nonce was missing or invalid: signed over 16 zero bytes "
     "in place of the nonce (api.md 1.7)", BAD_NONCE_INPUT),
    ("near-zero-nonce-first", "a 200 whose nonce is zero except its first byte: not the zero nonce, so any status "
     "is allowed (all 16 bytes are compared, ADR 0528 item 9)", put(put(RESP_INPUT, [5], 200), [7], b"\x01" + bytes(15))),
    ("near-zero-nonce-last", "a 200 whose nonce is zero except its last byte", put(put(RESP_INPUT, [5], 200), [7], bytes(15) + b"\x01")),
], [
    ("lowercase-method", "method must be upper case", "cddl", put(RESP_INPUT, [2], "post")),
    ("status-out-of-range", "status 99 is not an HTTP status", "cddl", put(RESP_INPUT, [5], 99)),
    ("long-nonce", "client nonce is 32 bytes instead of 16", "cddl", put(RESP_INPUT, [7], R("cnonce", 32))),
    ("empty-target", "target is empty", "cddl", put(RESP_INPUT, [3], "")),
    ("zero-nonce-success", "a 200 signed over the zero nonce (only 400, 429 and 503 can answer a request without a "
     "valid nonce)", "rule:response-zero-nonce", put(BAD_NONCE_INPUT, [5], 200)),
    ("zero-nonce-unauthorized", "a 401 signed over the zero nonce (the nonce is checked before authentication)",
     "rule:response-zero-nonce", put(BAD_NONCE_INPUT, [5], 401)),
    ("zero-nonce-too-large", "a 413 signed over the zero nonce (the nonce is checked before the body size; above "
     "the protocol ceiling the 413 is unsigned)", "rule:response-zero-nonce", put(BAD_NONCE_INPUT, [5], 413)),
], rules=["response-zero-nonce"])

# ----------------------------------------------------------------- local ----
PROV_PRF = RESERVED + "passkey PRF unlock (F-03i, ADR 0109)"
LS_HEADER = [0, "local-sealed", AID, "device-keys"]
LS = LS_HEADER + [aead("local", 138 + 16)]
add("LocalSealedHeader", "local", [("basic", "AAD of a local seal", LS_HEADER)], [
    ("unknown-purpose", "purpose is not registered", "cddl", put(LS_HEADER, [3], "cache")),
    ("server-scope", "a 32-byte scope instead of the account id: that is a ServerSealHeader (SCR-12)", "cddl",
     put(LS_HEADER, [2], SERVER_ID)),
])
add("LocalSealed", "local", [("device-keys", "device keys sealed under the URK", LS)], [
    ("unknown-purpose", "purpose is not registered", "cddl", put(LS, [3], "cache")),
    ("sealed-is-bytes", "sealed is a bare byte string", "cddl", put(LS, [4], b"\x00" * 64)),
])
# Encrypted PassReach export PRX1 (SCR-09, ADR 0685).
EXPORT_KDF = ["argon2id-v13", 262144, 3, 1]
EXPORT_HEADER = [0, "export", EXPORT_KDF, R("export-salt", 32)]
EXPORT_FILE = EXPORT_HEADER + [aead("export", 4096 + 16)]
add("ExportHeader", "local", [("basic", "AAD of an encrypted export", EXPORT_HEADER)], [
    ("weak-kdf", "m below 64 MiB", "cddl", put(EXPORT_HEADER, [2, 1], 32768)),
    ("short-salt", "salt is 16 bytes", "cddl", put(EXPORT_HEADER, [3], bytes(16))),
])
add("ExportFile", "local", [("basic", "one 4096-byte padded payload", EXPORT_FILE)], [
    ("sealed-is-bytes", "sealed is a bare byte string", "cddl", put(EXPORT_FILE, [4], b"\x00" * 64)),
    ("too-many-iterations", "t above 16", "cddl", put(EXPORT_FILE, [2, 2], 17)),
])
# Files of the server itself (SCR-12, SCR-13, ADR 0694, 0736).
SERVER_SEAL = [0, "local-sealed", H(b"passreachd/server-seed"), "server-seed"]
add("ServerSealHeader", "local", [
    ("seed", "AAD of the wrapped SRV_sig seed: scope is H(\"passreachd/server-seed\")", SERVER_SEAL),
    ("old-seed", "AAD of a seed wrapped before SCR-13", put(SERVER_SEAL, [3], "device-keys")),
    ("backup", "AAD of a server backup of version 1: scope is the server_id",
     [0, "local-sealed", SERVER_ID, "server-backup"]),
], [
    ("unknown-purpose", "purpose is not registered", "cddl", put(SERVER_SEAL, [3], "local-index")),
    ("account-scope", "scope is a 16-byte account id: that is a LocalSealedHeader", "cddl",
     put(SERVER_SEAL, [2], AID)),
])
BACKUP_CHUNK = [0, "server-backup", R("server-id", 32), R("backup-id", 16), 0, False]
add("ServerBackupChunkHeader", "local", [("first", "chunk 0 of several", BACKUP_CHUNK),
                                         ("last", "the final chunk 300", put(put(BACKUP_CHUNK, [4], 300), [5], True))], [
    ("final-as-int", "final flag is the integer 1 instead of true", "cddl", put(BACKUP_CHUNK, [5], 1)),
    ("negative-index", "chunk index -1", "cddl", put(BACKUP_CHUNK, [4], -1)),
    ("short-backup-id", "backup_id is 8 bytes", "cddl", put(BACKUP_CHUNK, [3], bytes(8))),
])
DEVICE_KEYS = [0, "device-keys", DID, P("key", "dk-sig-priv", 80), P("key", "dk-kem-priv", 32)]
add("DeviceKeys", "local", [("basic", "seeds of DK_sig and DK_kem", DEVICE_KEYS)], [
    ("short-kem-seed", "DK_kem seed has the wrong length", "cddl", put(DEVICE_KEYS, [4], bytes(64))),
    ("no-device-id", "device_id is null", "cddl", put(DEVICE_KEYS, [2], None)),
])
PIN_KDF = ["argon2id-v13", 65536, 3, 1]
PIN_HEADER = [0, "pin-slot", AID, PIN_KDF, R("pin-salt", 32), 0, None]
PIN_HEADER_CHROME = [0, "pin-slot", AID, PIN_KDF, R("pin-salt", 32), 1, R("pepper-id", 16)]
PIN_SLOT = PIN_HEADER + [0, aead("pin", 48)]
PIN_SLOT_CHROME = PIN_HEADER_CHROME + [2, aead("pin-chrome", 48)]
add("PinSlotHeader", "local", [("basic", "AAD of the PIN slot without a pepper holder (Firefox)", PIN_HEADER),
                               ("chrome-holder", "AAD of a PIN slot whose pepper is held by the Chrome offscreen "
                                "document (SCR-06)", PIN_HEADER_CHROME)], [
    ("weak-kdf", "Argon2id memory below 64 MiB", "cddl", put(PIN_HEADER, [3, 1], 8192)),
    ("pepper-without-holder", "holder 0 (no holder) but a pepper_id", "cddl", put(PIN_HEADER, [6], R("pepper-id", 16))),
    ("holder-without-pepper", "holder 1 (offscreen document) without a pepper_id", "cddl",
     put(PIN_HEADER_CHROME, [6], None)),
])
add("PinSlot", "local", [("basic", "URK sealed under Argon2id(PIN), no pepper holder (Firefox), no failures yet",
                          PIN_SLOT),
                         ("chrome-holder", "URK sealed under Argon2id(PIN) and the offscreen holder's pepper, two "
                          "failed attempts", PIN_SLOT_CHROME)], [
    ("weak-kdf", "Argon2id memory below 64 MiB", "cddl", put(PIN_SLOT, [3, 1], 8192)),
    ("ct-size", "ciphertext is not 48 bytes", "cddl", put(PIN_SLOT, [8, 2], bytes(32))),
    ("unknown-holder", "holder 2 is not defined", "cddl", put(PIN_SLOT, [5], 2)),
    ("short-pepper-id", "pepper_id is 15 bytes", "cddl", put(PIN_SLOT_CHROME, [6], R("pepper-id", 15))),
    ("failures-above-5", "failures is 6: the attempt that reaches 5 deletes the slot", "cddl", put(PIN_SLOT, [7], 6)),
    ("no-failures", "the failure counter is missing (slot of the shape before SCR-06)", "cddl",
     PIN_HEADER + [aead("pin", 48)]),
])
REKEY_PENDING = [0, "rekey-pending", AID, 1, key("urk-new"), key("ask-new"), P("key", "ik2-sig-priv", 80),
                 P("key", "ik2-kem-priv", 32), R("rekey-request", 600), T0]
add("RekeyPending", "local", [("basic", "write-ahead record of a rotation, sealed under the old URK", REKEY_PENDING)], [
    ("no-request", "the request bytes are empty (an identical replay would be impossible)", "cddl",
     put(REKEY_PENDING, [8], b"")),
    ("split-kem-seed", "new IK_kem private key is 112 bytes instead of one 32-byte seed", "cddl",
     put(REKEY_PENDING, [7], P("key", "k112", 112))),
    ("no-new-ask", "new ASK is null (every rotation changes the ASK)", "cddl", put(REKEY_PENDING, [5], None)),
])
PRF_HEADER = [0, "prf-slot", AID, "vault.example.ts.net", R("credential", 32), R("prf-input", 32)]
PRF_SLOT = PRF_HEADER + [aead("prf", 48)]
add("PrfSlotHeader", "local", [("basic", "AAD of the passkey PRF slot", PRF_HEADER)], [
    ("short-prf-input", "prf_input is 16 bytes instead of 32", "cddl", put(PRF_HEADER, [5], R("prf-input", 16))),
    ("empty-rp-id", "rp_id is empty", "cddl", put(PRF_HEADER, [3], "")),
    ("short-credential-id", "credential id is 8 bytes (WebAuthn requires at least 16)", "cddl",
     put(PRF_HEADER, [4], R("credential", 8))),
], provisional=PROV_PRF)
add("PrfSlot", "local", [("basic", "URK sealed under a WebAuthn PRF output", PRF_SLOT)], [
    ("ct-size", "ciphertext is not 48 bytes", "cddl", put(PRF_SLOT, [6, 2], bytes(32))),
    ("pin-slot-type", "struct_type of the PIN slot", "cddl", put(PRF_SLOT, [1], "pin-slot")),
    ("no-sealed-urk", "sealed URK is null", "cddl", put(PRF_SLOT, [6], None)),
], provisional=PROV_PRF)

# --------------------------------------------------------------- sharing ----
PROV_SHARE = RESERVED + "sharing (Phase 4, SH-01..SH-03)"
SVID = R("vault-shared")
ANNA = R("account-anna")
MEMBER_PAYLOAD = {1: ANNA, 2: "write"}
add("MemberPayload", "sharing", [("add", "member with role write", MEMBER_PAYLOAD),
                                 ("remove", "removal starting epoch 2", {1: ANNA, 3: 2})], [
    ("unknown-role", "role owner is not defined", "cddl", {1: ANNA, 2: "owner"}),
    ("short-account-id", "account_id is 8 bytes", "cddl", {1: ANNA[:8], 2: "read"}),
], provisional=PROV_SHARE, auto=("unknown", "drop"))
MEMBER = [0, "member", SVID, 1, R("member-prev", 32), "member_add", MEMBER_PAYLOAD, T0, AID]
add("MemberLogEntry", "sharing", [("member-add", "admin adds a member", MEMBER)], [
    ("unknown-type", "entry type is not defined", "cddl", put(MEMBER, [5], "member_invite")),
    ("no-signer", "signer account is null", "cddl", put(MEMBER, [8], None)),
], provisional=PROV_SHARE)
add("SignedMemberLogEntry", "sharing", [("basic", "entry signed by the admin's IK_sig", [T24(MEMBER), sig("member")])], [
    ("no-signature", "signature is null", "cddl", [T24(MEMBER), None]),
    ("embedded-wrong-type", "embedded structure is a commit", "cddl", [T24(C0), sig("member")]),
    ("untagged", "entry bytes lack tag 24", "cddl", [enc(MEMBER), sig("member")]),
], provisional=PROV_SHARE, auto=("extra", "short"))
GRANT = [0, "vault-grant", SVID, 1, ANNA, AID, sealed_to("vault-grant", 48)]
add("VaultKeyGrant", "sharing", [("basic", "vault key for a member", GRANT)], [
    ("no-sender", "sender account is null (grants must be sender-authenticated)", "cddl", put(GRANT, [5], None)),
    ("sealed-flat", "kem_ct and sealed are not wrapped in SealedTo", "cddl", GRANT[:6] + GRANT[6]),
    ("sealed-not-a-key", "sealed is 64 bytes: a vault-key grant seals exactly the 32-byte VK (48 bytes with the "
     "tag, SCR-07 item 3)", "cddl", put(GRANT, [6, 1], P("kem", "sealed/vault-grant-64", 64))),
], provisional=PROV_SHARE)
add("SignedVaultKeyGrant", "sharing", [("basic", "grant signed by the sender's IK_sig", [T24(GRANT), sig("grant")])], [
    ("short-signature", "signature has the wrong length", "cddl", [T24(GRANT), sig("grant")[:96]]),
    ("embedded-wrong-type", "embedded structure is a member log entry", "cddl", [T24(MEMBER), sig("grant")]),
    ("embedded-float", "embedded grant contains a float", "encoding", [T24(GRANT + [FLOAT_1]), sig("grant")]),
], provisional=PROV_SHARE, auto=("extra", "short"))
CARD = [0, "contact-card", AID, H(enc(E_GENESIS)), GENESIS_PAYLOAD[1], GENESIS_PAYLOAD[2], 3, "Uli"]
add("ContactCard", "sharing", [("basic", "published card (for finding, not for trusting)", CARD)], [
    ("name-too-long", "display name is longer than 64 bytes", "cddl", put(CARD, [7], "x" * 65)),
    ("short-genesis-hash", "genesis hash is 16 bytes", "cddl", put(CARD, [3], bytes(16))),
], provisional=PROV_SHARE)
add("SignedContactCard", "sharing", [("basic", "card signed by the owner's IK_sig", [T24(CARD), sig("card")])], [
    ("signature-list", "signature is wrapped in a list", "cddl", [T24(CARD), [sig("card")]]),
    ("embedded-wrong-type", "embedded structure is a vault key grant", "cddl", [T24(GRANT), sig("card")]),
    ("card-not-embedded", "card is included as an array", "cddl", [CARD, sig("card")]),
], provisional=PROV_SHARE, auto=("extra", "short"))

# ------------------------------------------------------------------- api ----
add("EmptyBody", "api", [("empty", "empty map", {})], [
    ("empty-array", "an empty array is not an empty body", "cddl", []),
    ("null", "null is not an empty body", "cddl", None),
    ("zero-length", "a zero-length body is not valid CBOR", "encoding", b""),
    ("indefinite-empty-map", "indefinite-length empty map", "encoding", b"\xbf\xff"),
], n_enc=1)
ERR = {1: "HeadMoved", 2: None}
add("ErrorBody", "api", [("no-detail", "code without detail", ERR),
                         ("detail", "code with detail", {1: "TooLarge", 2: "commit exceeds 500 records"})], [
    ("empty-code", "code is empty", "cddl", {1: "", 2: None}),
    ("detail-missing", "detail key is missing (it must be present, possibly null)", "cddl", {1: "HeadMoved"}),
    ("numeric-code", "code is a number", "cddl", {1: 409, 2: None}),
], auto=("unknown",))
LIMITS = {1: 262144, 2: 500, 3: 8388608, 4: 104857600, 5: 9437184, 6: 4194304, 7: 10000, 8: 500}
add("ServerLimits", "api", [("defaults", "limits from protocol.md 2.4", LIMITS)], [
    ("negative", "a limit is negative", "cddl", put(LIMITS, [3], -1)),
    ("missing-chunk-size", "blob_chunk_bytes is missing", "cddl", drop(LIMITS, [6])),
], auto=("unknown", "type"))
SRV_PUB = sigpub("srv")
SERVER_INFO = {1: SERVER_ID, 2: SRV_PUB, 3: "0.1.0", 4: "0.1.0", 5: ["attachments", "events"], 6: LIMITS}
add("ServerInfoResponse", "api", [("basic", "server identity, versions, capabilities, limits", SERVER_INFO)], [
    ("short-server-id", "server_id is 16 bytes", "cddl", put(SERVER_INFO, [1], SERVER_ID[:16])),
    ("capability-number", "a capability is a number", "cddl", put(SERVER_INFO, [5], [1])),
    ("no-limits", "limits are missing", "cddl", drop(SERVER_INFO, [6])),
], auto=("unknown",))
HEALTH = {1: "ok", 2: "primary"}
add("HealthResponse", "api", [("primary", "healthy primary", HEALTH), ("standby", "standby", {1: "ok", 2: "standby"})], [
    ("unknown-status", "status is not defined", "cddl", {1: "up", 2: "primary"}),
    ("unknown-role", "role is not defined", "cddl", {1: "ok", 2: "leader"}),
], auto=("unknown", "drop"))

VG_ACCOUNT = {1: SAC0, 2: []}
VG_PERSONAL = {1: SC0, 2: []}
add("VaultGenesis", "api", [("with-record", "vault genesis with one record", {1: signed_commit(AC1), 2: [AREC]}),
                            ("empty", "empty personal vault", VG_PERSONAL)], [
    ("commit-unsigned", "commit is not wrapped with a signature", "cddl", {1: T24(AC0), 2: []}),
    ("records-null", "records is null", "cddl", {1: SAC0, 2: None}),
    ("not-genesis", "commit has counter 1", "rule:vault-genesis-counter-zero", {1: SC1, 2: [REC, REC2, REC_TOMB]}),
], auto=("unknown", "drop"), rules=["vault-genesis-counter-zero", "commit-*", "record-*"])
CREATE_ACCOUNT = {1: P("key", "invite-token", 32), 2: S_GENESIS, 3: PW_ENV, 4: KEY_ENV, 5: key("k-auth"),
                  6: VG_ACCOUNT, 7: VG_PERSONAL}
add("CreateAccountRequest", "api", [("basic", "account creation with genesis entry, envelopes and both vaults",
                                     CREATE_ACCOUNT)], [
    ("no-key-envelope", "key envelope is missing", "cddl", drop(CREATE_ACCOUNT, [4])),
    ("genesis-unsigned", "genesis entry has no signatures", "cddl", put(CREATE_ACCOUNT, [2, 1], [])),
    ("not-a-genesis-entry", "entry is a device_add, not a genesis", "rule:create-account-genesis", put(CREATE_ACCOUNT, [2], S_ADD)),
    ("short-invite-token", "invite token is 16 bytes", "cddl", put(CREATE_ACCOUNT, [1], bytes(16))),
    ("vault-genesis-chain-seq-1", "personal vault genesis commit names author_chain_seq 1, but at account creation "
     "the chain is only the genesis entry (seq 0)", "rule:create-account-genesis",
     put(CREATE_ACCOUNT, [7], {1: signed_commit(commit(0, ZERO32, [], [], [], chain_seq=1)), 2: []})),
    ("vault-genesis-other-device", "account vault genesis commit is authored by a device other than the first "
     "device of the genesis entry", "rule:create-account-genesis",
     put(CREATE_ACCOUNT, [6], {1: signed_commit(put(AC0, [7], DID2)), 2: []})),
    ("other-personal-vault", "the personal vault genesis creates another vault than the genesis entry names (SCR-22)",
     "rule:create-account-genesis",
     put(CREATE_ACCOUNT, [7], {1: signed_commit(commit(0, ZERO32, [], [], [], vault=R("vault-other"))), 2: []})),
], auto=("unknown",), rules=["create-account-genesis"])
add("CreateAccountResponse", "api", [("basic", "account id", {1: AID})], [
    ("short-id", "account_id is 15 bytes", "cddl", {1: AID[:15]}),
])
add("PairingCreateRequest", "api", [("basic", "mailbox id derived from the pairing secret", {1: PAIRING_ID})], [
    ("secret-sent", "the 20-byte pairing secret was sent instead of the 16-byte id", "cddl", {1: PS}),
])
HELLO = {1: NEW[1], 2: NEW[2], 3: NEW[3], 4: NEW[4], 5: NEW[5], 6: MAC}
add("PairingHello", "api", [("basic", "new device announces its keys", HELLO)], [
    ("no-mac", "mac is missing (keys would not be bound to the link holder)", "cddl", drop(HELLO, [6])),
    ("short-mac", "mac is 32 bytes", "cddl", put(HELLO, [6], MAC[:32])),
    ("short-kem-pub", "dk_kem_pub has the wrong length", "cddl", put(HELLO, [3], bytes(1568))),
    ("name-escape", "device name contains ESC (U+001B): the existing device shows it before the approval",
     "rule:device-name-text", put(HELLO, [4], "Phone\x1b]0;t\x07")),
], auto=("unknown",), rules=["device-name-text"])
HANDOVER = {1: DID, 2: KEMCT, 3: aead("handover", 400)}
HANDOVER_MAX = 62641
add("PairingHandover", "api", [("basic", "sealed hand-over from the existing device", HANDOVER),
                               ("largest", "largest sealed PairingPayload: 1024 vault heads with 8-byte counters "
                                "and chain seq 9999 give 62 625 bytes of plaintext, ct 62 641 (SCR-07 item 4)",
                                put(HANDOVER, [3, 2], P("aead", "ct/handover-largest", HANDOVER_MAX)))], [
    ("no-kem-ct", "kem_ct is missing", "cddl", drop(HANDOVER, [2])),
    ("sealed-bytes", "sealed payload is a bare byte string", "cddl", put(HANDOVER, [3], bytes(400))),
    ("sealed-too-large", "ciphertext is 62 642 bytes: enc(PairingPayload) is at most 62 625 bytes (1024 vault "
     "heads), so ct is at most 62 641 (SCR-07 item 4)", "cddl",
     put(HANDOVER, [3, 2], P("aead", "ct/handover-max", HANDOVER_MAX + 1))),
    ("sealed-too-small", "ciphertext is 172 bytes, below the smallest sealed PairingPayload (173)", "cddl",
     put(HANDOVER, [3, 2], P("aead", "ct/handover-min", 172))),
], auto=("unknown", "type"))
CONFIRM = {1: True, 2: P("mac", "pairing-confirm", 64)}
add("PairingConfirm", "api", [("accept", "the new device confirms the safety number (ADR 0124)", CONFIRM),
                              ("reject", "the new device rejects the safety number", put(CONFIRM, [1], False))], [
    ("no-mac", "mac is missing (a decision must be bound to the link holder and the hello)", "cddl",
     drop(CONFIRM, [2])),
    ("short-mac", "mac is 32 bytes", "cddl", put(CONFIRM, [2], CONFIRM[2][:32])),
    ("accept-as-text", "accept is the text \"yes\"", "cddl", put(CONFIRM, [1], "yes")),
], auto=("unknown",))
add("PairingStatusResponse", "api", [
    ("empty", "mailbox exists, nothing deposited yet", {1: None, 2: None}),
    ("hello", "hello deposited", {1: HELLO, 2: None}),
    ("complete", "hello and hand-over deposited", {1: HELLO, 2: HANDOVER}),
    ("confirmed", "hello and the new device's confirmation deposited; the existing device may hand over now "
     "(ADR 0124)", {1: HELLO, 2: None, 3: CONFIRM}),
    ("rejected", "the new device rejected the safety number; the existing device aborts",
     {1: HELLO, 2: None, 3: put(CONFIRM, [1], False)}),
    ("complete-confirmed", "hello, confirmation and hand-over deposited", {1: HELLO, 2: HANDOVER, 3: CONFIRM}),
], [
    ("hello-missing", "key 1 is missing (it must be present, possibly null)", "cddl", {2: None}),
    ("hello-false", "hello is false instead of null", "cddl", {1: False, 2: None}),
    ("handover-incomplete", "hand-over lacks the sealed payload", "cddl", {1: HELLO, 2: drop(HANDOVER, [3])}),
    ("confirm-null", "key 3 is null (it is absent until the new device decided)", "cddl",
     {1: HELLO, 2: None, 3: None}),
], auto=("unknown",))
BOOT = {1: [S_GENESIS, S_ADD, S_PWH], 2: PW_ENV, 3: KEY_ENV, 4: 2, 5: None}
add("BootstrapResponse", "api", [("basic", "chain page, both envelopes, head seq", BOOT),
                                 ("with-recovery", "chain up to recovery_set (after the rotation), recovery envelope present",
                                  {1: FULL[:9], 2: PW_ENV, 3: KEY_ENV1, 4: 8, 5: REC_ENV}),
                                 ("up-to-date", "after = head_seq: empty chain page with the current envelopes and "
                                  "head_seq (api.md 1.8, SCR-03)", put(BOOT, [1], []))], [
    ("chain-not-a-list", "chain page is a single entry, not a list", "cddl", put(BOOT, [1], S_GENESIS)),
    ("no-key-envelope", "key envelope is missing", "cddl", drop(BOOT, [3])),
    ("weak-kdf", "password envelope with KDF memory below the floor", "cddl", put(BOOT, [2, 3, 1], 4096)),
    ("old-ik-after-rotation", "chain from genesis where device_add_recovery after a rotation is signed by the old "
     "IK_sig", "rule:chain-current-ik", put(put(BOOT, [1], FULL[:-1] + [sign_with(E_ADDREC, [IK0])]), [4], 10)),
    ("head-below-page", "head_seq is below the last delivered entry", "rule:chain-head-hash", put(BOOT, [4], 1)),
], auto=("unknown",))
add("AuthChallengeRequest", "api", [("basic", "device asks for a nonce", {1: DID})], [
    ("account-and-device", "device_id is a list", "cddl", {1: [AID, DID]}),
])
NONCE = R("nonce", 32)
add("AuthChallengeResponse", "api", [("basic", "32-byte nonce", {1: NONCE})], [
    ("short-nonce", "nonce is 16 bytes", "cddl", {1: NONCE[:16]}),
])
AUTH_DEV = {1: DID, 2: NONCE, 3: sig("auth")}
add("AuthDeviceRequest", "api", [("basic", "signed challenge", AUTH_DEV)], [
    ("short-signature", "signature has the wrong length", "cddl", put(AUTH_DEV, [3], sig("auth")[:96])),
    ("no-nonce", "nonce is missing", "cddl", drop(AUTH_DEV, [2])),
], auto=("unknown", "type"))
TOKEN = {1: P("key", "token", 32), 2: 900}
add("AuthDeviceResponse", "api", [("basic", "session token, 15 minutes", TOKEN)], [
    ("short-token", "token is 16 bytes", "cddl", put(TOKEN, [1], bytes(16))),
    ("expiry-text", "expires_in is text", "cddl", put(TOKEN, [2], "900")),
], auto=("unknown", "drop"))
EK = {1: AID, 2: key("k-auth")}
add("AuthEmergencyKitRequest", "api", [("basic", "account id and K_auth", EK)], [
    ("short-k-auth", "k_auth is 16 bytes", "cddl", put(EK, [2], bytes(16))),
    ("password-sent", "a text password was sent instead of k_auth", "cddl", put(EK, [2], "hunter2")),
], auto=("unknown", "drop"))
ENROLL = {1: P("key", "enroll-token", 32), 2: 300}
add("AuthEmergencyKitResponse", "api", [("basic", "enroll token, 5 minutes", ENROLL)], [
    ("long-token", "token is 64 bytes", "cddl", put(ENROLL, [1], bytes(64))),
    ("no-expiry", "expires_in is missing", "cddl", drop(ENROLL, [2])),
], auto=("unknown", "type"))
add("AuthIdentityChallengeRequest", "api", [("basic", "ask for a nonce for an identity login", {1: AID})], [
    ("device-id-list", "account_id is a list", "cddl", {1: [AID]}),
])
RECOVERY_AUTH = P("key", "recovery-auth", 32)
ID_AUTH = {1: AID, 2: R("nonce", 32), 3: sig("auth-identity"), 4: RECOVERY_AUTH}
add("AuthIdentityRequest", "api", [("basic", "nonce signed by the current IK_sig", ID_AUTH)], [
    ("no-signature", "signature is missing", "cddl", drop(ID_AUTH, [3])),
    ("k-auth-instead", "a k_auth value is sent instead of a signature", "cddl", put(ID_AUTH, [3], key("k-auth"))),
    ("no-recovery-auth", "recovery_auth is missing: an IK_sig signature alone must not enrol a device (a revoked "
     "device holds the current IK_sig)", "cddl", drop(ID_AUTH, [4])),
], auto=("unknown", "drop"))
QUOTA = {1: 1048576, 2: 1073741824}
add("Quota", "api", [("basic", "used and limit in bytes", QUOTA)], [
    ("negative-used", "used_bytes is negative", "cddl", {1: -1, 2: 10}),
    ("limit-null", "limit is null", "cddl", {1: 1, 2: None}),
], auto=("unknown", "drop"))
VINFO = {1: VID, 2: "personal", 3: [2, H(enc(C2))], 4: 0}
add("VaultInfo", "api", [("personal", "personal vault at counter 2", VINFO)], [
    ("unknown-kind", "vault kind is not defined", "cddl", put(VINFO, [2], "team")),
    ("head-as-map", "head is a map", "cddl", put(VINFO, [3], {1: 2, 2: bytes(32)})),
], auto=("unknown", "drop"))
ACCOUNT = {1: AID, 2: [10, H(enc(E_ADDREC))], 3: [{1: AVID, 2: "account", 3: [0, H(enc(AC0))], 4: 0}, VINFO], 4: QUOTA}
add("AccountResponse", "api", [("basic", "chain head, two vaults, quota", ACCOUNT)], [
    ("no-chain-head", "chain head is missing", "cddl", drop(ACCOUNT, [2])),
    ("vault-without-head", "a vault lacks its head", "cddl", put(ACCOUNT, [3], [drop(VINFO, [3])])),
], auto=("unknown", "type"))
CHAIN_LIST = {1: [S_ADD, S_PWH], 2: [2, H(enc(E_PWH))]}
FULL_LIST = {1: FULL, 2: [E_ADDREC[3], H(enc(E_ADDREC))]}
G = (lambda: ("genesis", GENESIS_PAYLOAD, DID, [IK0, DEVPUB[DID]]))()
ADD2 = ("device_add", cert(2, "Browser", "extension-firefox"), DID, [DEVPUB[DID]])
ROTB1 = ("rotation_begin", {1: 1, 2: [DID], 3: HEADS}, DID, [DEVPUB[DID]])
ROT1 = ("identity_rotate", {1: IK1, 2: kempub("ik2"), 3: H(enc(PW_ENV)), 4: H(enc(KEY_ENV1)), 5: 1,
                            6: root_hash(VR1, 1)}, DID,
        [DEVPUB[DID], IK0, IK1])
ROTE1 = ("rotation_end", {1: 1}, DID, [DEVPUB[DID]])
ROTB_BOTH = ("rotation_begin", {1: 1, 2: sorted([DID, DID2]), 3: HEADS}, DID, [DEVPUB[DID]])
ROTB2 = ("rotation_begin", {1: 2, 2: [DID], 3: HEADS}, DID, [DEVPUB[DID]])
ROT2_PAYLOAD = {1: IK2, 2: kempub("ik3"), 3: H(enc(PW_ENV)), 4: H(enc(KEY_ENV1)), 5: 2,
                6: root_hash(vault_root(key("urk-new-2"), 2), 2)}
ROT2 = ("identity_rotate", ROT2_PAYLOAD, DID, [DEVPUB[DID], IK1, IK2])
TWO_ROT = build_chain([G, ROTB1, ROT1, ROTE1, ROTB2, ROT2])
REPLACED_ROT = build_chain([G, ROTB1, ROT1, ROTB2, ROT2, ("rotation_end", {1: 2}, DID, [DEVPUB[DID]])])


def rename(i, name, signer=None, pub=None):
    """A device_rename step for device i (SCR-10), by default signed by that device."""
    d, who = R("device-%d" % i), R("device-%d" % (signer or i))
    return ("device_rename", {1: d, 2: name}, who, [DEVPUB[R("device-%d" % pub)] if pub else DEVPUB[who]])


def chain_list(entries):
    last = entries[-1][0].value
    return {1: entries, 2: [last[3], H(enc(last))]}


SIG_LINK = [S_GENESIS, sign_with(put(E_ADD, [4], H(enc(S_GENESIS))), [DEVPUB[DID]])]
add("ChainListResponse", "api", [("two-entries", "entries after seq 0", CHAIN_LIST),
                                 ("up-to-date", "no new entries", {1: [], 2: [2, H(enc(E_PWH))]}),
                                 ("full-chain", "whole sample chain from genesis: revoke, rotation, recovery enrolment "
                                  "signed by the new IK_sig", FULL_LIST),
                                 ("two-rotations", "second identity_rotate: old-IK signature by the IK of the first "
                                  "rotation", chain_list(TWO_ROT)),
                                 ("begin-replaces-open", "a second rotation pair starts before rotation_end of the first "
                                  "and replaces it (SCR-22)", chain_list(REPLACED_ROT)),
                                 ("revoke-by-rotation", "rotation after a revocation: rotation_begin itself revokes "
                                  "device 2 (no separate device_revoke); a device is added during re-encryption",
                                  chain_list(build_chain([G, ADD2, ROTB1, ROT1,
                                                          ("device_add", cert(4, "New phone", "android"), DID,
                                                           [DEVPUB[DID]]), ROTE1]))),
                                 ("page-starts-with-rotate", "a page after seq 0 that starts with identity_rotate: it "
                                  "pairs with the rotation_begin of the previous page (allowed)",
                                  chain_list(build_chain([G, ROTB1, ROT1, ROTE1])[2:])),
                                 ("device-rename", "both devices rename themselves, device 2 twice; the second time "
                                  "during a rotation in which it stays (SCR-10)",
                                  chain_list(build_chain([G, ADD2, rename(2, "Work browser"), rename(1, "Office laptop"),
                                                          ROTB_BOTH, ROT1, rename(2, "Home browser"), ROTE1])))], [
    ("rename-other-device", "device 1 renames device 2 (only a device names itself, SCR-10)",
     "rule:chain-rename-self", chain_list(build_chain([G, ADD2, rename(2, "Old phone", signer=1)]))),
    ("rename-forged-signer", "device_rename names device 2 as signer but is signed by device 1's key",
     "rule:chain-signature", chain_list(build_chain([G, ADD2, rename(2, "Old phone", pub=1)]))),
    ("revoked-device-renames", "a revoked device renames itself", "rule:chain-signer-valid",
     chain_list(build_chain([G, ADD2, ("device_revoke", {1: DID2, 2: {}}, DID, [DEVPUB[DID]]),
                             rename(2, "Back again")]))),
    ("excluded-device-renames", "device 2 was left off rotation_begin.remaining and renames itself",
     "rule:chain-signer-valid", chain_list(build_chain([G, ADD2, ROTB1, ROT1, rename(2, "Back again")]))),
    ("old-ik-after-rotation", "device_add_recovery after identity_rotate is signed by the genesis IK_sig instead of "
     "the current one", "rule:chain-current-ik",
     chain_list(FULL[:-1] + [sign_with(E_ADDREC, [IK0])])),
    ("second-rotation-old-genesis-ik", "second identity_rotate: old-IK signature by the genesis IK instead of the "
     "current IK", "rule:chain-current-ik",
     chain_list(build_chain([G, ROTB1, ROT1, ROTE1, ROTB2,
                             ("identity_rotate", ROT2_PAYLOAD, DID, [DEVPUB[DID], IK0, IK2])]))),
    ("excluded-device-adds", "device 2 was left off rotation_begin.remaining and still signs a device_add after "
     "the rotation pair (only this rule is broken, ADR 0528 item 4)", "rule:chain-signer-valid",
     chain_list(build_chain([G, ADD2, ROTB1, ROT1, ("device_add", cert(4, "Forged", "cli"), DID2, [DEVPUB[DID2]])]))),
    ("excluded-device-revokes", "device 2 was left off rotation_begin.remaining and signs a device_revoke after "
     "the rotation pair", "rule:chain-signer-valid",
     chain_list(build_chain([G, ADD2, ROTB1, ROT1,
                             ("device_revoke", {1: DID, 2: {}}, DID2, [DEVPUB[DID2]])]))),
    ("revoked-device-signs", "a revoked device signs a security_state entry", "rule:chain-signer-valid",
     chain_list(build_chain([G, ADD2, ("device_revoke", {1: DID2, 2: {}}, DID, [DEVPUB[DID]]),
                             ("security_state", {1: 0, 2: 0}, DID2, [DEVPUB[DID2]])]))),
    ("revoked-id-readded", "a revoked device_id is added again", "rule:chain-device-unique",
     chain_list(build_chain([G, ADD2, ("device_revoke", {1: DID2, 2: {}}, DID, [DEVPUB[DID]]), ADD2]))),
    ("rotate-without-begin", "identity_rotate without rotation_begin", "rule:chain-rotation-order",
     chain_list(build_chain([G, ROT1]))),
    ("rotate-other-signer", "identity_rotate after rotation_begin is signed by another remaining device",
     "rule:chain-rotation-order",
     chain_list(build_chain([G, ADD2, ROTB_BOTH, ("identity_rotate", ROT1[1], DID2, [DEVPUB[DID2], IK0, IK1])]))),
    ("begin-is-head", "the chain head is a rotation_begin without its identity_rotate (rekey is atomic)",
     "rule:chain-rotation-order", chain_list(build_chain([G, ROTB1]))),
    ("entry-between-begin-and-rotate", "a security_state entry between rotation_begin and identity_rotate",
     "rule:chain-rotation-order",
     chain_list(build_chain([G, ROTB1, ("security_state", {1: 0, 2: 0}, DID, [DEVPUB[DID]]), ROT1]))),
    ("begin-skips-epoch", "rotation_begin and its identity_rotate announce epoch 2 while the account is at epoch 0 "
     "(the pair itself is intact: only the history part of the rule is broken, ADR 0528 item 4)",
     "rule:chain-rotation-order",
     chain_list(build_chain([G, ("rotation_begin", {1: 2, 2: [DID], 3: HEADS}, DID, [DEVPUB[DID]]),
                             ("identity_rotate", {**ROT1[1], 5: 2}, DID, [DEVPUB[DID], IK0, IK1])]))),
    ("end-before-rotate", "rotation_end without any rotation (history part only)", "rule:chain-rotation-order",
     chain_list(build_chain([G, ROTE1]))),
    ("end-wrong-epoch", "rotation_end names epoch 2 after the pair of epoch 1 (history part only)",
     "rule:chain-rotation-order", chain_list(build_chain([G, ROTB1, ROT1, ("rotation_end", {1: 2}, DID,
                                                                         [DEVPUB[DID]])]))),
    ("remaining-unknown-device", "rotation_begin lists a device that is not in the chain (history part only)",
     "rule:chain-rotation-order",
     chain_list(build_chain([G, ("rotation_begin", {1: 1, 2: sorted([DID, DID3]), 3: HEADS}, DID, [DEVPUB[DID]]),
                             ROT1]))),
    ("signer-not-remaining", "the signer of rotation_begin leaves itself off remaining (history part only)",
     "rule:chain-rotation-order",
     chain_list(build_chain([G, ADD2, ("rotation_begin", {1: 1, 2: [DID2], 3: HEADS}, DID, [DEVPUB[DID]]), ROT1]))),
    ("end-of-replaced-rotation", "rotation_end names epoch 1 after a second pair replaced that rotation (history part "
     "only)", "rule:chain-rotation-order",
     chain_list(build_chain([G, ROTB1, ROT1, ROTB2, ROT2, ROTE1]))),
    ("unpaired-begin-later-page", "a page after seq 0: rotation_begin is followed by a security_state entry, not "
     "by its identity_rotate (a page rule: checked on every page, ADR 0528 item 7)", "rule:chain-rotation-order",
     chain_list(build_chain([G, ADD2, ROTB1, ("security_state", {1: 0, 2: 0}, DID, [DEVPUB[DID]])])[1:])),
    ("recovery-during-rotation", "device_add_recovery between rotation_begin and identity_rotate (rekey is one "
     "atomic step)", "rule:chain-rotation-order",
     chain_list(build_chain([G, ROTB1, ("device_add_recovery", cert(4, "Forged", "cli"), None, [IK0])]))),
    ("revoke-unknown-device", "device_revoke names a device that is not in the chain", "rule:chain-revoke-target",
     chain_list(build_chain([G, ("device_revoke", {1: DID3, 2: {}}, DID, [DEVPUB[DID]])]))),
    ("wrong-device-key", "device_add signed with another device's key", "rule:chain-signature",
     chain_list(build_chain([G, ("device_add", cert(2, "Browser", "extension-firefox"), DID, [DEVPUB[DID2]])]))),
    ("signature-in-hash-link", "prev_hash is computed over the signed wrapper instead of the embedded entry",
     "rule:chain-page-linked", chain_list(SIG_LINK)),
    ("head-hash-over-signed", "head hash covers the signed wrapper (signatures are not strongly unforgeable)",
     "rule:chain-head-hash", put(FULL_LIST, [2, 1], H(enc(FULL[-1])))),
    ("bare-entries", "entries are not signed wrappers", "cddl", put(CHAIN_LIST, [1], [E_ADD])),
    ("no-head", "head is missing", "cddl", drop(CHAIN_LIST, [2])),
    ("entry-signature-missing", "an entry has an empty signature list", "cddl", put(CHAIN_LIST, [1, 0, 1], [])),
], auto=("unknown",))
add("ChainAppendRequest", "api", [("device-add", "append a device_add entry", {1: S_ADD}),
                                  ("recovery", "device_add_recovery sent with an enroll token", {1: S_ADDREC}),
                                  ("device-revoke", "append a device_revoke entry (ADR 0528 item 8)",
                                   {1: signed(E_REVOKE)}),
                                  ("security-state", "append a security_state entry", {1: signed(E_SEC)}),
                                  ("recovery-revoke", "append a recovery_revoke entry", {1: signed(E_RECREV)}),
                                  ("rotation-end", "append a rotation_end entry", {1: signed(E_ROTE)}),
                                  ("device-rename", "append a device_rename entry (SCR-10)", {1: S_RENAME})], [
    ("rename-other-device", "device_rename of another device than the signer", "rule:chain-rename-self",
     {1: sign_with(put(E_RENAME, [6, 1], DID2), [DEVPUB[DID]])}),
    ("rename-newline", "device_rename to a name with a line feed", "rule:device-name-text",
     {1: sign_with(put(E_RENAME, [6, 2], "x\n00000000  Phone"), [DEVPUB[DID]])}),
    ("add-name-escape", "device_add with ESC in the device name", "rule:device-name-text",
     {1: sign_with(put(E_ADD, [6, 4], "Phone\x1b[2K"), [DEVPUB[DID]])}),
    ("bare-entry", "entry is not signed", "cddl", {1: E_ADD}),
    ("entry-list", "more than one entry", "cddl", {1: [S_ADD, S_PWH]}),
    ("pw-envelope-hash", "pw_envelope_hash travels with its envelope (PUT /v1/account/envelope)",
     "rule:chain-append-type", {1: S_PWH}),
    ("identity-rotate", "identity_rotate is appended only by PUT /v1/account/rekey", "rule:chain-append-type",
     {1: S_ROT}),
    ("genesis", "genesis is appended only by POST /v1/accounts", "rule:chain-append-type", {1: S_GENESIS}),
    ("recovery-set", "recovery_set travels with its envelope (PUT /v1/account/recovery)", "rule:chain-append-type",
     {1: signed(E_RECSET)}),
    ("rotation-begin", "rotation_begin is appended only together with identity_rotate by PUT /v1/account/rekey",
     "rule:chain-append-type", {1: signed(E_ROTB)}),
], auto=("unknown", "drop"), rules=["chain-append-type", "chain-rename-self", "device-name-text"])
add("ChainAppendResponse", "api", [("basic", "accepted seq", {1: 1})], [
    ("seq-over-limit", "seq exceeds the chain limit", "cddl", {1: 10000}),
    ("seq-is-map", "seq is a map with an integer key (the pinned cddl tool accepts it as a uint; validate.py's "
     "shadow check refuses it, ADR 0528 item 5)", "cddl", {1: {1: 1}}),
    ("seq-tag24", "seq is wrapped in tag 24 (the pinned cddl tool ignores the tag; validate.py's shadow check "
     "refuses it, ADR 0528 item 5)", "cddl", {1: T24(1)}),
])
ENV_UPDATE = {1: PW_ENV, 2: key("k-auth-2"), 3: S_PWH}
add("EnvelopeUpdateRequest", "api", [("basic", "password change", ENV_UPDATE)], [
    ("no-chain-entry", "chain entry is missing (envelope would not be anchored)", "cddl", drop(ENV_UPDATE, [3])),
    ("wrong-entry-type", "chain entry is a device_add, not pw_envelope_hash", "rule:envelope-update-entry", put(ENV_UPDATE, [3], S_ADD)),
    ("hash-mismatch", "pw_envelope_hash in the entry does not match the envelope", "rule:envelope-update-entry",
     put(ENV_UPDATE, [1, 5], T0 + 1)),
], auto=("unknown", "type"), rules=["envelope-update-entry"])
S_RECSET = signed(E_RECSET)
REC_UPDATE = {1: REC_ENV, 2: S_RECSET, 3: RECOVERY_AUTH}
add("RecoveryUpdateRequest", "api", [("basic", "recovery envelope with its recovery_set entry", REC_UPDATE)], [
    ("no-entry", "chain entry is missing (envelope would not be anchored)", "cddl", drop(REC_UPDATE, [2])),
    ("no-recovery-auth", "recovery_auth is missing (the identity login could not be gated)", "cddl",
     drop(REC_UPDATE, [3])),
    ("wrong-entry-type", "chain entry is pw_envelope_hash, not recovery_set", "rule:recovery-update-entry",
     put(REC_UPDATE, [2], S_PWH)),
    ("hash-mismatch", "recovery_set hash does not match the envelope", "rule:recovery-update-entry",
     put(REC_UPDATE, [1, 3], T0 + 1)),
], auto=("unknown", "type"), rules=["recovery-update-entry"])
RESTORE = {1: [FULL[5], FULL[6], FULL[7]], 2: PW_ENV, 3: KEY_ENV1}
add("RestoreUploadRequest", "api", [
    ("rotation-pair", "rotation pair and rotation_end with the envelopes identity_rotate names", RESTORE),
    ("password-change", "one pw_envelope_hash entry with its envelope", {1: [FULL[2]], 2: PW_ENV}),
    ("recovery-set", "recovery_set with its envelope", {1: [FULL[8]], 4: REC_ENV}),
    ("no-envelopes", "a single security_state entry needs no envelope", {1: [FULL[3]]}),
    ("device-rename", "a device_rename entry needs no envelope (SCR-10)", {1: [S_RENAME]}),
], [
    ("pair-split", "rotation_begin without its identity_rotate", "rule:restore-upload", {1: [FULL[5]]}),
    ("rotate-without-begin", "identity_rotate without its rotation_begin", "rule:restore-upload",
     {1: [FULL[6], FULL[7]], 2: PW_ENV, 3: KEY_ENV1}),
    ("key-envelope-mismatch", "key envelope is not the one identity_rotate names", "rule:restore-envelope",
     put(RESTORE, [3], KEY_ENV)),
    ("key-envelope-missing", "identity_rotate is uploaded but its key envelope is not", "rule:restore-envelope",
     drop(RESTORE, [3])),
    ("unnamed-envelope", "a password envelope that no uploaded entry names", "rule:restore-envelope",
     {1: [FULL[3]], 2: PW_ENV}),
    ("k-auth-unauthenticated", "k_auth inside the token-less restore upload (anyone holding the signed entries "
     "could set it; it goes in VerifierUpdateRequest with a token)", "cddl", {**RESTORE, 5: key("k-auth-restore")}),
    ("entries-not-consecutive", "uploaded entries have a gap", "rule:chain-page-linked",
     {1: [FULL[2], FULL[4]], 2: PW_ENV}),
    ("two-accounts", "the second entry links to the first but belongs to another account", "rule:chain-page-linked",
     {1: [FULL[3], sign_with(put(E_REVOKE, [2], R("other-account")), [DEVPUB[DID]])]}),
    ("empty", "no entries", "cddl", {1: []}),
], auto=("unknown",), rules=["restore-upload", "restore-envelope", "chain-page-linked"])
VERIFY = {1: key("k-auth-restore"), 3: H(enc(PW_ENV))}
VERIFY2 = {1: VERIFY[1], 2: RECOVERY_AUTH, 3: VERIFY[3], 4: H(enc(REC_ENV))}
add("VerifierUpdateRequest", "api", [
    ("k-auth", "fresh k_auth after the password prompt, with the hash of the envelope it belongs to", VERIFY),
    ("both", "k_auth and the re-entered recovery_auth, each with its envelope", VERIFY2),
], [
    ("empty", "neither verifier", "rule:verifier-update", {}),
    ("no-envelope", "k_auth without the envelope it belongs to: a device of another branch could close the kit "
     "login (SCR-23)", "rule:verifier-update", drop(VERIFY, [3])),
    ("no-recovery-envelope", "recovery_auth without the envelope it belongs to", "rule:verifier-update",
     drop(VERIFY2, [4])),
    ("envelope-alone", "an envelope hash without a verifier", "rule:verifier-update", drop(VERIFY, [1])),
    ("short-k-auth", "k_auth is 16 bytes", "cddl", put(VERIFY, [1], VERIFY[1][:16])),
    ("recovery-code-itself", "the raw recovery code is sent as text instead of recovery_auth", "cddl",
     put(VERIFY2, [2], "ABCD-EFGH")),
], auto=("unknown",), rules=["verifier-update"])
RECONCILE = {1: CHAIN_LIST[2], 2: HEADS}
add("ReconcileRequest", "api", [
    ("basic", "the chain head and vault heads a device has verified", RECONCILE),
    ("no-vaults", "a device that holds no vault yet", {1: CHAIN_LIST[2], 2: {}}),
    ("finish", "a person ends the phase; every device has reported (SCR-20)", put(RECONCILE, [3], [])),
    ("finish-without", "a person ends the phase without a lost device (SCR-20)", put(RECONCILE, [3], [DID2])),
], [
    ("finish-flag", "the devices to go without are a flag", "cddl", put(RECONCILE, [3], True)),
    ("no-vault-heads", "vault heads are missing (must be present, possibly empty)", "cddl", drop(RECONCILE, [2])),
    ("short-vault-id", "a vault id has 15 bytes", "encoding", {1: CHAIN_LIST[2], 2: {VID[:15]: [3, bytes(32)]}}),
    ("head-is-counter", "a vault head without its hash", "cddl", {1: CHAIN_LIST[2], 2: {VID: 1}}),
], auto=("unknown", "drop"))
RPHASE = {1: [DID2], 2: T0}
add("ReconcileResponse", "api", [
    ("open", "no restore phase", {1: False, 2: True, 3: False}),
    ("restoring", "the account is in the restore phase and waits for a device", {1: True, 2: True, 3: True, 4: RPHASE}),
], [
    ("number", "restoring is 0 instead of false", "cddl", {1: 0, 2: True, 3: False}),
], auto=("unknown", "drop"))
add("RestorePhase", "api", [
    ("waiting", "one device is missing", RPHASE),
    ("complete", "every known device has reported; the backup does not say when it was made", {1: []}),
], [
    ("short-device-id", "a device id has 15 bytes", "cddl", {1: [DID2[:15]]}),
], auto=("unknown",))
DGRANT = {1: DID, 2: sealed_to("rekey")}
add("DeviceGrant", "api", [("basic", "rotation grant for a remaining device", DGRANT)], [
    ("grant-bytes", "grant is a bare byte string", "cddl", put(DGRANT, [2], bytes(200))),
    ("short-kem-ct", "kem_ct has the wrong length", "cddl", put(DGRANT, [2, 0], bytes(32))),
    ("sealed-too-short", "sealed is 115 bytes: enc(RekeyGrant) is 100 to 104 bytes, so sealed is 116 to 120 "
     "(SCR-07 item 3)", "cddl", put(DGRANT, [2, 1], P("kem", "sealed/rekey-115", 115))),
    ("sealed-too-long", "sealed is 121 bytes (a rotation grant seals at most 104 bytes)", "cddl",
     put(DGRANT, [2, 1], P("kem", "sealed/rekey-121", 121))),
], auto=("unknown", "drop"))
RK_CHAIN = build_chain([G, ADD2, ROTB_BOTH, ROT1])
RK_GRANT = {1: DID2, 2: sealed_to("rekey")}
REKEY = {1: RK_CHAIN[2], 2: RK_CHAIN[3], 3: PW_ENV, 4: KEY_ENV1, 5: key("k-auth-3"), 6: [RK_GRANT]}
add("RekeyRequest", "api", [
    ("basic", "rotation_begin and identity_rotate in one atomic request, grant for the other remaining device", REKEY),
    ("only-signer-remains", "the signer is the only remaining device: no grants",
     {**REKEY, 1: FULL[5], 2: FULL[6], 6: []}),
], [
    ("no-grants-key", "grants are missing (must be present, possibly empty)", "cddl", drop(REKEY, [6])),
    ("no-rotation-begin", "rotation_begin is missing (rekey must carry both entries)", "cddl", drop(REKEY, [1])),
    ("entries-swapped", "first entry is identity_rotate, second rotation_begin", "rule:rekey-entry",
     {**REKEY, 1: RK_CHAIN[3], 2: RK_CHAIN[2]}),
    ("not-adjacent", "identity_rotate does not directly follow rotation_begin (grants match its remaining)",
     "rule:rekey-atomic", {**REKEY, 1: FULL[5], 2: RK_CHAIN[3], 6: []}),
    ("rotate-under-signed", "identity_rotate with one signature", "cddl", put(REKEY, [2, 1], RK_CHAIN[3][1][:1])),
    ("epoch-mismatch", "key envelope epoch differs from the epoch in identity_rotate", "rule:rekey-entry",
     put(REKEY, [4, 3], 7)),
    ("grant-missing", "no grant for the other remaining device", "rule:rekey-grants", put(REKEY, [6], [])),
    ("grant-for-excluded", "a grant for a device that is not in remaining", "rule:rekey-grants",
     put(REKEY, [6], [{1: DID3, 2: sealed_to("rekey")}])),
], auto=("unknown",), rules=["rekey-entry", "rekey-atomic", "rekey-grants"])
SGRANT = {1: 1, 2: sealed_to("rekey")}
add("StoredGrant", "api", [("basic", "grant for epoch 1", SGRANT)], [
    ("epoch-too-large", "epoch does not fit u32", "cddl", put(SGRANT, [1], 1 << 32)),
    ("no-grant", "grant is missing", "cddl", drop(SGRANT, [2])),
    ("sealed-generic-size", "sealed is 4096 bytes: within the generic SealedTo bound but not a rotation grant "
     "(SCR-07 item 3)", "cddl", put(SGRANT, [2, 1], P("kem", "sealed/rekey-4096", 4096))),
], auto=("unknown",))
add("GrantsResponse", "api", [("none", "no grant waiting", {1: None}), ("grant", "a grant is waiting", {1: SGRANT})], [
    ("grant-list", "grant is a list", "cddl", {1: [SGRANT]}),
    ("empty", "key 1 is missing", "cddl", {}),
], auto=("unknown",))
DINFO = {1: DID, 2: "Laptop", 3: "cli", 4: T0, 5: False}
add("DeviceInfo", "api", [("active", "active device", DINFO),
                          ("revoked", "revoked device never seen", {1: DID2, 2: "Old phone", 3: "android", 4: None, 5: True})], [
    ("revoked-number", "revoked is a number", "cddl", put(DINFO, [5], 0)),
    ("no-name", "name is missing", "cddl", drop(DINFO, [2])),
    ("name-tag24", "name is a tag-24 item around an encoded text (the pinned cddl tool ignores the tag; "
     "validate.py's shadow check refuses it, ADR 0528 item 5)", "cddl", put(DINFO, [2], T24("Laptop"))),
    ("name-bidi-override", "name contains the right-to-left override (U+202E)", "rule:device-name-text",
     put(DINFO, [2], "Laptop\u202e")),
], auto=("unknown",), rules=["device-name-text"])
add("DevicesResponse", "api", [("basic", "one device", {1: [DINFO]})], [
    ("device-ids-only", "list holds bare ids", "cddl", {1: [DID]}),
])
CREATE_VAULT = {1: "personal", 2: SC0, 3: []}
add("CreateVaultRequest", "api", [("basic", "new empty personal vault", CREATE_VAULT)], [
    ("account-kind", "kind account cannot be created (exists exactly once, from account creation)", "cddl",
     put(CREATE_VAULT, [1], "account")),
    ("not-genesis", "commit has counter 1", "rule:vault-genesis-counter-zero", {1: "personal", 2: SC1, 3: [REC, REC2, REC_TOMB]}),
    ("no-records-key", "records key is missing", "cddl", drop(CREATE_VAULT, [3])),
], auto=("unknown",), rules=["vault-genesis-counter-zero", "commit-*", "record-*"])
COMMITS = {1: [SC1, SC2], 2: [REC, REC2, REC_BIG], 3: [2, H(enc(C2))]}
add("CommitsResponse", "api", [("two-commits", "commits 1 and 2 with their current records", COMMITS),
                               ("up-to-date", "nothing new", {1: [], 2: [], 3: [2, H(enc(C2))]})], [
    ("bare-commit", "a commit is not signed", "cddl", put(COMMITS, [1], [T24(C1)])),
    ("no-head", "head is missing", "cddl", drop(COMMITS, [3])),
    ("counter-gap", "commits are not consecutive (1 then 1); the records are those of commit 1",
     "rule:commits-consecutive", {**put(COMMITS, [1], [SC1, SC1]), 2: [REC, REC2, REC_TOMB]}),
    ("record-unpadded", "a record body is not padded to a step", "rule:record-padding-step",
     put(COMMITS, [2, 0, 9, 2], P("aead", "b", 700))),
    ("head-hash-over-signed", "head hash covers the signed commit wrapper", "rule:commits-head-hash",
     put(COMMITS, [3, 1], H(enc(SC2)))),
    ("parent-hash-over-signed", "parent_hash of commit 2 covers the signed wrapper of commit 1",
     "rule:commits-consecutive", {1: [SC1, signed_commit(put(C2, [4], H(enc(SC1))))], 2: [REC, REC2, REC_BIG],
                                  3: [2, H(enc(put(C2, [4], H(enc(SC1)))))]}),
    ("latest-record-missing", "the record of an item's latest op is missing", "rule:commits-records-complete",
     put(COMMITS, [2], [REC, REC2])),
    ("foreign-record", "a record matches no op of the delivered commits", "rule:commits-records-match",
     put(COMMITS, [2], [REC, REC2, REC_BIG, AREC])),
    ("too-many-records", "501 records in one response", "cddl", put(COMMITS, [2], [REC] * 501)),
], auto=("unknown",), rules=["commits-consecutive", "commits-head-hash", "commits-records-*", "commit-*", "record-*"])
SNAP = {1: SC2, 2: sorted([REC, REC2, REC_BIG], key=lambda r: r[3]), 3: None}
add("SnapshotResponse", "api", [("last-page", "final page", SNAP),
                                ("first-page", "page with cursor: next is the item id of the last record delivered "
                                 "(exclusive cursor, api.md 1.8)", {1: SC2, 2: SNAP[2][:2], 3: SNAP[2][1][3]}),
                                ("empty-vault", "vault without records: one empty page", {1: SC0, 2: [], 3: None})], [
    ("no-head-commit", "head commit is missing", "cddl", drop(SNAP, [1])),
    ("cursor-inclusive", "next names the first record not delivered (inclusive reading) instead of the last one "
     "delivered", "rule:snapshot-cursor", {1: SC2, 2: SNAP[2][:2], 3: SNAP[2][2][3]}),
    ("cursor-without-records", "next is set on a page without records", "rule:snapshot-cursor",
     {1: SC2, 2: [], 3: SNAP[2][0][3]}),
    ("cursor-number", "next cursor is a number", "cddl", put(SNAP, [3], 2)),
    ("records-unsorted", "records are not sorted by item_id", "rule:snapshot-records-sorted", put(SNAP, [2], list(reversed(SNAP[2])))),
    ("too-many-records", "501 records on one page", "cddl", put(SNAP, [2], [REC] * 501)),
], auto=("unknown",), rules=["snapshot-records-sorted", "snapshot-cursor", "commit-*", "record-*"])
PUSH = {1: SC1, 2: [REC, REC2, REC_TOMB]}
add("CommitPushRequest", "api", [("basic", "commit 1 with its three records", PUSH)], [
    ("no-records-key", "records key is missing", "cddl", drop(PUSH, [2])),
    ("record-not-in-ops", "a record is sent that no op refers to", "rule:push-records-match-ops", put(PUSH, [2], [REC, REC2, REC_TOMB, REC_BIG])),
    ("record-missing", "an op has no record", "rule:push-records-match-ops", put(PUSH, [2], [REC, REC2])),
    ("record-hash-mismatch", "a record differs from the hash in ops", "rule:push-records-match-ops",
     put(PUSH, [2, 0, 9, 2], P("aead", "other-body", 528))),
    ("unsigned-commit", "commit is not signed", "cddl", put(PUSH, [1], T24(C1))),
], auto=("unknown",), rules=["push-records-match-ops", "commit-*", "record-*"])
add("CommitPushResponse", "api", [("basic", "new head", {1: [1, H(enc(C1))]})], [
    ("head-counter-only", "head lacks the hash", "cddl", {1: [1]}),
])
add("RecordResponse", "api", [("basic", "one base record", {1: REC})], [
    ("record-list", "more than one record", "cddl", {1: [REC, REC2]}),
    ("record-header-only", "record without its sealed parts", "cddl", {1: REC[:8]}),
    ("base-not-below-revision", "record with base_revision >= revision", "rule:record-base-below-revision", {1: put(REC2, [5], 9)}),
], auto=("unknown",), rules=["record-*"])
def blob_size(file_bytes):
    """Blob length: pad(file) as in protocol.md 3.7, cut into 64 KiB chunks of 72 bytes overhead each."""
    total = file_bytes + 4
    padded = 512 if total <= 512 else (1 << (total - 1).bit_length()) if total <= 16384 else -(-total // 16384) * 16384
    return padded + 72 * -(-padded // 65536)


BLOB_CREATE = {1: BLOB, 2: VID, 3: blob_size(482113)}
add("BlobCreateRequest", "api", [("basic", "announce an upload", BLOB_CREATE),
                                   ("largest", "largest blob: a 100 MiB file", put(BLOB_CREATE, [3], blob_size(100 << 20)))], [
    ("too-large", "size exceeds the attachment limit (413 TooLarge)", "cddl",
     put(BLOB_CREATE, [3], 200 * 1024 * 1024)),
    ("zero-size", "size is zero (below the minimum 584: 400 BadRequest, not TooLarge)", "cddl",
     put(BLOB_CREATE, [3], 0)),
    ("below-one-chunk", "size is below one sealed 512-byte chunk (below the minimum 584: 400 BadRequest, not "
     "TooLarge)", "cddl", put(BLOB_CREATE, [3], 583)),
    ("over-largest", "one byte more than the largest blob (413 TooLarge)", "cddl",
     put(BLOB_CREATE, [3], blob_size(100 << 20) + 1)),
    ("no-vault", "vault_id is missing", "cddl", drop(BLOB_CREATE, [2])),
], auto=("unknown",))
add("BlobCreateResponse", "api", [("fresh", "no chunk stored yet", {1: 0}), ("resume", "three chunks stored", {1: 3})], [
    ("negative", "chunk count is negative", "cddl", {1: -1}),
])
add("BlobCompleteRequest", "api", [("basic", "SHA-512 of the ciphertext", {1: hashlib.sha512(b"blob").digest()})], [
    ("truncated-hash", "hash is truncated to 32 bytes (the full SHA-512 is required here)", "cddl", {1: H(b"blob")}),
])
add("VaultEvent", "api", [("basic", "vault moved to counter 2", {1: VID, 2: 2})], [
    ("no-counter", "counter is missing", "cddl", {1: VID}),
    ("hex-id", "vault_id is hex text", "cddl", {1: VID.hex(), 2: 2}),
], auto=("unknown",))
add("ChainEvent", "api", [("basic", "chain moved to seq 3", {1: 3})], [
    ("seq-over-limit", "seq exceeds the chain limit", "cddl", {1: 10000}),
])
AUDIT = {1: 17, 2: DID, 3: "auth.device.ok", 4: "100.64.0.7", 5: T0}
add("AuditEvent", "api", [("login", "successful device login", AUDIT),
                          ("no-device", "failed emergency-kit login without device", {1: 18, 2: None, 3: "auth.emergency_kit.fail", 4: None, 5: T0})], [
    ("empty-kind", "kind is empty", "cddl", put(AUDIT, [3], "")),
    ("no-time", "time is missing", "cddl", drop(AUDIT, [5])),
], auto=("unknown", "type"))
AUDIT2 = {1: 20, 2: None, 3: "auth.emergency_kit.fail", 4: "100.64.0.9", 5: T0 + 60}
add("AuditResponse", "api", [("basic", "one event", {1: [AUDIT]}),
                             ("two-events", "ascending ids with a gap (retention)", {1: [AUDIT, AUDIT2]}),
                             ("end", "empty page: end of the listing", {1: []})], [
    ("event-ids-only", "list holds bare ids", "cddl", {1: [17]}),
    ("ids-descending", "event ids are not ascending", "rule:audit-ascending", {1: [AUDIT2, AUDIT]}),
    ("id-twice", "the same event id twice", "rule:audit-ascending", {1: [AUDIT, AUDIT]}),
], rules=["audit-ascending"])

# ------------------------------------------------------------------ text ----
B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def b32(data, extra_bits=""):
    bits = "".join("{:08b}".format(b) for b in data) + extra_bits
    bits += "0" * (-len(bits) % 5)
    return "".join(B32[int(bits[i:i + 5], 2)] for i in range(0, len(bits), 5))


def ask_text(ask):
    check = "{:04b}".format(H(b"passreach/v1/kit-check\x00" + ask)[0] >> 4)
    s = b32(ask, check)
    assert len(s) == 52
    return "-".join(s[i:i + 4] for i in range(0, 52, 4))


ASK = R("ask-example", 32)
ASK_TEXT = ask_text(ASK)
_flip = ASK_TEXT[:-1] + B32[(B32.index(ASK_TEXT[-1]) + 1) % 32]
add_text("AskText", "text", "ask-text", [("basic", "256-bit ASK plus 4 check bits, 13 groups of 4", ASK_TEXT)], [
    ("bad-checksum", "check bits do not match", _flip),
    ("lowercase", "lower-case letters", ASK_TEXT.lower()),
    ("twelve-groups", "only 12 groups", ASK_TEXT[:-5]),
    ("invalid-character", "character 1 is not in the Base32 alphabet", "1" + ASK_TEXT[1:]),
    ("no-separators", "groups are not separated by '-'", ASK_TEXT.replace("-", "")),
])


def recovery_text(code):
    s = b32(code)
    return "RC-" + "-".join(s[i:i + 4] for i in range(0, 52, 4))


def typed_forms(text):
    """What a person may type for a printed recovery code (protocol.md 4.4)."""
    return [text.lower(), text.replace("-", " "), text[3:], text.replace("-", "")]


REC_CODES = [("counting", "bytes 00 01 02 ... 1f", bytes(range(32))), ("ones", "32 bytes ff", b"\xff" * 32),
             ("random", "an arbitrary code", R("recovery-code-example", 32))]
REC_TEXT = recovery_text(REC_CODES[0][2])
add_text("RecoveryCodeText", "text", "recovery-code-text", [
    (i, d, recovery_text(c), {"code": c.hex(), "typed": typed_forms(recovery_text(c))}) for i, d, c in REC_CODES
], [
    ("trailing-bits", "the 4 unused trailing bits are not zero (last character 7)", "RC" + "-7777" * 13),
    ("twelve-groups", "only 12 groups", REC_TEXT[:-5]),
    ("last-character-missing", "51 characters", REC_TEXT[:-1]),
    ("one-group-too-many", "14 groups", REC_TEXT + "-AAAA"),
    ("invalid-character", "character 1 is not in the Base32 alphabet", REC_TEXT.replace("RC-AAAQ", "RC-1AAQ")),
    ("other-prefix", "the prefix is not RC", "RK" + REC_TEXT[2:]),
])
URLS = "https%3A%2F%2Fpassreach.tail1234.ts.net,https%3A%2F%2F192.168.1.10%3A8443"
FP, A32, G32, S32 = b32(SERVER_ID), b32(AID), b32(H(enc(E_GENESIS))), b32(PS)
PAIR_LINK = "passreach:pair?u=%s&f=%s&a=%s&g=%s&s=%s" % (URLS, FP, A32, G32, S32)
add_text("PairingLink", "text", "pairing-link", [("two-servers", "two server URLs", PAIR_LINK)], [
    ("no-secret", "pairing secret is missing", PAIR_LINK.rsplit("&s=", 1)[0]),
    ("http-server", "server URL uses http", PAIR_LINK.replace("https%3A%2F%2Fpassreach", "http%3A%2F%2Fpassreach")),
    ("short-secret", "pairing secret has 16 characters instead of 32", PAIR_LINK[:-16]),
    ("extra-parameter", "unknown parameter x", PAIR_LINK + "&x=1"),
    ("parameter-order", "parameters are out of order", "passreach:pair?f=%s&u=%s&a=%s&g=%s&s=%s" % (FP, URLS, A32, G32, S32)),
    ("non-canonical-base32", "unused trailing bits of the account id are not zero",
     PAIR_LINK.replace("&a=" + A32, "&a=" + A32[:-1] + B32[B32.index(A32[-1]) | 1])),
    ("url-with-path", "server URL carries a path", PAIR_LINK.replace("ts.net,", "ts.net%2Fadmin,")),
])
TOKEN32 = b32(P("key", "invite-token", 32))
INVITE = "passreach:invite?u=%s&f=%s&t=%s" % (URLS, FP, TOKEN32)
add_text("InviteLink", "text", "invite-link", [("basic", "server URLs, fingerprint, invite token", INVITE)], [
    ("no-fingerprint", "server fingerprint is missing (server could not be pinned)", "passreach:invite?u=%s&t=%s" % (URLS, TOKEN32)),
    ("wrong-action", "action is pair", INVITE.replace(":invite?", ":pair?")),
    ("short-token", "token is truncated", INVITE[:-10]),
])
KIT = "passreach:kit?u=%s&f=%s&a=%s&g=%s&k=%s" % (URLS, FP, A32, G32, ASK_TEXT.replace("-", ""))
add_text("KitLink", "text", "kit-link", [("basic", "QR payload of the emergency kit", KIT)], [
    ("bad-ask-checksum", "ASK check bits do not match", KIT[:-1] + B32[(B32.index(KIT[-1]) + 1) % 32]),
    ("no-genesis", "genesis hash is missing", KIT.replace("&g=" + G32, "")),
    ("grouped-ask", "ASK is written with separators", "passreach:kit?u=%s&f=%s&a=%s&g=%s&k=%s" % (URLS, FP, A32, G32, ASK_TEXT)),
])


def safety_number(sas_input):
    """Six words, 11 bits each, from the first 66 bits of the labelled hash (protocol.md 9.1, SCR-16)."""
    with open(os.path.join(os.path.dirname(HERE), "sas-words.txt")) as f:
        words = f.read().split()
    bits = int.from_bytes(H(b"passreach/v1/sas\x00" + sas_input)[:9], "big") >> 6
    return [words[bits >> (55 - 11 * i) & 2047] for i in range(6)]


# "<hex of enc(SasInput)>:<six words>"
SAS_HEX, SAS_WORDS = enc(SAS_INPUT).hex(), safety_number(enc(SAS_INPUT))
SAS_OTHER = enc(SAS_INPUT[:-1] + [P("account", "other", 16)])
add_text("SafetyNumber", "text", "safety-number", [
    ("basic", "the words of SasInput/basic", SAS_HEX + ":" + " ".join(SAS_WORDS)),
    ("other-account", "another account id gives other words",
     SAS_OTHER.hex() + ":" + " ".join(safety_number(SAS_OTHER))),
], [
    ("other-input", "the words belong to another input", SAS_OTHER.hex() + ":" + " ".join(SAS_WORDS)),
    ("other-order", "first two words swapped", SAS_HEX + ":" + " ".join(SAS_WORDS[1::-1] + SAS_WORDS[2:])),
    ("five-words", "the last word is missing", SAS_HEX + ":" + " ".join(SAS_WORDS[:5])),
    ("upper-case", "first word in upper case", SAS_HEX + ":" + " ".join([SAS_WORDS[0].upper()] + SAS_WORDS[1:])),
])


def nfkc_case(typed, normalised):
    """"<hex of the typed UTF-8>:<hex of UTF-8(NFKC(typed))>" (protocol.md 4.1); both sides written out."""
    return typed.encode().hex() + ":" + normalised.encode().hex()


add_text("MasterPasswordNfkc", "text", "password-nfkc", [
    ("ascii", "ASCII stays as it is", nfkc_case("correct horse", "correct horse")),
    ("composed", "composed u-umlaut stays", nfkc_case("gr\u00fcn", "gr\u00fcn")),
    ("decomposed", "u and combining diaeresis become one character", nfkc_case("gru\u0308n", "gr\u00fcn")),
    ("compatibility", "ligature fi, full-width A and superscript 2", nfkc_case("\ufb01\uff21\u00b2", "fiA2")),
    ("mark-order", "two marks are put into canonical order", nfkc_case("a\u0308\u0323", "\u1ea1\u0308")),
    ("jamo", "conjoining jamo become a syllable", nfkc_case("\u1112\u1161\u11ab", "\ud55c")),
    ("no-trimming", "outer spaces stay, a no-break space becomes a space", nfkc_case(" a\u00a0", " a ")),
], [
    ("not-normalised", "the typed form is passed on", nfkc_case("gru\u0308n", "gru\u0308n")),
    ("nfc-only", "NFC keeps the ligature", nfkc_case("\ufb01", "\ufb01")),
    ("trimmed", "outer spaces were removed", nfkc_case(" a ", "a")),
    ("lower-case", "the case was changed", nfkc_case("Abc", "abc")),
])


def derivation(urk, account, epoch, vault):
    """"<hex of URK || account_id || u32be(epoch) || vault_id>:<hex of VR || VK || VC>" (protocol.md 4.3, 6.6)."""
    root = vault_root(urk, epoch, account)
    return ((urk + account + struct.pack(">I", epoch) + vault).hex() + ":"
            + (root + vault_key(root, vault) + root_hash(root, epoch, account)).hex())


DERIV = derivation(key("urk"), AID, 0, VID)
DERIV_IN = DERIV.split(":")[0]
add_text("VaultKeyDerivation", "text", "vault-key-derivation", [
    ("personal-epoch-0", "personal vault, epoch 0", DERIV),
    ("account-epoch-0", "account vault of the same account: same root, other key", derivation(key("urk"), AID, 0, AVID)),
    ("same-urk-epoch-1", "the same URK in another epoch gives another root", derivation(key("urk"), AID, 1, VID)),
    ("other-account", "the same URK in another account gives another root", derivation(key("urk"), R("account-anna"), 0, VID)),
    ("largest-epoch", "epoch 4999, the last one a chain has room for", derivation(key("urk-new"), AID, 4999, VID)),
], [
    ("epoch-not-bound", "the result belongs to epoch 0", derivation(key("urk"), AID, 1, VID).split(":")[0] + ":" + DERIV.split(":")[1]),
    ("vault-not-bound", "the result belongs to the other vault",
     derivation(key("urk"), AID, 0, AVID).split(":")[0] + ":" + DERIV.split(":")[1]),
    ("root-as-key", "the root itself is used as the vault key",
     DERIV_IN + ":" + (VR0 + VR0 + root_hash(VR0, 0)).hex()),
    ("plain-hash-commitment", "the commitment lacks its label", DERIV_IN + ":" + (VR0 + vault_key(VR0, VID) + H(VR0)).hex()),
])


def pad(pt):
    n = len(pt) + 4
    if n <= 512:
        size = 512
    elif n <= 16384:
        size = 1 << (n - 1).bit_length()
    else:
        size = -(-n // 16384) * 16384
    return struct.pack(">I", len(pt)) + pt + bytes(size - n)


BODY = enc(ITEM_MIN)
add_text("PaddedPlaintext", "text", "padded-plaintext", [
    ("small", "minimal item padded to 512 bytes", pad(BODY).hex()),
    ("empty", "empty plaintext (tombstone body) padded to 512 bytes", pad(b"").hex()),
    ("boundary", "508 bytes of content fill the 512 step exactly", pad(b"\x01" * 508).hex()),
    ("next-step", "509 bytes of content need the 1024 step", pad(b"\x01" * 509).hex()),
    ("above-16k", "17000 bytes need 32 KiB (multiples of 16 KiB above 16 KiB)", pad(b"\x01" * 17000).hex()),
], [
    ("nonzero-padding", "a padding byte is not 0x00", (pad(BODY)[:-1] + b"\x01").hex()),
    ("length-exceeds-buffer", "length prefix is larger than the buffer", (struct.pack(">I", 600) + bytes(508)).hex()),
    ("not-a-step", "total length 600 is not a padding step", (struct.pack(">I", 10) + bytes(596)).hex()),
    ("oversized-step", "content would fit the 512 step but 1024 was used", (struct.pack(">I", 10) + bytes(1020)).hex()),
    ("truncated-prefix", "shorter than the 4-byte length prefix", "0000"),
])


def main():
    manifest = emit()
    emit_text(manifest)
    manifest.sort(key=lambda m: m["structure"])
    with open(os.path.join(OUT, "manifest.json"), "w") as f:
        json.dump({"format_version": "draft-0", "structures": manifest}, f, indent=1)
        f.write("\n")
    n = sum(len(s["valid"]) + len(s["invalid"]) for s in STRUCTS + TEXTS)
    print("wrote %d structures, %d vectors to %s" % (len(manifest), n, OUT))


if __name__ == "__main__":
    main()
