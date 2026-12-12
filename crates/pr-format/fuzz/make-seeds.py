#!/usr/bin/env python3
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
"""Write the CBOR vectors of spec/vectors as fuzz seeds, one directory per target.

Usage: python3 make-seeds.py [OUT_DIR]   (default: seeds/ next to this script)
       python3 make-seeds.py --corpus   (valid vectors into the committed corpus/)
Valid and invalid vectors both become seeds; the family follows the vector's
directory (common, account, vault, item, pairing/session/local/sharing, api).
The `differential` target gets every vector. With --corpus only the valid
vectors are written, into corpus/<target>/ as spec-<hash>, so the committed
corpora hold a valid instance of every structure even after `cargo fuzz cmin`
(tests/fuzz_corpus.rs checks this; rerun this after cmin).
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = os.path.join(HERE, "..", "..", "..", "spec", "vectors")
FAMILY = {"common": "common", "account": "account", "vault": "vault", "item": "item",
          "pairing": "session", "session": "session", "local": "session", "sharing": "session",
          "api": "api"}

corpus = sys.argv[1:] == ["--corpus"]
if corpus:
    out = os.path.join(HERE, "corpus")
else:
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "seeds")
manifest = json.load(open(os.path.join(SPEC, "manifest.json")))
count = 0
for entry in manifest["structures"]:
    if entry["format"] != "cbor":
        continue
    family = FAMILY[entry["file"].split("/")[0]]
    for vector in json.load(open(os.path.join(SPEC, entry["file"])))["vectors"]:
        if corpus and not vector["valid"]:
            continue
        data = bytes.fromhex(vector["cbor"])
        name = ("spec-" if corpus else "") + hashlib.sha256(data).hexdigest()[:16]
        for target in (family, "differential"):
            d = os.path.join(out, target)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
        count += 1
print("seeds: %d vectors written to %s" % (count, out))
