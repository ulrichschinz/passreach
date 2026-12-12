# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
"""Profile verdicts of the spec's reference decoder for the reference_decoder test.

Usage: python3 reference_verdicts.py INPUTS OUT
INPUTS holds records of a 4-byte big-endian length and that many bytes. OUT
receives one character per record: "1" accepted, "0" rejected with
EncodingError, "X" any other exception (a reference-decoder bug).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "spec", "tools"))
import strict_cbor  # noqa: E402

data = open(sys.argv[1], "rb").read()
out = []
pos = 0
while pos < len(data):
    n = int.from_bytes(data[pos:pos + 4], "big")
    item = data[pos + 4:pos + 4 + n]
    pos += 4 + n
    try:
        strict_cbor.decode(item)
        out.append("1")
    except strict_cbor.EncodingError:
        out.append("0")
    except Exception:  # noqa: BLE001 - any other failure is reported, not hidden
        out.append("X")
open(sys.argv[2], "w").write("".join(out))
