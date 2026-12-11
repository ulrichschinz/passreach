#!/usr/bin/env python3
"""Checks that the committed JSON test vectors are the ones printed in the
published Internet-Drafts (plain-text renderings).

usage: compare_draft_text.py <draft-irtf-cfrg-concrete-hybrid-kems-04.txt> \
                             <draft-ietf-hpke-pq-05.txt> <vectors-dir>

Standard library only. Run with `python3 -I`.
"""
import json
import re
import sys

HEX = re.compile(r"^[0-9a-f]+$")


def body_lines(path):
    """Draft text without page headers/footers and blank lines."""
    out = []
    for line in open(path, encoding="utf-8").read().split("\n"):
        s = line.strip()
        if not s or "\f" in line:
            continue
        if s.startswith("Internet-Draft") or re.search(r"\[Page \d+\]$", s):
            continue
        out.append(s)
    return out


def section(lines, start_re, end_re):
    """Lines of the *last* section matching start_re (skips the ToC entry)."""
    starts = [i for i, l in enumerate(lines) if re.match(start_re, l)]
    i = starts[-1]
    for j in range(i + 1, len(lines)):
        if re.match(end_re, lines[j]):
            return lines[i + 1 : j]
    return lines[i + 1 :]


def parse_kv(lines, sep):
    """Parses `key<sep>hex` with hex continuation lines into a list of pairs."""
    pairs = []
    for l in lines:
        m = re.match(r"^([A-Za-z_]+)" + sep + r"\s*([0-9a-f]*)$", l)
        if m:
            pairs.append([m.group(1), m.group(2)])
        elif HEX.match(l) and pairs:
            pairs[-1][1] += l
    return pairs


def check_concrete(draft, vec_dir):
    lines = body_lines(draft)
    sec = section(lines, r"^B\.3\.\s+MLKEM1024-P384$", r"^(Acknowledgments|Authors' Addresses)")
    pairs = parse_kv(sec, r" =")
    vectors, cur = [], {}
    for k, v in pairs:
        if k == "seed" and cur:
            vectors.append(cur)
            cur = {}
        cur[k] = v
    vectors.append(cur)
    js = json.load(open(vec_dir + "/concrete-hybrid-kems-test-vectors.json"))["mlkem1024_p384"]
    assert len(vectors) == len(js), (len(vectors), len(js))
    fields = 0
    for a, b in zip(vectors, js):
        assert set(a) == set(b), (sorted(a), sorted(b))
        for k in b:
            assert a[k] == b[k], k
            fields += 1
    print(f"concrete-hybrid-kems B.3: {len(js)} vectors, {fields} fields identical to JSON")


def check_hpke_pq(draft, vec_dir):
    lines = body_lines(draft)
    sec = section(lines, r"^A\.6\.\s+MLKEM1024-P384, HKDF-SHA384, AES-256-GCM$", r"^A\.7\.")
    pairs = parse_kv(sec, r":")
    js = [v for v in json.load(open(vec_dir + "/hpke-pq-test-vectors.json")) if v["kem_id"] == 0x51]
    assert len(js) == 1
    v = js[0]
    setup = {}
    for k, val in pairs:
        if k == "sequence":
            break
        setup.setdefault(k, val)
    n = 0
    for k in ["ikmE", "ikmR", "pkRm", "skRm", "enc", "shared_secret", "key", "base_nonce",
              "exporter_secret", "info", "suite_id"]:
        if k in setup:
            assert setup[k] == v[k], k
            n += 1
    assert n >= 9, n
    # encryptions: the draft prints a subset (pt/aad/nonce/ct per sequence number)
    encs = [p for p in pairs if p[0] in ("pt", "aad", "nonce", "ct")]
    printed = [dict(encs[i:i + 4]) for i in range(0, len(encs), 4)]
    by_nonce = {e["nonce"]: e for e in v["encryptions"]}
    for e in printed:
        j = by_nonce[e["nonce"]]
        assert (e["pt"], e["aad"], e["ct"]) == (j["pt"], j["aad"], j["ct"])
    print(f"hpke-pq A.6: {n} setup fields and {len(printed)} encryptions identical to JSON")


if __name__ == "__main__":
    check_concrete(sys.argv[1], sys.argv[3])
    check_hpke_pq(sys.argv[2], sys.argv[3])
