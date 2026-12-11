#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Validate every example in spec/vectors/ against spec/cddl/ (work package F-02).

Each CBOR vector passes three stages, in this order:

  1. encoding  deterministic CBOR profile (tools/strict_cbor.py): shortest
               form, sorted unique map keys, no floats, no indefinite lengths,
               only tag 24, no trailing bytes. CDDL cannot express these.
  2. cddl      the structure's CDDL rule, checked by the `cddl` CLI
               (Rust crate cddl, pinned version, see tools/install.sh).
  3. rule      structural rules CDDL cannot express (sorted op lists, padding
               steps, hash links between embedded structures, ...).

A valid vector must pass all stages. An invalid vector must fail, and it must
fail at the stage named in its "fails" field - an example that is rejected for
the wrong reason counts as an error.

Text formats (links, ASK text, padded plaintext) have no CDDL; they are checked
by the format checkers below ("fails": "format").

The script also enforces coverage: every structure (PascalCase rule) in
spec/cddl/ has a vector file with at least 1 valid and 3 invalid examples.

Exit status 0 only if everything holds. Standard library only.

Usage: python3 spec/tools/validate.py [-v] [--cddl-bin PATH]
"""
import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import strict_cbor  # noqa: E402
from strict_cbor import EncodingError, Tag24  # noqa: E402

CDDL_VERSION = "0.10.7"
MIN_VALID, MIN_INVALID = 1, 3
ZERO32 = bytes(32)


def H(data):
    return hashlib.sha512(data).digest()[:32]


class RuleError(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise RuleError(msg)


# ------------------------------------------------------- structural rules ---
def sorted_unique(seq, what):
    for a, b in zip(seq, seq[1:]):
        need(a != b, "%s: duplicate entry" % what)
        need(a < b, "%s: not sorted ascending" % what)


PADDING_STEPS = {512, 1024, 2048, 4096, 8192, 16384}


def is_padding_step(n):
    return n in PADDING_STEPS or (n > 16384 and n % 16384 == 0)


def rule_record(r):
    revision, base, kind, body_ct = r[4], r[5], r[6], r[9][2]
    need(base is None or base < revision, "record-base-below-revision: base_revision must be below revision")
    need(is_padding_step(len(body_ct) - 16), "record-padding-step: body length is not a padding step")
    if kind == 1:
        need(len(body_ct) == 512 + 16, "record-tombstone-empty: a tombstone body is the empty padded plaintext")


def rule_commit(c):
    counter, parent, ops, purged = c[3], c[4], c[9], c[10]
    sorted_unique([o[0] for o in ops], "commit-ops-sorted-unique")
    sorted_unique(purged, "commit-purged-sorted-unique")
    need(not set(purged) & {o[0] for o in ops}, "commit-purged-disjoint: item both changed and purged")
    need((counter == 0) == (parent == ZERO32), "commit-parent-hash: zero parent_hash if and only if counter is 0")


def rule_state_list(s):
    sorted_unique([e[0] for e in s], "state-list-sorted-unique")


def rule_rotation_begin_payload(p):
    sorted_unique(p[2], "rotation-devices-sorted-unique")


def rule_chain(e):
    need((e[3] == 0) == (e[4] == ZERO32), "chain-prev-hash: zero prev_hash if and only if seq is 0")
    if e[5] == "rotation_begin":
        rule_rotation_begin_payload(e[6])


def rule_item(b):
    ids = [f[1] for f in b.get(4, [])]
    need(len(ids) == len(set(ids)), "item-field-ids-unique: two fields share a field_id")


def inner(signed):
    return signed[0].value


def rule_signed_commit(sc):
    rule_commit(inner(sc))


def rule_signed_chain(se):
    rule_chain(inner(se))


def records_match_ops(commit, records):
    ops = sorted((o[0], o[1], o[2]) for o in commit[9])
    got = sorted((r[3], r[4], H(strict_cbor.encode(r))) for r in records)
    need(ops == got, "push-records-match-ops: records and ops differ (missing, extra or altered record)")
    for r in records:
        need(r[2] == commit[2], "push-records-match-ops: record of a different vault")


def rule_genesis_bundle(signed_commit, records):
    rule_signed_commit(signed_commit)
    need(inner(signed_commit)[3] == 0, "vault-genesis-counter-zero: genesis commit must have counter 0")
    for r in records:
        rule_record(r)
    records_match_ops(inner(signed_commit), records)


def rule_chain_page(entries):
    previous = None
    for se in entries:
        rule_signed_chain(se)
        e = inner(se)
        if previous is not None:
            need(e[3] == inner(previous)[3] + 1, "chain-page-linked: seq not consecutive")
            need(e[4] == H(previous[0].raw), "chain-page-linked: prev_hash does not match the previous entry")
        previous = se


def rule_create_account(b):
    rule_signed_chain(b[2])
    g = inner(b[2])
    need(g[5] == "genesis", "create-account-genesis: entry must be the genesis entry")
    need(g[6][4] == H(strict_cbor.encode(b[3])), "create-account-genesis: pw_envelope_hash mismatch")
    need(g[6][5] == H(strict_cbor.encode(b[4])), "create-account-genesis: key_envelope_hash mismatch")
    need(g[2] == b[3][2] == b[4][2], "create-account-genesis: account_id differs between entry and envelopes")
    rule_genesis_bundle(b[6][1], b[6][2])
    rule_genesis_bundle(b[7][1], b[7][2])
    need(inner(b[6][1])[2] == g[6][6], "create-account-genesis: account vault id differs from the genesis entry")


def rule_envelope_update(b):
    rule_signed_chain(b[3])
    e = inner(b[3])
    need(e[5] == "pw_envelope_hash", "envelope-update-entry: entry must be of type pw_envelope_hash")
    need(e[6][1] == H(strict_cbor.encode(b[1])), "envelope-update-entry: hash does not match the envelope")


def rule_rekey(b):
    rule_signed_chain(b[4])
    e = inner(b[4])
    need(e[5] == "identity_rotate", "rekey-entry: entry must be of type identity_rotate")
    need(e[6][3] == H(strict_cbor.encode(b[1])), "rekey-entry: pw_envelope_hash mismatch")
    need(e[6][4] == H(strict_cbor.encode(b[2])), "rekey-entry: key_envelope_hash mismatch")
    need(e[6][5] == b[2][3], "rekey-entry: key envelope epoch differs from identity_rotate")
    sorted_unique([g[1] for g in b[5]], "rekey-entry: grants by device_id")


def rule_commits_response(b):
    previous = None
    for sc in b[1]:
        rule_signed_commit(sc)
        c = inner(sc)
        if previous is not None:
            need(c[3] == inner(previous)[3] + 1, "commits-consecutive: counters not consecutive")
            need(c[4] == H(previous[0].raw), "commits-consecutive: parent_hash does not match the previous commit")
        previous = sc
    for r in b[2]:
        rule_record(r)


def rule_snapshot(b):
    rule_signed_commit(b[1])
    for r in b[2]:
        rule_record(r)
    sorted_unique([r[3] for r in b[2]], "snapshot-records-sorted")


def rule_push(b):
    rule_signed_commit(b[1])
    for r in b[2]:
        rule_record(r)
    records_match_ops(inner(b[1]), b[2])


RULES = {
    "Record": rule_record,
    "RecordResponse": lambda b: rule_record(b[1]),
    "Commit": rule_commit,
    "SignedCommit": rule_signed_commit,
    "StateList": rule_state_list,
    "RotationBeginPayload": rule_rotation_begin_payload,
    "ChainEntry": rule_chain,
    "SignedChainEntry": rule_signed_chain,
    "ItemBody": rule_item,
    "VaultGenesis": lambda b: rule_genesis_bundle(b[1], b[2]),
    "CreateVaultRequest": lambda b: rule_genesis_bundle(b[2], b[3]),
    "CreateAccountRequest": rule_create_account,
    "EnvelopeUpdateRequest": rule_envelope_update,
    "RekeyRequest": rule_rekey,
    "BootstrapResponse": lambda b: rule_chain_page(b[1]),
    "ChainListResponse": lambda b: rule_chain_page(b[1]),
    "ChainAppendRequest": lambda b: rule_signed_chain(b[1]),
    "CommitsResponse": rule_commits_response,
    "SnapshotResponse": rule_snapshot,
    "CommitPushRequest": rule_push,
}
for _name in ("ChainGenesis", "ChainDeviceAdd", "ChainDeviceAddRecovery", "ChainDeviceRevoke", "ChainPwEnvelopeHash",
              "ChainSecurityState", "ChainIdentityRotate", "ChainRecoverySet", "ChainRecoveryRevoke",
              "ChainRotationBegin", "ChainRotationEnd"):
    RULES[_name] = rule_chain


# ---------------------------------------------------------- text formats ----
class FormatError(Exception):
    pass


B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def b32_bits(text):
    bits = ""
    for ch in text:
        i = B32.find(ch)
        if i < 0:
            raise FormatError("character %r is not in the upper-case Base32 alphabet" % ch)
        bits += "{:05b}".format(i)
    return bits


def b32_decode(text, nbytes):
    """Canonical unpadded Base32 of exactly nbytes (unused trailing bits zero)."""
    want = -(-nbytes * 8 // 5)
    if len(text) != want:
        raise FormatError("expected %d Base32 characters, got %d" % (want, len(text)))
    bits = b32_bits(text)
    if "1" in bits[nbytes * 8:]:
        raise FormatError("unused trailing Base32 bits are not zero")
    return int(bits[:nbytes * 8], 2).to_bytes(nbytes, "big")


def ask_decode(text52):
    if len(text52) != 52:
        raise FormatError("ASK needs 52 Base32 characters")
    bits = b32_bits(text52)
    ask = int(bits[:256], 2).to_bytes(32, "big")
    check = H(b"passreach/v1/kit-check\x00" + ask)[0] >> 4
    if int(bits[256:], 2) != check:
        raise FormatError("ASK check bits do not match")
    return ask


def check_ask_text(text):
    groups = text.split("-")
    if len(groups) != 13 or any(len(g) != 4 for g in groups):
        raise FormatError("expected 13 groups of 4 characters separated by '-'")
    ask_decode("".join(groups))


URL_RE = re.compile(r"^https://(\[[0-9a-f:]+\]|[a-z0-9]([a-z0-9.-]*[a-z0-9])?)(:[1-9][0-9]{0,4})?$")
UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def check_urls(value):
    urls = value.split(",")
    if not 1 <= len(urls) <= 8:
        raise FormatError("1 to 8 server URLs expected")
    for u in urls:
        decoded = urllib.parse.unquote(u, errors="strict")
        canonical = "".join(c if c in UNRESERVED else "%%%02X" % ord(c) for c in decoded)
        if canonical != u:
            raise FormatError("server URL is not canonically percent-encoded")
        if not URL_RE.match(decoded):
            raise FormatError("server URL must be https://host[:port] without path, query or user info")


def check_link(text, action, params):
    prefix = "passreach:%s?" % action
    if not text.startswith(prefix):
        raise FormatError("link must start with %r" % prefix)
    parts = text[len(prefix):].split("&")
    if [p.split("=", 1)[0] for p in parts] != [k for k, _ in params]:
        raise FormatError("parameters must be exactly %s in this order" % ",".join(k for k, _ in params))
    for part, (k, checker) in zip(parts, params):
        if "=" not in part:
            raise FormatError("parameter %s has no value" % k)
        checker(part.split("=", 1)[1])


def fixed(n):
    return lambda v: b32_decode(v, n)


def check_pairing_link(text):
    check_link(text, "pair", [("u", check_urls), ("f", fixed(32)), ("a", fixed(16)), ("g", fixed(32)), ("s", fixed(20))])


def check_invite_link(text):
    check_link(text, "invite", [("u", check_urls), ("f", fixed(32)), ("t", fixed(32))])


def check_kit_link(text):
    check_link(text, "kit", [("u", check_urls), ("f", fixed(32)), ("a", fixed(16)), ("g", fixed(32)), ("k", ask_decode)])


def check_padded_plaintext(hex_text):
    data = bytes.fromhex(hex_text)
    if len(data) < 4:
        raise FormatError("shorter than the length prefix")
    n = int.from_bytes(data[:4], "big")
    if n + 4 > len(data):
        raise FormatError("length prefix exceeds the buffer")
    total = n + 4
    if total <= 512:
        want = 512
    elif total <= 16384:
        want = 1 << (total - 1).bit_length()
    else:
        want = -(-total // 16384) * 16384
    if len(data) != want:
        raise FormatError("buffer length %d is not the padding step %d for this content" % (len(data), want))
    if any(data[4 + n:]):
        raise FormatError("padding bytes are not all zero")


FORMATS = {
    "ask-text": ("text", check_ask_text),
    "pairing-link": ("text", check_pairing_link),
    "invite-link": ("text", check_invite_link),
    "kit-link": ("text", check_kit_link),
    "padded-plaintext": ("hex", check_padded_plaintext),
}


# ------------------------------------------------------------- cddl stage ---
ANSI = re.compile(r"\x1b\[[0-9;]*m")
RESULT = re.compile(r'Validation of "([^"]+)" (is successful|failed)')


def find_cddl(explicit):
    candidates = [explicit, os.environ.get("PASSREACH_CDDL"), os.path.join(HERE, ".cargo", "bin", "cddl"),
                  shutil.which("cddl")]
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            out = subprocess.run([c, "--version"], capture_output=True, text=True).stdout.strip()
            if out != "cddl " + CDDL_VERSION:
                sys.exit("error: %s reports %r, expected 'cddl %s' (run spec/tools/install.sh)" % (c, out, CDDL_VERSION))
            return c
    sys.exit("error: cddl CLI not found; run spec/tools/install.sh")


def load_schema():
    files = sorted(glob.glob(os.path.join(SPEC, "cddl", "*.cddl")))
    if not files:
        sys.exit("error: no CDDL files")
    text = ""
    rules = {}
    for path in files:
        with open(path) as f:
            body = f.read()
        text += body + "\n"
        for m in re.finditer(r"^([A-Za-z][A-Za-z0-9-]*)\s*=", body, re.M):
            if m.group(1) in rules:
                sys.exit("error: CDDL rule %s defined twice (%s and %s)" % (m.group(1), rules[m.group(1)], path))
            rules[m.group(1)] = os.path.basename(path)
    return text, rules


BARE_RANGE = re.compile(r"\d+\.\.\d+")


def lint_schema(errors):
    """Guard against a defect of cddl 0.10.7: a bare integer range such as
    `0..9999` also accepts byte strings. Ranges are only allowed inside
    `.size (...)` or in a helper rule named `*-range` that is used via
    `uint .and <helper>`."""
    for path in sorted(glob.glob(os.path.join(SPEC, "cddl", "*.cddl"))):
        with open(path) as f:
            for n, line in enumerate(f, 1):
                code = line.split(";", 1)[0]
                for m in BARE_RANGE.finditer(code):
                    in_size = re.search(r"\.size\s*\(\s*$", code[:m.start()])
                    is_helper = re.match(r"^[a-z0-9-]+-range\s*=\s*$", code[:m.start()])
                    if not in_size and not is_helper:
                        errors.append("%s:%d: bare integer range %s (use 'uint .and <name>-range')"
                                      % (os.path.basename(path), n, m.group(0)))
            f.seek(0)
            body = f.read()
        for m in re.finditer(r"^([a-z0-9-]+-range)\s*=", body, re.M):
            uses = re.findall(r"(\S+)\s+\.and\s+" + re.escape(m.group(1)) + r"\b", body)
            if not uses or any(u != "uint" for u in uses):
                errors.append("%s: helper %s must be used as 'uint .and %s'" % (os.path.basename(path), m.group(1), m.group(1)))


def run_cddl(cddl_bin, schema, rule, blobs, tmp):
    """Return {index: (ok, message)} for a list of byte strings."""
    schema_path = os.path.join(tmp, rule + ".cddl")
    with open(schema_path, "w") as f:
        f.write("passreach-root = %s\n\n%s" % (rule, schema))
    args = [cddl_bin, "validate", "--cddl", schema_path]
    names = {}
    for i, blob in blobs:
        name = "%s-%d.cbor" % (rule, i)
        with open(os.path.join(tmp, name), "wb") as f:
            f.write(blob)
        names[name] = i
        args += ["--cbor", os.path.join(tmp, name)]
    if not names:
        return {}
    proc = subprocess.run(args, capture_output=True, text=True)
    out = ANSI.sub("", proc.stdout + proc.stderr)
    if proc.returncode != 0:
        sys.exit("error: cddl CLI crashed on %s (exit %d):\n%s" % (rule, proc.returncode, out[-2000:]))
    results = {}
    matches = list(RESULT.finditer(out))
    for n, m in enumerate(matches):
        end = matches[n + 1].start() if n + 1 < len(matches) else len(out)
        base = os.path.basename(m.group(1))
        if base in names:
            results[names[base]] = (m.group(2) == "is successful", out[m.end():end].strip()[:300])
    if len(results) != len(names):
        sys.exit("error: could not read the cddl CLI output for %s:\n%s" % (rule, out[-2000:]))
    return results


# ------------------------------------------------------------------- main ---
def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("-v", "--verbose", action="store_true", help="print every vector")
    ap.add_argument("--cddl-bin", help="path to the cddl CLI")
    opts = ap.parse_args()

    cddl_bin = find_cddl(opts.cddl_bin)
    schema, rules = load_schema()
    structures = sorted(r for r in rules if r[0].isupper())
    errors = []
    lint_schema(errors)
    totals = {"valid": 0, "invalid": 0}
    by_stage = {}

    with open(os.path.join(SPEC, "vectors", "manifest.json")) as f:
        manifest = {m["structure"]: m for m in json.load(f)["structures"]}

    listed = set()
    for path in glob.glob(os.path.join(SPEC, "vectors", "*", "*.json")):
        listed.add(os.path.relpath(path, os.path.join(SPEC, "vectors")))
    for extra in sorted(listed - {m["file"] for m in manifest.values()}):
        errors.append("vector file %s is not in manifest.json" % extra)
    for name in structures:
        if name not in manifest:
            errors.append("%s: structure has CDDL but no vectors" % name)
    for name, m in manifest.items():
        if m["format"] == "cbor" and name not in rules:
            errors.append("%s: vectors without a CDDL rule" % name)
        if m["format"] != "cbor" and m["format"] not in FORMATS:
            errors.append("%s: unknown format %s" % (name, m["format"]))

    with tempfile.TemporaryDirectory(prefix="passreach-validate-") as tmp:
        for name in sorted(manifest):
            m = manifest[name]
            path = os.path.join(SPEC, "vectors", m["file"])
            if not os.path.isfile(path):
                errors.append("%s: file %s is missing" % (name, m["file"]))
                continue
            with open(path) as f:
                doc = json.load(f)
            if doc.get("structure") != name or doc.get("format") != m["format"]:
                errors.append("%s: file header does not match the manifest" % name)
                continue
            vectors = doc["vectors"]
            n_valid = sum(1 for v in vectors if v["valid"])
            n_invalid = len(vectors) - n_valid
            if n_valid < MIN_VALID or n_invalid < MIN_INVALID:
                errors.append("%s: needs >= %d valid and >= %d invalid examples, has %d and %d"
                              % (name, MIN_VALID, MIN_INVALID, n_valid, n_invalid))
            if len({v["id"] for v in vectors}) != len(vectors):
                errors.append("%s: duplicate vector id" % name)
            for v in vectors:
                if not v["valid"] and not v.get("reason"):
                    errors.append("%s/%s: invalid example without a reason" % (name, v["id"]))
            if doc.get("crypto") not in ("placeholder", "none"):
                errors.append("%s: crypto must be 'placeholder' or 'none'" % name)

            outcome = {}                      # index -> (stage or None, message)
            if m["format"] == "cbor":
                decoded = {}
                for i, v in enumerate(vectors):
                    try:
                        decoded[i] = strict_cbor.decode(bytes.fromhex(v["cbor"]))
                    except EncodingError as exc:
                        outcome[i] = ("encoding", str(exc))
                if name in rules:
                    res = run_cddl(cddl_bin, schema, name, [(i, bytes.fromhex(vectors[i]["cbor"])) for i in decoded], tmp)
                    for i, (ok, msg) in res.items():
                        if not ok:
                            outcome[i] = ("cddl", msg.split("\n")[0])
                for i in decoded:
                    if i in outcome:
                        continue
                    rule = RULES.get(name)
                    try:
                        if rule:
                            rule(decoded[i])
                        outcome[i] = (None, "")
                    except RuleError as exc:
                        outcome[i] = ("rule", str(exc))
                    except (IndexError, KeyError, TypeError, AttributeError) as exc:
                        errors.append("%s/%s: rule check crashed on CDDL-valid input: %r" % (name, vectors[i]["id"], exc))
                        outcome[i] = ("rule", "crash")
            else:
                field, checker = FORMATS.get(m["format"], (None, None))
                for i, v in enumerate(vectors):
                    if checker is None:
                        outcome[i] = ("format", "no checker")
                        continue
                    try:
                        checker(v[field])
                        outcome[i] = (None, "")
                    except (FormatError, ValueError) as exc:
                        outcome[i] = ("format", str(exc))

            bad = 0
            for i, v in enumerate(vectors):
                stage, msg = outcome[i]
                vid = "%s/%s" % (name, v["id"])
                if v["valid"]:
                    totals["valid"] += 1
                    if stage is not None:
                        bad += 1
                        errors.append("%s: valid example REJECTED at stage %s: %s" % (vid, stage, msg))
                else:
                    totals["invalid"] += 1
                    if stage is None:
                        bad += 1
                        errors.append("%s: invalid example ACCEPTED (%s)" % (vid, v.get("reason")))
                    elif stage != v.get("fails"):
                        bad += 1
                        errors.append("%s: rejected at stage %s (%s) but declared to fail at %s"
                                      % (vid, stage, msg, v.get("fails")))
                    else:
                        by_stage[stage] = by_stage.get(stage, 0) + 1
                if opts.verbose:
                    print("  %-7s %-60s %s" % ("valid" if v["valid"] else "invalid", vid,
                                                "accepted" if stage is None else "rejected@%s: %s" % (stage, msg[:90])))
            print("%-4s %-28s %2d valid, %2d invalid  [%s]" % ("ok" if not bad else "FAIL", name, n_valid, n_invalid,
                                                             m["format"]))

    print()
    print("structures: %d (CDDL structures: %d, text/byte formats: %d)"
          % (len(manifest), len(structures), len(manifest) - len(structures)))
    print("vectors:    %d valid accepted, %d invalid; rejected by stage: %s"
          % (totals["valid"], totals["invalid"], ", ".join("%s=%d" % kv for kv in sorted(by_stage.items()))))
    if errors:
        print()
        for e in errors:
            print("ERROR: " + e)
        print("\nFAILED: %d error(s)" % len(errors))
        return 1
    print("PASSED: all valid examples accepted, all invalid examples rejected at the declared stage")
    return 0


if __name__ == "__main__":
    sys.exit(main())
