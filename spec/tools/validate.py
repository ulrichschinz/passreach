#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Validate every example in spec/vectors/ against spec/cddl/ (work package F-02).

Each CBOR vector passes three stages, in this order:

  1. encoding  deterministic CBOR profile (tools/strict_cbor.py): shortest
               form, sorted unique map keys, no floats, no indefinite lengths,
               only tag 24, no trailing bytes. CDDL cannot express these.
  2. cddl      the structure's CDDL rule, checked by the `cddl` CLI
               (Rust crate cddl, pinned version, see tools/install.sh),
               plus a shadow check for two defects of that version in
               closed schemas: a map of T-typed keys accepted where T is
               expected, and a tag accepted where the schema declares
               none (ADR 0528 item 5, SCR-08; cddl_shadow below).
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
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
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


# When a list, need() records a failed rule and goes on instead of raising, so that a rule vector
# can be checked for breaking exactly one rule (ADR 0128 item 4).
COLLECT = None


def need(cond, msg):
    if not cond:
        if COLLECT is not None:
            COLLECT.append(msg)
            return
        raise RuleError(msg)


def rule_ids_broken(rule, value):
    """Run every check of `rule` on `value` and return the distinct rule ids that fail. The rule
    checks are written to finish after a failed need() (a check that needs data an earlier failure
    ruled out is skipped, not run); one that still ends in an exception is an error of this script,
    reported as the pseudo rule id `rule-check-incomplete` so that the vector fails (ADR 0128 item 4)."""
    global COLLECT
    COLLECT = []
    try:
        check_id_maps(value)
        if rule:
            rule(value)
    except (IndexError, KeyError, TypeError, AttributeError) as exc:
        COLLECT.append("rule-check-incomplete: %s ended the rule checks early (%s)" % (type(exc).__name__, exc))
    finally:
        found, COLLECT = COLLECT, None
    return sorted({m.split(":", 1)[0] for m in found})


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


# Characters a device name must not contain (protocol.md 5.2, rule device-name-text): C0 and C1
# controls and DEL, the line and paragraph separators, and the bidirectional formatting characters.
DEVICE_NAME_REFUSED = re.compile("[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")


def rule_device_name(name):
    need(not DEVICE_NAME_REFUSED.search(name),
         "device-name-text: a device name contains a control, line-separator or bidirectional character")


def rule_genesis_payload(p):
    rule_device_name(p[3][4])
    need(p[6] != p[7], "genesis-vault-ids: account vault and personal vault have the same id")


def rule_chain(e):
    need((e[3] == 0) == (e[4] == ZERO32), "chain-prev-hash: zero prev_hash if and only if seq is 0")
    if e[5] == "rotation_begin":
        rule_rotation_begin_payload(e[6])
    if e[5] == "device_rename":
        need(e[6][1] == e[8], "chain-rename-self: a device renames only itself (device_id must equal the signer)")
        rule_device_name(e[6][2])
    elif e[5] == "genesis":
        rule_genesis_payload(e[6])
    elif e[5] in ("device_add", "device_add_recovery"):
        rule_device_name(e[6][4])


def rule_item(b):
    ids = [f[1] for f in b.get(4, [])]
    need(len(ids) == len(set(ids)), "item-field-ids-unique: two fields share a field_id")


def inner(signed):
    return signed[0].value


# Placeholder signatures (ADR 0117). Until real cryptographic vectors exist,
# chain-entry signatures in the vectors are deterministic MOCK signatures:
#   mock_sig(pub, label, msg) = SHAKE256("passreach-mock-sig" || 0x00 || H(pub) || label || 0x00 || msg, 4729)
# They let this script test WHO signed (signer rules, current IK_sig, rotation
# exclusion). They are not cryptography; implementations verify real signatures.
CHAIN_LABEL = b"passreach/v1/chain"


def mock_sig(pub, msg, label=CHAIN_LABEL):
    return hashlib.shake_256(b"passreach-mock-sig\x00" + H(pub) + label + b"\x00" + msg).digest(4729)


def signed_by(se, i, pub):
    return se[1][i] == mock_sig(pub, se[0].raw)


def rule_genesis_entry(se):
    e = inner(se)
    cert = e[6][3]
    need(e[8] == cert[1], "chain-genesis-signer: genesis signer must equal the device_id of the first DeviceCert")
    need(signed_by(se, 0, e[6][1]), "chain-signature: first genesis signature is not by IK_sig of the payload")
    need(signed_by(se, 1, cert[2]), "chain-signature: second genesis signature is not by DK_sig of the first device")


def rule_chain_history(entries, head_seq=None):
    """Full-chain signer rules (protocol.md 5.3, 5.4): applies to pages that start at genesis."""
    devices = {}          # device_id -> [sig_pub, active]
    ik = None             # current IK_sig_pub
    epoch = 0             # account epoch
    rot = None            # open rotation: [epoch, identity_rotate seen]
    for se in entries:
        e = inner(se)
        typ, p, signer = e[5], e[6], e[8]
        if typ == "genesis":
            rule_genesis_entry(se)
            ik = p[1]
            devices[p[3][1]] = [p[3][2], True]
            continue
        if typ == "device_add_recovery":
            need(signed_by(se, 0, ik), "chain-current-ik: device_add_recovery is not signed by the current IK_sig "
                 "(genesis or latest identity_rotate)")
        else:
            d = devices.get(signer)
            need(d is not None and d[1], "chain-signer-valid: signer is unknown, revoked, or excluded by an earlier "
                 "rotation_begin")
            need(signed_by(se, 0, d[0]), "chain-signature: device signature is not by the signer's DK_sig")
        if rot is not None and not rot[1]:
            need(typ == "identity_rotate", "chain-rotation-order: rotation_begin must be directly followed by "
                 "identity_rotate (one atomic rekey step)")
        if typ in ("device_add", "device_add_recovery"):
            need(p[1] not in devices, "chain-device-unique: device_id is already in the chain (a revoked id is never "
                 "re-added)")
            devices[p[1]] = [p[2], True]
        elif typ == "device_revoke":
            need(p[1] in devices and devices[p[1]][1], "chain-revoke-target: revoked device is unknown or already revoked")
            if p[1] in devices:
                devices[p[1]][1] = False
        elif typ == "rotation_begin":
            need(rot is None or rot[1], "chain-rotation-order: rotation_begin before the identity_rotate of an earlier "
                 "one")      # a complete pair replaces an open rotation (SCR-22)
            need(p[1] == epoch + 1, "chain-rotation-order: rotation_begin epoch must be the account epoch + 1")
            need(all(x in devices and devices[x][1] for x in p[2]),
                 "chain-rotation-order: remaining lists an unknown or revoked device")
            need(signer in p[2], "chain-rotation-order: the signer must be one of the remaining devices")
            for x, d in devices.items():
                if x not in p[2]:
                    d[1] = False      # excluded from here on (protocol.md 5.3)
            rot = [p[1], False, signer]
        elif typ == "identity_rotate":
            need(rot is not None and not rot[1] and p[5] == rot[0],
                 "chain-rotation-order: identity_rotate needs an open rotation_begin of the same epoch")
            need(rot is None or signer == rot[2],
                 "chain-rotation-order: identity_rotate must have the signer of its rotation_begin")
            need(signed_by(se, 1, ik), "chain-current-ik: old-IK signature of identity_rotate is not by the current "
                 "IK_sig")
            need(signed_by(se, 2, p[1]), "chain-signature: new-IK signature is not by the IK_sig_pub of the payload")
            ik, epoch = p[1], p[5]
            if rot is not None:
                rot[1] = True
        elif typ == "rotation_end":
            need(rot is not None and rot[1] and p[1] == rot[0],
                 "chain-rotation-order: rotation_end needs identity_rotate of the same epoch")
            rot = None
    if rot is not None and not rot[1] and head_seq is not None:
        need(head_seq != inner(entries[-1])[3], "chain-rotation-order: the chain head is a rotation_begin without "
             "its identity_rotate")


def rule_signed_commit(sc):
    rule_commit(inner(sc))


def rule_signed_chain(se):
    rule_chain(inner(se))
    e = inner(se)
    if e[5] == "genesis":
        rule_genesis_entry(se)
    elif e[5] == "identity_rotate":
        need(signed_by(se, 2, e[6][1]), "chain-signature: new-IK signature is not by the IK_sig_pub of the payload")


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


def rule_rotation_pairs(entries, head_seq=None):
    """Page rule (protocol.md 5.3 rule 5, ADR 0528 item 7): inside any page a rotation_begin is directly
    followed by identity_rotate with its epoch and signer, an identity_rotate that is not first in the page
    directly follows a rotation_begin, and the head is never an unpaired rotation_begin."""
    for i, se in enumerate(entries):
        e = inner(se)
        if e[5] == "rotation_begin" and i + 1 < len(entries):
            n = inner(entries[i + 1])
            need(n[5] == "identity_rotate" and n[6][5] == e[6][1] and n[8] == e[8],
                 "chain-rotation-order: rotation_begin must be directly followed by its identity_rotate "
                 "(same epoch and signer) inside the page")
        if e[5] == "identity_rotate" and i > 0:
            need(inner(entries[i - 1])[5] == "rotation_begin",
                 "chain-rotation-order: identity_rotate must directly follow its rotation_begin")
    if entries and head_seq is not None:
        last = inner(entries[-1])
        need(not (last[5] == "rotation_begin" and last[3] == head_seq),
             "chain-rotation-order: the chain head is a rotation_begin without its identity_rotate")


def rule_chain_page(entries, head_seq=None):
    previous = None
    for se in entries:
        rule_signed_chain(se)
        e = inner(se)
        if previous is not None:
            need(e[2] == inner(previous)[2], "chain-page-linked: entries of different accounts")
            need(e[3] == inner(previous)[3] + 1, "chain-page-linked: seq not consecutive")
            need(e[4] == H(previous[0].raw), "chain-page-linked: prev_hash does not match the previous entry")
        previous = se
    rule_rotation_pairs(entries, head_seq)
    if entries and inner(entries[0])[3] == 0:
        rule_chain_history(entries, head_seq)


def check_chain_head(entries, head):
    if entries:
        last = inner(entries[-1])
        need(head[0] >= last[3], "chain-head-hash: head seq is below the last delivered entry")
        if head[0] == last[3]:
            need(head[1] == H(entries[-1][0].raw),
                 "chain-head-hash: head hash must be H(embedded entry bytes), without signatures")


def rule_create_account(b):
    rule_signed_chain(b[2])
    g = inner(b[2])
    genesis = g[5] == "genesis"
    need(genesis, "create-account-genesis: entry must be the genesis entry")
    if genesis:     # the payload checks need a genesis payload (rule checks finish, ADR 0128 item 4)
        need(g[6][4] == H(strict_cbor.encode(b[3])), "create-account-genesis: pw_envelope_hash mismatch")
        need(g[6][5] == H(strict_cbor.encode(b[4])), "create-account-genesis: key_envelope_hash mismatch")
    need(g[2] == b[3][2] == b[4][2], "create-account-genesis: account_id differs between entry and envelopes")
    rule_genesis_bundle(b[6][1], b[6][2])
    rule_genesis_bundle(b[7][1], b[7][2])
    if genesis:
        need(inner(b[6][1])[2] == g[6][6], "create-account-genesis: account vault id differs from the genesis entry")
        need(inner(b[7][1])[2] == g[6][7], "create-account-genesis: personal vault id differs from the genesis entry")
    for vg in (b[6], b[7]):
        c = inner(vg[1])
        need(c[6] == g[2] and c[7] == g[8],
             "create-account-genesis: a vault genesis commit is not authored by the first device of this account")
        need(c[8] == 0, "create-account-genesis: a vault genesis commit made at account creation must name "
                        "author_chain_seq 0 (the chain is only the genesis entry)")


def rule_envelope_update(b):
    rule_signed_chain(b[3])
    e = inner(b[3])
    need(e[5] == "pw_envelope_hash", "envelope-update-entry: entry must be of type pw_envelope_hash")
    need(e[6][1] == H(strict_cbor.encode(b[1])), "envelope-update-entry: hash does not match the envelope")


def rule_recovery_update(b):
    rule_signed_chain(b[2])
    e = inner(b[2])
    need(e[5] == "recovery_set", "recovery-update-entry: entry must be of type recovery_set")
    need(e[6][1] == H(strict_cbor.encode(b[1])), "recovery-update-entry: hash does not match the envelope")
    need(e[2] == b[1][2], "recovery-update-entry: account_id differs between entry and envelope")


def rule_restore_upload(b):
    entries = b[1]
    rule_chain_page(entries)
    for i, se in enumerate(entries):
        typ = inner(se)[5]
        if typ == "rotation_begin":
            need(i + 1 < len(entries) and inner(entries[i + 1])[5] == "identity_rotate",
                 "restore-upload: rotation_begin is uploaded without its identity_rotate (the pair is atomic)")
        if typ == "identity_rotate":
            need(i > 0 and inner(entries[i - 1])[5] == "rotation_begin",
                 "restore-upload: identity_rotate is uploaded without its rotation_begin (the pair is atomic)")
    named = {2: None, 3: None, 4: None}     # envelope key -> hash named by the latest uploaded entry
    for se in entries:
        e = inner(se)
        typ, p = e[5], e[6]
        if typ == "genesis":
            named[2], named[3] = p[4], p[5]
        elif typ == "pw_envelope_hash":
            named[2] = p[1]
        elif typ == "identity_rotate":
            named[2], named[3], named[4] = p[3], p[4], None
        elif typ == "recovery_set":
            named[4] = p[1]
        elif typ == "recovery_revoke":
            named[4] = None
    for k in (2, 3, 4):
        if k in b:
            need(named[k] is not None and named[k] == H(strict_cbor.encode(b[k])),
                 "restore-envelope: an uploaded envelope is not the one the latest uploaded entry names")
        else:
            need(named[k] is None, "restore-envelope: an uploaded entry names an envelope that is not uploaded")


def check_id_maps(v):
    """Maps keyed by 16-byte ids hold at most 1024 entries (protocol.md 2.4)."""
    if isinstance(v, Tag24):
        check_id_maps(v.value)
    elif isinstance(v, list):
        for x in v:
            check_id_maps(x)
    elif isinstance(v, dict):
        if v and isinstance(next(iter(v)), bytes):
            need(len(v) <= 1024, "id-map-limit: a map keyed by 16-byte ids has more than 1024 entries")
        for x in v.values():
            check_id_maps(x)


def rule_verifier_update(b):
    need(1 in b or 2 in b, "verifier-update: at least one of k_auth and recovery_auth must be present")
    need((1 in b) == (3 in b) and (2 in b) == (4 in b),
         "verifier-update: a verifier and the hash of its envelope come together")


def rule_rekey(b):
    rule_signed_chain(b[1])
    rule_signed_chain(b[2])
    rb, e = inner(b[1]), inner(b[2])
    # Payload checks run only on an entry of the expected type (rule checks finish, ADR 0128 item 4).
    begin, rotate = rb[5] == "rotation_begin", e[5] == "identity_rotate"
    need(begin, "rekey-entry: first entry must be of type rotation_begin")
    need(rotate, "rekey-entry: second entry must be of type identity_rotate")
    need(e[3] == rb[3] + 1 and e[4] == H(b[1][0].raw),
         "rekey-atomic: identity_rotate must directly follow rotation_begin (seq + 1, prev_hash)")
    if begin and rotate:
        need(e[6][5] == rb[6][1], "rekey-atomic: identity_rotate epoch differs from rotation_begin")
    need(e[8] == rb[8], "rekey-atomic: both entries must have the same signer")
    if rotate:
        need(e[6][3] == H(strict_cbor.encode(b[3])), "rekey-entry: pw_envelope_hash mismatch")
        need(e[6][4] == H(strict_cbor.encode(b[4])), "rekey-entry: key_envelope_hash mismatch")
        need(e[6][5] == b[4][3], "rekey-entry: key envelope epoch differs from identity_rotate")
    grants = [g[1] for g in b[6]]
    sorted_unique(grants, "rekey-grants: grants by device_id")
    if begin:
        need(set(grants) == set(rb[6][2]) - {rb[8]},
             "rekey-grants: one grant per remaining device except the signer, and no other")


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
    if b[1]:
        last = inner(b[1][-1])
        need(b[3][0] >= last[3], "commits-head-hash: head counter is below the last delivered commit")
        if b[3][0] == last[3]:
            need(b[3][1] == H(b[1][-1][0].raw),
                 "commits-head-hash: head hash must be H(embedded commit bytes), without the signature")
    # records: each matches an op of the page; the latest op of every item that is
    # not purged later in the page has its record (protocol.md 6.4, api.md 2.7)
    ops = {}
    latest = {}
    for sc in b[1]:
        c = inner(sc)
        for o in c[9]:
            ops[(o[0], o[1], o[2])] = True
            latest[o[0]] = (o[1], o[2])
        for item in c[10]:
            latest.pop(item, None)
    got = {}
    for r in b[2]:
        key = (r[3], r[4], H(strict_cbor.encode(r)))
        need(key in ops, "commits-records-match: a record matches no op of the delivered commits")
        got[(r[3], r[4])] = True
    for item, (rev, _) in latest.items():
        need((item, rev) in got, "commits-records-complete: the record of the latest op of an item is missing")


def rule_snapshot(b):
    rule_signed_commit(b[1])
    for r in b[2]:
        rule_record(r)
    sorted_unique([r[3] for r in b[2]], "snapshot-records-sorted")
    if b[3] is not None:
        need(len(b[2]) > 0, "snapshot-cursor: next is set on a page without records")
        need(not b[2] or b[3] == b[2][-1][3], "snapshot-cursor: next must be the item_id of the last record delivered "
                                  "(exclusive cursor)")


# Entry types POST /v1/account/chain takes; the others have their own endpoint (api.md 2.6, SCR-03).
CHAIN_APPEND_TYPES = ("device_add", "device_add_recovery", "device_revoke", "security_state", "recovery_revoke",
                      "rotation_end", "device_rename")


def rule_chain_append(b):
    rule_signed_chain(b[1])
    need(inner(b[1])[5] in CHAIN_APPEND_TYPES,
         "chain-append-type: this entry type has its own endpoint and is not taken by POST /v1/account/chain")


def rule_audit(b):
    ids = [ev[1] for ev in b[1]]
    need(all(x < y for x, y in zip(ids, ids[1:])), "audit-ascending: event ids must be unique and ascending")


def rule_response_sig_input(v):
    if v[7] == bytes(16):
        need(v[5] in (400, 429, 503), "response-zero-nonce: only 400, 429 and 503 answer a request without a "
                                      "valid nonce (api.md 1.7)")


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
    "DeviceCert": lambda b: rule_device_name(b[4]),
    "GenesisPayload": rule_genesis_payload,
    "DeviceRenamePayload": lambda b: rule_device_name(b[2]),
    "PairingMacInput": lambda b: rule_device_name(b[5]),
    "PairingTranscript": lambda b: rule_device_name(b[8]),
    "PairingHello": lambda b: rule_device_name(b[4]),
    "PairingStatusResponse": lambda b: b[1] is None or rule_device_name(b[1][4]),
    "DeviceInfo": lambda b: rule_device_name(b[2]),
    "DevicesResponse": lambda b: [rule_device_name(d[2]) for d in b[1]],
    "ChainEntry": rule_chain,
    "SignedChainEntry": rule_signed_chain,
    "ItemBody": rule_item,
    "VaultGenesis": lambda b: rule_genesis_bundle(b[1], b[2]),
    "CreateVaultRequest": lambda b: rule_genesis_bundle(b[2], b[3]),
    "CreateAccountRequest": rule_create_account,
    "EnvelopeUpdateRequest": rule_envelope_update,
    "RekeyRequest": rule_rekey,
    "RecoveryUpdateRequest": rule_recovery_update,
    "RestoreUploadRequest": rule_restore_upload,
    "VerifierUpdateRequest": rule_verifier_update,
    "BootstrapResponse": lambda b: (rule_chain_page(b[1], b[4]),
                                    need(not b[1] or b[4] >= inner(b[1][-1])[3],
                                         "chain-head-hash: head_seq is below the last entry")),
    "ChainListResponse": lambda b: (rule_chain_page(b[1], b[2][0]), check_chain_head(b[1], b[2])),
    "ChainAppendRequest": rule_chain_append,
    "AuditResponse": rule_audit,
    "ServerResponseSigInput": rule_response_sig_input,
    "CommitsResponse": rule_commits_response,
    "SnapshotResponse": rule_snapshot,
    "CommitPushRequest": rule_push,
}
for _name in ("ChainGenesis", "ChainDeviceAdd", "ChainDeviceAddRecovery", "ChainDeviceRevoke", "ChainPwEnvelopeHash",
              "ChainSecurityState", "ChainIdentityRotate", "ChainRecoverySet", "ChainRecoveryRevoke",
              "ChainRotationBegin", "ChainRotationEnd", "ChainDeviceRename"):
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


def recovery_code_typed(text):
    """The reader for typed recovery codes (protocol.md 4.4): spaces and '-' ignored, any case, RC optional."""
    compact = "".join(c for c in text if c not in "- ").upper()
    if len(compact) == 54 and compact.startswith("RC"):
        compact = compact[2:]
    return b32_decode(compact, 32)


def check_recovery_code_text(text):
    """The printed form, and that the lenient reader takes it too."""
    prefix, _, rest = text.partition("-")
    groups = rest.split("-")
    if prefix != "RC" or len(groups) != 13 or any(len(g) != 4 for g in groups):
        raise FormatError("expected RC- and 13 groups of 4 characters separated by '-'")
    if b32_decode("".join(groups), 32) != recovery_code_typed(text):
        raise FormatError("printed and typed reading differ")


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


def check_safety_number(text):
    data, words = text.split(":")
    digest = H(b"passreach/v1/sas\x00" + bytes.fromhex(data))
    bits = "".join("{:08b}".format(b) for b in digest)
    with open(os.path.join(SPEC, "sas-words.txt")) as f:
        listed = f.read().splitlines()
    want = " ".join(listed[int(bits[i:i + 11], 2)] for i in range(0, 66, 11))
    if words != want:
        raise FormatError("not the words of this SasInput")


def check_password_nfkc(text):
    typed, normalised = (bytes.fromhex(p).decode() for p in text.split(":"))
    if unicodedata.normalize("NFKC", typed) != normalised:
        raise FormatError("not the NFKC form")


def check_vault_key_derivation(text):
    """URK || account_id || u32be(epoch) || vault_id : VR || VK || VC (protocol.md 4.3, 6.6, SCR-22)."""
    given, result = (bytes.fromhex(p) for p in text.split(":"))
    urk, account, epoch, vault = given[:32], given[32:48], given[48:52], given[52:]

    def derive(ikm, info):
        extracted = hmac.digest(b"\x00" * 64, ikm, "sha512")
        return hmac.digest(extracted, info + b"\x01", "sha512")[:32]

    root = derive(urk, b"passreach/v1/vault-root" + account + epoch)
    commitment = H(b"passreach/v1/vault-commitment\x00" + strict_cbor.encode(
        [0, "vault-root", account, int.from_bytes(epoch, "big"), root]))
    if result != root + derive(root, b"passreach/v1/vault-key" + vault) + commitment:
        raise FormatError("not the root, vault key and commitment of this input")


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
    "recovery-code-text": ("text", check_recovery_code_text),
    "pairing-link": ("text", check_pairing_link),
    "invite-link": ("text", check_invite_link),
    "kit-link": ("text", check_kit_link),
    "padded-plaintext": ("hex", check_padded_plaintext),
    "safety-number": ("text", check_safety_number),
    "password-nfkc": ("text", check_password_nfkc),
    "vault-key-derivation": ("text", check_vault_key_derivation),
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


class _OtherTag:
    """Tag 25 around the bytes of a tag-24 item (used only by the CDDL shadow check)."""

    def __init__(self, raw):
        self.raw = raw


def _shadow_encode(v):
    if isinstance(v, _OtherTag):
        return b"\xd8\x19" + strict_cbor.encode(v.raw)
    if isinstance(v, Tag24):
        return strict_cbor.encode(Tag24(_shadow_encode(v.value), None))
    if isinstance(v, list):
        return strict_cbor._enc_head(4, len(v)) + b"".join(_shadow_encode(x) for x in v)
    if isinstance(v, dict):
        pairs = sorted((strict_cbor.encode(k), _shadow_encode(x)) for k, x in v.items())
        return strict_cbor._enc_head(5, len(pairs)) + b"".join(k + x for k, x in pairs)
    return strict_cbor.encode(v)


def _shadow_mutants(v):
    """CDDL shadow (ADR 0528 item 5, SCR-08). The pinned cddl 0.10.7 accepts a map whose keys have type T
    where T itself is expected (a map of uint keys passes as a uint), and ignores a tag where the schema
    declares none (tag 24 passes as anything). For every map below the root, yield the value with that map
    replaced by its first key; for every tag-24 item, yield the value with tag 25 in its place. If the cddl
    tool accepts such a mutant, the original was accepted only through the defect."""
    def walk(node, rebuild, root):
        if isinstance(node, Tag24):
            yield "tag 24 where the schema declares no tag", rebuild(_OtherTag(node.raw))
            for m in walk(node.value, lambda x: rebuild(Tag24(None, x)), False):
                yield m
        elif isinstance(node, list):
            for i, x in enumerate(node):
                for m in walk(x, lambda y, i=i: rebuild(node[:i] + [y] + node[i + 1:]), False):
                    yield m
        elif isinstance(node, dict):
            if not root and node:
                first = min(node, key=strict_cbor.encode)
                yield "a map where the schema expects a value of its key type", rebuild(first)
            for k, x in node.items():
                for m in walk(x, lambda y, k=k: rebuild({**node, k: y}), False):
                    yield m
    return list(walk(v, lambda x: x, True))


def cddl_shadow(cddl_bin, schema, rule, values, tmp):
    """Return {index: message} for values the CDDL stage accepted only through a tool defect."""
    blobs, owner = [], {}
    for i, v in values:
        for why, mutant in _shadow_mutants(v):
            owner[len(blobs)] = (i, why)
            blobs.append((len(blobs), _shadow_encode(mutant)))
    found = {}
    for j, (ok, _msg) in run_cddl(cddl_bin, schema, rule + "-shadow", blobs, tmp).items():
        i, why = owner[j]
        if ok and i not in found:
            found[i] = "cddl-shadow: " + why
    return found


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
                if not v["valid"] and v.get("fails") == "rule" and not v.get("rule_id"):
                    errors.append("%s/%s: rule example without a rule_id (ADR 0528 item 3)" % (name, v["id"]))
                if "also_breaks" in v and (v["valid"] or v.get("fails") != "rule"):
                    errors.append("%s/%s: also_breaks on a vector that does not fail at the rule stage"
                                  % (name, v["id"]))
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
                    if doc.get("schema") == "closed":
                        passed = [(i, decoded[i]) for i in decoded if i not in outcome]
                        for i, msg in cddl_shadow(cddl_bin, schema, name, passed, tmp).items():
                            outcome[i] = ("cddl", msg)
                for i in decoded:
                    if i in outcome:
                        continue
                    rule = RULES.get(name)
                    try:
                        check_id_maps(decoded[i])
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
                        if "code" in v:     # decoded bytes and typed forms (RecoveryCodeText)
                            for typed in [v[field]] + v["typed"]:
                                if recovery_code_typed(typed) != bytes.fromhex(v["code"]):
                                    raise FormatError("typed form does not give the code: %r" % typed)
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
                    elif "rule_id" in v and not msg.startswith(v["rule_id"] + ":"):
                        bad += 1
                        errors.append("%s: rejected by another rule (%s), declared rule %s" % (vid, msg, v["rule_id"]))
                    elif stage == "rule" and (set(rule_ids_broken(RULES.get(name), decoded[i]))
                                              - {v.get("rule_id")}) != set(v.get("also_breaks", [])):
                        bad += 1
                        errors.append("%s: breaks the rules %s besides %s, declares also_breaks %s; a rule vector "
                                      "breaks exactly one rule unless its defect cannot avoid more (ADR 0128 "
                                      "item 4)" % (vid, sorted(set(rule_ids_broken(RULES.get(name), decoded[i]))
                                                               - {v.get("rule_id")}), v.get("rule_id"),
                                                   v.get("also_breaks", [])))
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
