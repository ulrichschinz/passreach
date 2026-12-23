#!/usr/bin/env python3
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# End-to-end pairing of two CLI instances against a real passreachd
# (`just pair-e2e`; usage: pair-e2e.py <dir with passreach and passreachd>).
# Device A creates the account and three items, `pair start` / `pair join`
# pair device B, both safety numbers must agree, B must see all items and A
# must see what B adds. The server runs with --no-rate-limits unless
# KEEP_LIMITS is set: every one-shot CLI process logs in again, and the
# auth limit (10/min per device, spec/api.md 1.6) is meant for people, not
# for this script.

import os, re, subprocess, sys, tempfile, time, socket
BIN = sys.argv[1]
CLI, SRV = f"{BIN}/passreach", f"{BIN}/passreachd"
PW = "correct horse battery staple"
tmp = tempfile.mkdtemp(prefix="pair-e2e-")
s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
srv = subprocess.Popen([SRV, "--data", f"{tmp}/srv", "--port", str(port), "--new-invite"] + (["--no-rate-limits"] if not os.environ.get("KEEP_LIMITS") else []),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
invite = None
for line in srv.stdout:
    if line.startswith("link"):
        invite = line.split(None, 1)[1].strip(); break
assert invite, "no invite"
def cli(dirname, *args, inp=""):
    r = subprocess.run([CLI, "--data-dir", f"{tmp}/{dirname}", *args], input=inp,
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        print(r.stdout, r.stderr); raise SystemExit(f"cli {args} failed")
    return r.stdout
try:
    cli("a", "init", invite, "--yes", inp=f"{PW}\nsaved\n")
    for name in ["Mail", "Bank", "Shop"]:
        cli("a", "add", name, "--username", "alice", inp=f"{PW}\npw-{name}\n")
    a = subprocess.Popen([CLI, "--data-dir", f"{tmp}/a", "pair", "start"], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    a.stdin.write(PW + "\n"); a.stdin.flush()
    link = None
    for line in a.stdout:
        if line.strip().startswith("passreach:pair?"):
            link = line.strip(); break
    assert link, "no pairing link"
    open(f"{tmp}/link", "w").write(link)
    b = subprocess.Popen([CLI, "--data-dir", f"{tmp}/b", "pair", "join", "--link-file", f"{tmp}/link",
                          "--device-name", "phone"], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    sas_b = None
    for line in b.stdout:
        if line.startswith("Safety number:"):
            sas_b = line.split(":", 1)[1].strip(); break
    b.stdin.write("y\n"); b.stdin.flush()
    sas_a = None
    for line in a.stdout:
        if line.startswith("Safety number:"):
            sas_a = line.split(":", 1)[1].strip(); break
    print("safety numbers:", sas_a, "|", sas_b)
    assert sas_a == sas_b and sas_a
    a.stdin.write("y\n" + PW + "\n"); a.stdin.flush()
    out_a, err_a = a.communicate(timeout=120)
    out_b, err_b = b.communicate(timeout=120)
    print("A:", out_a.strip()); print("B:", out_b.strip())
    assert a.returncode == 0 and b.returncode == 0, (err_a, err_b)
    ls_b = cli("b", "ls", inp=f"{PW}\n")
    print("B ls:\n" + ls_b)
    for name in ["Mail", "Bank", "Shop"]:
        assert name in ls_b, name
    print("A ls before B add:\n" + cli("a", "ls", inp=f"{PW}\n"))
    cli("b", "add", "Phone", "--username", "bob", inp=f"{PW}\npw-phone\n")
    ls_a = cli("a", "ls", inp=f"{PW}\n")
    assert "Phone" in ls_a, ls_a
    print("OK: both devices see all items")
    # Devices management (F-pairing task 2): A lists both devices, revokes B
    # (master password, ADR 0126); B loses access at its next sync. --yes:
    # it was surely locked, so no key rotation (the tests of
    # pr-client cover that one).
    devs = cli("a", "devices", inp=f"{PW}\n")
    print("A devices:\n" + devs)
    assert "phone" in devs and "(this device)" in devs, devs
    assert "last seen just now" in devs, devs
    # "No" to the list of devices that stay changes nothing (SCR-15).
    # A key rotation left open: its list of devices is fixed, so `--drop` is
    # refused, and `rotate` finishes it (SCR-15).
    out = cli("a", "rotate", inp=f"{PW}\ny\ny\n{PW}\nn\n")
    assert "stays open" in out, out
    r = subprocess.run([CLI, "--data-dir", f"{tmp}/a", "rotate", "--yes", "--drop", "phone"],
                       input=f"{PW}\n{PW}\n", capture_output=True, text=True, timeout=120)
    assert r.returncode != 0 and "already open" in r.stderr, (r.stdout, r.stderr)
    out = cli("a", "rotate", inp=f"{PW}\n{PW}\ny\n")
    assert "already open" in out and "Key rotation finished." in out, out
    assert "No key rotation is open" in cli("a", "rotate", "status", inp=f"{PW}\n")
    print("OK: an open rotation keeps its devices and is finished")
    r = subprocess.run([CLI, "--data-dir", f"{tmp}/a", "devices", "revoke", "phone"],
                       input=f"{PW}\nn\nn\n", capture_output=True, text=True, timeout=120)
    assert r.returncode != 0 and "nothing was changed" in r.stderr, (r.stdout, r.stderr)
    assert "(revoked)" not in cli("a", "devices", inp=f"{PW}\n")
    # A wrong master password is refused before anything changes.
    r = subprocess.run([CLI, "--data-dir", f"{tmp}/a", "devices", "revoke", "phone", "--yes"],
                       input=f"{PW}\nwrong password\n", capture_output=True, text=True, timeout=120)
    assert r.returncode != 0, (r.stdout, r.stderr)
    assert "(revoked)" not in cli("a", "devices", inp=f"{PW}\n")
    out = cli("a", "devices", "revoke", "phone", inp=f"{PW}\ny\ny\n{PW}\n")
    print("A revoke:", out.strip())
    devs = cli("a", "devices", inp=f"{PW}\n")
    assert re.search(r"phone.*\(revoked\)", devs), devs
    r = subprocess.run([CLI, "--data-dir", f"{tmp}/b", "sync"], input=f"{PW}\n",
                       capture_output=True, text=True, timeout=120)
    print("B sync after revoke:", r.returncode, r.stdout.strip(), r.stderr.strip())
    assert r.returncode != 0, "revoked device could still sync"
    assert "Phone" in cli("a", "ls", inp=f"{PW}\n")
    print("OK: revoked device lost access")
finally:
    srv.terminate()
    print("SERVER:", srv.stdout.read()[-3000:])
