#!/usr/bin/env python3
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0

# End-to-end recovery code (R-01) of CLI instances against a real passreachd
# (`just recovery-e2e`; usage: recovery-e2e.py <dir with passreach and
# passreachd>). Device A creates the account, an item and a recovery code;
# device B recovers with kit + code + a new password and sees the item; A,
# locked, recovers with the code alone and keeps its device id; replacing
# the code invalidates the old one; removing it closes the path; passwd
# changes the master password; kit --out writes the emergency kit. The server
# runs with --no-rate-limits (every one-shot CLI process logs in again).

import re, subprocess, sys, tempfile, socket
BIN = sys.argv[1]
CLI, SRV = f"{BIN}/passreach", f"{BIN}/passreachd"
PW, PW2, PW3 = "correct horse battery staple", "a brand new master password", "and yet another one"
tmp = tempfile.mkdtemp(prefix="recovery-e2e-")
s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
srv = subprocess.Popen([SRV, "--data", f"{tmp}/srv", "--port", str(port), "--new-invite", "--no-rate-limits"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
invite = None
for line in srv.stdout:
    if line.startswith("link"):
        invite = line.split(None, 1)[1].strip(); break
assert invite, "no invite"

def run(dirname, *args, inp=""):
    return subprocess.run([CLI, "--data-dir", f"{tmp}/{dirname}", *args], input=inp,
                          capture_output=True, text=True, timeout=180)

def cli(dirname, *args, inp=""):
    r = run(dirname, *args, inp=inp)
    if r.returncode != 0:
        print(r.stdout, r.stderr); raise SystemExit(f"cli {args} failed")
    return r.stdout

def code_of(out):
    m = re.search(r"RC(-[A-Z2-7]{4}){13}", out)
    assert m, out
    return m.group(0)

try:
    out = cli("a", "init", invite, "--yes", inp=f"{PW}\nsaved\n")
    kit = re.search(r"passreach:kit\?\S+", out).group(0)
    open(f"{tmp}/kit", "w").write(kit)
    cli("a", "add", "Mail", "--username", "alice", inp=f"{PW}\npw-mail\n")
    assert "No recovery code" in cli("a", "recovery-code", inp=f"{PW}\n")
    # Wrong master password: refused, nothing created.
    r = run("a", "recovery-code", "create", inp=f"{PW}\nwrong password\n")
    assert r.returncode != 0, (r.stdout, r.stderr)
    code1 = code_of(cli("a", "recovery-code", "create", inp=f"{PW}\n{PW}\n"))
    assert "is set up" in cli("a", "recovery-code", inp=f"{PW}\n")
    devs_a = cli("a", "devices", inp=f"{PW}\n")
    print("code 1:", code1[:8] + "…")

    # New device B: kit + code + new password.
    out = cli("b", "recover", "--kit-file", f"{tmp}/kit", "--device-name", "laptop", inp=f"{code1}\n{PW2}\n{PW2}\n")
    print("B recover:", out.strip().splitlines()[0])
    assert "Mail" in cli("b", "ls", inp=f"{PW2}\n")
    assert run("b", "ls", inp=f"{PW}\n").returncode != 0, "old password still opens B"

    # A (locked) recovers with the code alone and keeps its id.
    cli("a", "recover", inp=f"{code1}\n{PW3}\n{PW3}\n")
    assert "Mail" in cli("a", "ls", inp=f"{PW3}\n")
    devs = cli("a", "devices", inp=f"{PW3}\n")
    assert devs.count("\n") == devs_a.count("\n") + 1, (devs_a, devs)  # only B was added

    # A renames itself (SCR-10); B sees the new name after its sync.
    assert "Work laptop" in cli("a", "devices", "rename", "Work laptop", inp=f"{PW3}\n")
    assert run("a", "devices", "rename", "x" * 65, inp=f"{PW3}\n").returncode != 0
    assert run("a", "devices", "rename", "x\n00000000  Phone\x1b[2K", inp=f"{PW3}\n").returncode != 0
    for d, pw in (("a", PW3), ("b", PW2 if run("b", "ls", inp=f"{PW2}\n").returncode == 0 else PW3)):
        cli(d, "sync", inp=f"{pw}\n")
        assert "Work laptop" in cli(d, "devices", inp=f"{pw}\n"), d

    # Replace on A: the old code stops working.
    code2 = code_of(cli("a", "recovery-code", "create", "--yes", inp=f"{PW3}\n{PW3}\n"))
    assert code2 != code1
    r = run("c", "recover", "--kit-file", f"{tmp}/kit", inp=f"{code1}\n{PW2}\n{PW2}\n")
    assert r.returncode != 0, (r.stdout, r.stderr)

    # Remove: the new code is refused too.
    cli("a", "recovery-code", "remove", "--yes", inp=f"{PW3}\n{PW3}\n")
    assert "No recovery code" in cli("a", "recovery-code", inp=f"{PW3}\n")
    r = run("c", "recover", "--kit-file", f"{tmp}/kit", inp=f"{code2}\n{PW2}\n{PW2}\n")
    assert r.returncode != 0, (r.stdout, r.stderr)

    # Change the master password on A; the old one stops working.
    PW4 = "the fourth master password"
    r = run("a", "passwd", inp=f"{PW3}\nwrong password\n{PW4}\n")
    assert r.returncode != 0, (r.stdout, r.stderr)
    cli("a", "passwd", inp=f"{PW3}\n{PW3}\n{PW4}\n")
    assert "Mail" in cli("a", "ls", inp=f"{PW4}\n")
    assert run("a", "ls", inp=f"{PW3}\n").returncode != 0, "old password still opens A"

    # Emergency kit again, as a file (mode 600, not overwritten).
    cli("a", "kit", "--out", f"{tmp}/kit.txt", inp=f"{PW4}\n{PW4}\n")
    import os, stat
    assert stat.S_IMODE(os.stat(f"{tmp}/kit.txt").st_mode) == 0o600
    assert kit in open(f"{tmp}/kit.txt").read()
    assert run("a", "kit", "--out", f"{tmp}/kit.txt", inp=f"{PW4}\n{PW4}\n").returncode != 0
    print("OK: recovery code create, recover (new and locked device), replace, remove, passwd, kit")
finally:
    srv.terminate()
    srv.wait(timeout=10)
