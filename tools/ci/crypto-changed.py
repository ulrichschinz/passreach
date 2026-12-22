#!/usr/bin/env python3
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
"""Does base..head touch what pr-crypto's long gates test? (ADR 0701)

Usage: crypto-changed.py BASE [HEAD]    prints "true" or "false" (reason on stderr)
       crypto-changed.py --self-test

"true" when in doubt: unknown base, unreadable file, any error.
"""
import re
import subprocess
import sys
import tomllib

# Directories (with a trailing /) and files the long gates depend on.
PATHS = (
    "crates/pr-crypto/",
    "tools/test-dit/",
    ".cargo/",
    ".config/",
    "Cargo.toml",
    "rust-toolchain.toml",
    "tools/ci/crypto-changed.py",
    ".github/workflows/ci.yml",
)
ROOT_PACKAGE = "pr-crypto"


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def show(rev, path):
    return git("show", f"{rev}:{path}")


def closure(lock_text):
    """Every package pr-crypto reaches in Cargo.lock (dev-dependencies included)."""
    packages = tomllib.loads(lock_text)["package"]
    by_name = {}
    for p in packages:
        by_name.setdefault(p["name"], []).append(p)
    seen, todo = {}, [by_name[ROOT_PACKAGE][0]]
    while todo:
        p = todo.pop()
        key = (p["name"], p["version"], p.get("source"))
        if key in seen:
            continue
        seen[key] = p.get("checksum")
        for dep in p.get("dependencies", []):
            name, *rest = dep.split()
            todo += [q for q in by_name[name] if not rest or q["version"] == rest[0]]
    return seen


def recipes(justfile):
    """The justfile parts the long gates run: their section and the nightly."""
    section = re.search(r"^# --- pr-crypto gates.*?(?=^# --- )", justfile, re.M | re.S)
    nightly = re.search(r"^nightly_toolchain.*$", justfile, re.M)
    return section.group(0), nightly.group(0)


def reason(base, head):
    """Why the long gates must run, or None."""
    changed = git("diff", "--name-only", "--no-renames", base, head).splitlines()
    for path in changed:
        if any(path.startswith(p) if p.endswith("/") else path == p for p in PATHS):
            return path
    if "Cargo.lock" in changed and closure(show(base, "Cargo.lock")) != closure(show(head, "Cargo.lock")):
        return "Cargo.lock: a dependency of pr-crypto"
    if "justfile" in changed and recipes(show(base, "justfile")) != recipes(show(head, "justfile")):
        return "justfile: a pr-crypto recipe"
    return None


def self_test():
    def lock(a="1", c="1", used=True):
        return f"""
[[package]]
name = "pr-crypto"
version = "0"
dependencies = [{'"a"' if used else ''}]
[[package]]
name = "a"
version = "{a}"
dependencies = ["b 1"]
[[package]]
name = "b"
version = "1"
checksum = "x"
[[package]]
name = "b"
version = "2"
[[package]]
name = "c"
version = "{c}"
"""
    assert {k[:2] for k in closure(lock())} == {("pr-crypto", "0"), ("a", "1"), ("b", "1")}
    assert closure(lock()) == closure(lock(c="2")), "an unrelated package counts"
    assert closure(lock()) != closure(lock(a="2")), "a dependency does not count"
    assert closure(lock()) != closure(lock().replace('"x"', '"y"')), "a checksum does not count"
    head = open("justfile", encoding="utf-8").read()
    assert "crypto-fuzz seconds" in recipes(head)[0] and "crypto-timing n" in recipes(head)[0]
    assert ROOT_PACKAGE in {k[0] for k in closure(open("Cargo.lock", encoding="utf-8").read())}
    empty = git("hash-object", "-t", "tree", "/dev/null").strip()
    assert reason(empty, "HEAD"), "everything new must run the gates"
    assert reason("HEAD", "HEAD") is None
    print("crypto-changed: self-test passed.", file=sys.stderr)


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        sys.exit()
    try:
        why = reason(sys.argv[1], (sys.argv[2:] or ["HEAD"])[0])
    except Exception as e:  # in doubt the gates run
        why = f"cannot compare ({type(e).__name__})"
    print(f"crypto-changed: {why or 'nothing the long gates test'}", file=sys.stderr)
    print("true" if why else "false")
