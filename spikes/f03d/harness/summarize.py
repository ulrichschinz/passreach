# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
"""Markdown tables from results/<round>/*.json: python3 -I harness/summarize.py results/round1 ..."""

import json
import pathlib
import sys


def rows(name, r, prefix=""):
    """Yield (env, impl, m, mode, median, p95, runs) from one result object."""
    if "error" in r:
        yield (prefix + name, "ERROR " + r["error"][:80], "", "", "", "", "")
        return
    for k, s in r.get("timings_ms", {}).items():
        parts = k.split("/")
        impl, m = parts[0], parts[1]
        mode = parts[2] if len(parts) > 2 else "warm (after warm-up)"
        yield (prefix + name, impl, m, mode, s["median"], s["p95"], s["runs"])


def checks(name, r):
    if "selftest" not in r:
        return None
    st = r["selftest"]["passed"]
    tags = all(r.get("tag_match", {}).values()) and bool(r.get("tag_match"))
    errs = r.get("errors") or []
    mem = r.get("memory_bytes", {}).get("256")
    return f"| {name} | {'pass' if st else 'FAIL'} | {'identical' if tags else 'DIFFER'} | {mem} | {'; '.join(errs) or '-'} |"


for d in map(pathlib.Path, sys.argv[1:]):
    print(f"\n### {d.name}\n")
    up = (d / "uptime.log").read_text().splitlines() if (d / "uptime.log").exists() else []
    out, chk = [], []
    for f in sorted(d.glob("*.json")):
        r = json.loads(f.read_text())
        if "event_page" in r:
            for sub in ("event_page", "worker_from_event_page"):
                out += rows(f"{f.stem}/{sub}", r[sub])
                chk.append(checks(f"{f.stem}/{sub}", r[sub]))
        else:
            out += rows(f.stem, r)
            chk.append(checks(f.stem, r))
    print("| environment | implementation | m MiB | mode | median ms | p95 ms | runs |")
    print("|---|---|---|---|---|---|---|")
    for row in out:
        print("| " + " | ".join(str(x) for x in row) + " |")
    print("\n| environment | RFC 9106 self-test | tags vs native | wasm memory after 256 MiB (bytes) | errors |")
    print("|---|---|---|---|---|")
    for c in chk:
        if c:
            print(c)
    print("\nLoad (uptime) per run:\n")
    for line in up:
        print("    " + line)
