#!/usr/bin/env python3
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
"""Do the new and changed tests prove the change? (ADR 0701)

Usage: red-probe.py [BASE]      (default: the merge base with main)

Works on committed changes, in its own worktree, never in this checkout.
1. Runs the new and changed tests on HEAD: they must be green there.
2. Puts the product code back to BASE, keeps the tests, runs them again.
A test that is still green does not prove the change. This is a report, not
a gate: a test that pins existing behaviour is rightly green.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
EXT = "apps/extension"
JOBS = os.environ.get("PR_PROBE_JOBS", "8")


def git(*args, cwd=ROOT):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


def is_test_file(path):
    return bool(re.search(r"(^|/)tests/|(^|/)src/(.*/)?tests\.rs$", path))


def is_product(path):
    if is_test_file(path):
        return False
    return bool(re.match(r"(crates|tools)/.*/src/|apps/extension/(src|public)/|i18n/[a-z]+/", path))


def changed_lines(base, head, path):
    """Line numbers of `path` in head that are new or changed."""
    lines = set()
    for m in re.finditer(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", git("diff", "-U0", base, head, "--", path), re.M):
        first, count = int(m[1]), int(m[2] or 1)
        lines.update(range(first, first + count))
    return lines


def rust_tests(text):
    """(name, first line, last line) of every #[test] function."""
    src, found = text.splitlines(), []
    for i, line in enumerate(src):
        if not re.match(r"\s*#\[(tokio::)?test\b", line):
            continue
        for j in range(i + 1, min(i + 12, len(src))):
            m = re.match(r"(\s*)(?:pub )?(?:async )?fn (\w+)", src[j])
            if m:
                end = next((k for k in range(j, len(src)) if src[k].rstrip() == m[1] + "}"), j)
                found.append((m[2], i + 1, end + 1))
                break
    return found


def ts_tests(text):
    """{first line: last line} of every test(...) call."""
    src, found = text.splitlines(), {}
    for i, line in enumerate(src):
        m = re.match(r"(\s*)test(\.\w+)?\(", line)
        if m:
            end = next((k for k in range(i, len(src)) if re.match(re.escape(m[1]) + r"\}?\);", src[k])), i)
            found[i + 1] = end + 1
    return found


def inline_module(text):
    """Start of a `#[cfg(test)] mod x {` that runs to the end of the file."""
    m = re.search(r"^#\[cfg\(test\)\]\n(?:#\[.*\n)*mod \w+ \{\n(?:(?: .*)?\n)*\}\s*\Z", text, re.M)
    return m.start() if m else None


def package_of(path):
    d = (ROOT / path).parent
    while not (d / "Cargo.toml").exists() or "[package]" not in (d / "Cargo.toml").read_text():
        d = d.parent
    return re.search(r'^name = "(.+?)"', (d / "Cargo.toml").read_text(), re.M)[1], d


def run_rust(tree, wanted, target_dir):
    """{(package, target): {test: 'pass' | 'fail' | 'not run'}}, or None if it does not build."""
    out = {}
    for (package, target), names in wanted.items():
        where = ["--lib", "--bins"] if target == "src" else ["--test", target]
        expr = " or ".join(f"test(/(^|::){n}$/)" for n in sorted(names))
        env = {**os.environ, "CARGO_TARGET_DIR": str(target_dir), "NO_COLOR": "1", "CARGO_TERM_COLOR": "never"}
        base = ["cargo", "nextest", "run", "--all-features", "-p", package, "--cargo-quiet"]
        p = subprocess.run([*base[:3], "--no-run", *base[3:], "--build-jobs", JOBS, *where], cwd=tree, env=env,
                           capture_output=True, text=True)
        if p.returncode and "no bin targets" in p.stderr:
            where = ["--lib"]
            p = subprocess.run([*base[:3], "--no-run", *base[3:], "--build-jobs", JOBS, *where], cwd=tree, env=env,
                               capture_output=True, text=True)
        if p.returncode:
            first = re.search(r"^error.*$", p.stderr, re.M)
            out[package, target] = first[0] if first else "build failed"
            continue
        p = subprocess.run([*base, "--no-fail-fast", "-j", JOBS, "--status-level", "all", "-E", expr, *where],
                           cwd=tree, env=env, capture_output=True, text=True)
        seen = dict.fromkeys(names, "not run")
        for m in re.finditer(r"^\s*(PASS|FAIL|TIMEOUT|SIG\w+|ABORT|LEAK) \[.*?\]\s+(?:\(.*?\)\s+)?(.+)$",
                             p.stdout + p.stderr, re.M):
            name = m[2].split()[-1].rsplit("::", 1)[-1]
            if name in seen and seen[name] != "fail":
                seen[name] = "pass" if m[1] in ("PASS", "LEAK") else "fail"
        out[package, target] = seen
    return out


def run_ext(tree, wanted, target_dir, port):
    """{file: {title: state}} for changed Playwright tests, or an error text."""
    # The build recipes use `target/` by name, so it is a link to the cache.
    target_dir.mkdir(parents=True, exist_ok=True)
    (tree / "target").symlink_to(target_dir)
    env = {**os.environ, "CARGO_BUILD_JOBS": JOBS, "PR_EXT_PORT": str(port),
           "PLAYWRIGHT_JSON_OUTPUT_NAME": str(tree / "probe.json")}
    p = subprocess.run(["npm", "run", "build"], cwd=tree / EXT, env=env, capture_output=True, text=True)
    if p.returncode:
        return "the extension does not build: " + (p.stdout + p.stderr).strip()[-300:]
    out = {f: {} for f in wanted}
    # One file at a time: a file that cannot load must not hide the others.
    for f in wanted:
        (tree / "probe.json").unlink(missing_ok=True)
        subprocess.run(["npx", "playwright", "test", f, "--project=unit", "--project=chromium",
                        "--project=ext-chromium", "--reporter=json", f"--workers={JOBS}"],
                       cwd=tree / EXT, env=env, capture_output=True, text=True)
        try:
            read_report(json.loads((tree / "probe.json").read_text()), wanted, out)
        except (OSError, ValueError):
            pass
        if not out[f]:
            out[f] = "the file does not load"
    return out


def read_report(report, wanted, out):
    def walk(suite):
        for s in suite.get("suites", []):
            walk(s)
        for spec in suite.get("specs", []):
            f = "tests/" + spec["file"]
            if f not in wanted:
                continue
            end = wanted[f]["ends"].get(spec["line"], spec["line"])
            if not any(spec["line"] <= n <= end for n in wanted[f]["lines"]):
                continue
            states = {r["status"] for t in spec["tests"] for r in t["results"][-1:]}
            expected = {t["expectedStatus"] for t in spec["tests"]}
            state = ("not run" if not states or states == {"skipped"} else
                     "known failure" if "failed" in expected else
                     "pass" if states <= {"passed", "skipped"} else "fail")
            out[f][spec["title"]] = state

    for s in report.get("suites", []):
        walk(s)


def main():
    base = git("merge-base", sys.argv[1] if len(sys.argv) > 1 else "main", "HEAD").strip()
    head = git("rev-parse", "HEAD").strip()
    if git("status", "--porcelain", "--untracked-files=no").strip():
        print("red-probe: uncommitted changes are not looked at.")
    files = [f for f in git("diff", "--name-only", "--no-renames", "--diff-filter=AM", base, head).splitlines()]
    added = set(git("diff", "--name-only", "--no-renames", "--diff-filter=A", base, head).splitlines())
    rust, ext, splice = {}, {}, {}
    for f in files:
        text = git("show", f"{head}:{f}") if f.endswith((".rs", ".ts", ".tsx")) else ""
        lines = changed_lines(base, head, f) if text else set()
        if f.endswith(".rs") and "/fuzz/" not in f:
            names = {n for n, a, b in rust_tests(text) if lines & set(range(a, b + 1))}
            if not names:
                continue
            if f in added and is_product(f):
                print(f"red-probe: {f}: new file with its own tests, nothing older to compare with.")
                continue
            package, d = package_of(f)
            rel = Path(f).relative_to(d.relative_to(ROOT)).parts
            target = "src" if rel[0] == "src" else rel[1].removesuffix(".rs")
            if rel[0] == "src" and not is_test_file(f):
                if inline_module(text) is None:
                    print(f"red-probe: {f}: test module not at the end of the file, not checked.")
                    continue
                splice[f] = text[inline_module(text):]
            rust.setdefault((package, target), set()).update(names)
        elif f.startswith(EXT + "/tests/") and f.endswith(".spec.ts"):
            ends = ts_tests(text)
            if any(a <= n <= b for a, b in ends.items() for n in lines):
                ext[f.removeprefix(EXT + "/")] = {"lines": lines, "ends": ends}
    if not rust and not ext:
        print(f"red-probe: no new or changed tests since {base[:8]}.")
        return
    product = [l.split("\t") for l in git("diff", "--name-status", "--no-renames", base, head).splitlines()]
    product = [(s, f) for s, f in product if is_product(f)]
    if not product:
        print(f"red-probe: no product code changed since {base[:8]}, nothing to prove.")
        return

    if ext and not (ROOT / EXT / "node_modules").is_dir():
        sys.exit("red-probe: run `just ext-install` first.")

    # On disk under target/ (/tmp is often memory); the build caches stay there.
    cache = ROOT / "target" / "red-probe"
    cache.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="run-", dir=cache))

    def probe(which, port):
        tree = tmp / which
        if ext:
            subprocess.run(["cp", "-a", "--reflink=auto", ROOT / EXT / "node_modules", tree / EXT], check=True)
        target_dir = cache / f"target-{which}"
        with ThreadPoolExecutor() as pool:
            r = pool.submit(run_rust, tree, rust, target_dir)
            e = pool.submit(run_ext, tree, ext, target_dir / "ext", port) if ext else None
            return r.result(), e.result() if e else {}

    try:
        for which in ("new", "old"):
            git("worktree", "add", "--detach", str(tmp / which), head)
        for status, f in product:
            if status == "A":
                (tmp / "old" / f).unlink()
            else:
                git("checkout", base, "--", f, cwd=tmp / "old")
        for f, module in splice.items():
            path = tmp / "old" / f
            text = path.read_text()
            at = inline_module(text)
            path.write_text((text if at is None else text[:at]).rstrip() + "\n\n" + module)
        port = int(os.environ.get("PR_EXT_PORT", "4300"))
        with ThreadPoolExecutor() as pool:
            new, old = pool.map(probe, ("new", "old"), (port, port + 10))
    finally:
        for which in ("new", "old"):
            subprocess.run(["git", "worktree", "remove", "--force", str(tmp / which)], cwd=ROOT, capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)
    report(base, new, old)


def report(base, new, old):
    red, green, unclear = [], [], []

    def compare(where, n, o, names):
        if isinstance(n, str):
            unclear.append(f"{where}: not green on HEAD: {n}")
            return
        for name in names or n:
            state = n.get(name, "not run")
            if state != "pass":
                unclear.append(f"{where} {name}: on HEAD: {state}")
            elif isinstance(o, str):
                unclear.append(f"{where} {name}: against the old code: {o}")
            elif o.get(name) == "pass":
                green.append(f"{where} {name}")
            elif o.get(name) == "fail":
                red.append(f"{where} {name}")
            else:
                unclear.append(f"{where} {name}: did not run against the old code")

    for key, n in new[0].items():
        compare("::".join(key), n, old[0][key], None)
    if isinstance(new[1], str):
        unclear.append(f"extension: {new[1]}")
    else:
        for f, n in new[1].items():
            compare(f, n, old[1] if isinstance(old[1], str) else old[1][f], None)
    print(f"\nred-probe against {base[:8]}")
    for title, rows in (
        ("GREEN WITHOUT THE CHANGE: does not prove it; fix the test, or it pins existing behaviour", green),
        ("UNCLEAR: no verdict", unclear),
        ("red without the change, as it should be", red),
    ):
        print(f"\n{title} ({len(rows)})")
        for r in sorted(rows):
            print("  " + r)


if __name__ == "__main__":
    main()
