#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Check the label register spec/labels.md (work package F-02, 08 section 9).

Fails (exit 1) if
  * a label is registered twice,
  * a label is malformed (not `passreach/v1/` + lower-case words joined by / or -),
  * a label is a prefix of another label (labelled inputs must be prefix-free),
  * a register row lacks a usage, purpose or definition,
  * any `passreach/v1/...` string in spec/ (markdown, CDDL, tools, vectors'
    generator) is not registered.

Usage: python3 spec/tools/check_labels.py
"""
import glob
import os
import re
import sys

SPEC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LABEL = re.compile(r"passreach/v1/[a-z0-9]+(?:[/-][a-z0-9]+)*")
ROW = re.compile(r"^\|\s*`(passreach/v1/[^`]*)`\s*\|(.*)\|\s*$")


def main():
    errors = []
    register = []
    with open(os.path.join(SPEC, "labels.md")) as f:
        for n, line in enumerate(f, 1):
            m = ROW.match(line)
            if not m:
                continue
            label = m.group(1)
            cells = [c.strip() for c in m.group(2).split("|")]
            if not LABEL.fullmatch(label):
                errors.append("labels.md:%d: malformed label %r" % (n, label))
            if len(cells) != 4 or not all(cells):
                errors.append("labels.md:%d: %s needs usage, purpose, definition and origin" % (n, label))
            register.append((label, n))
    if not register:
        errors.append("labels.md: no labels found")
    seen = {}
    for label, n in register:
        if label in seen:
            errors.append("labels.md:%d: %s already registered in line %d" % (n, label, seen[label]))
        seen[label] = n
    names = sorted(seen)
    for a in names:
        for b in names:
            if a != b and b.startswith(a):
                errors.append("labels.md: %s is a prefix of %s" % (a, b))

    files = []
    for pattern in ("*.md", "cddl/*.cddl", "tools/*.py", "tools/*.sh"):
        files += glob.glob(os.path.join(SPEC, pattern))
    used = set()
    for path in sorted(files):
        with open(path) as f:
            for n, line in enumerate(f, 1):
                for m in LABEL.finditer(line):
                    used.add(m.group(0))
                    if m.group(0) not in seen:
                        errors.append("%s:%d: label %s is not registered in labels.md"
                                      % (os.path.relpath(path, SPEC), n, m.group(0)))

    print("labels registered: %d, distinct labels referenced in spec/: %d" % (len(names), len(used)))
    if errors:
        for e in errors:
            print("ERROR: " + e)
        print("FAILED: %d error(s)" % len(errors))
        return 1
    print("PASSED: labels are unique, well-formed and prefix-free; every referenced label is registered")
    return 0


if __name__ == "__main__":
    sys.exit(main())
