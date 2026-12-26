#!/usr/bin/env python3
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
"""Prints the failed tests of a cargo-nextest or cargo test log as GitHub annotations."""

import re
import sys

FAILED = re.compile(r"^\s*(?:FAIL|TIMEOUT|SIG[A-Z]+|ABORT)\s+\[.*$")
# cargo test --nocapture: the result can stand on a line of its own, the names follow at the end.
LISTED = re.compile(r"^failures:\n((?:    \S+\n)+)", re.M)


def annotation(title: str, text: str) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return f"::error title={title}::{text}"


def main(path: str) -> None:
    log = open(path, encoding="utf-8", errors="replace").read()
    lines = re.sub(r"\x1b\[[0-9;]*m", "", log).splitlines()
    names = list(dict.fromkeys(x.strip() for x in lines if FAILED.match(x)))
    names += [n.strip() for m in LISTED.finditer("\n".join(lines) + "\n") for n in m[1].splitlines()]
    if not names:
        print(annotation("tests", "no failed test found; the end of the log:\n" + "\n".join(lines[-30:])[-3000:]))
        return
    print(annotation("tests", "\n".join(names)[:3500]))
    # nextest prints a failed test's output between its FAIL line and the next status line.
    for i, line in enumerate(lines):
        if "panicked at" in line:
            print(annotation("panic", "\n".join(lines[i : i + 14])[:3000]))


if __name__ == "__main__":
    main(sys.argv[1])
