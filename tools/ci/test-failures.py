#!/usr/bin/env python3
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
"""Prints the failed tests of a cargo-nextest log as GitHub annotations."""

import re
import sys

FAILED = re.compile(r"^\s*(?:FAIL|TIMEOUT|SIG[A-Z]+|ABORT)\s+\[.*$")


def annotation(title: str, text: str) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return f"::error title={title}::{text}"


def main(path: str) -> None:
    log = open(path, encoding="utf-8", errors="replace").read()
    lines = re.sub(r"\x1b\[[0-9;]*m", "", log).splitlines()
    names = list(dict.fromkeys(x.strip() for x in lines if FAILED.match(x)))
    if not names:
        print(annotation("tests", "no failed test; the end of the log:\n" + "\n".join(lines[-30:])[-3000:]))
        return
    print(annotation("tests", "\n".join(names)[:3500]))
    # nextest prints a failed test's output between its FAIL line and the next status line.
    for i, line in enumerate(lines):
        if "panicked at" in line:
            print(annotation("panic", "\n".join(lines[i : i + 14])[:3000]))


if __name__ == "__main__":
    main(sys.argv[1])
