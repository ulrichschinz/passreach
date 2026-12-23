#!/usr/bin/env python3
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
"""Prints the findings of a pr-soak report as GitHub annotations."""

import json
import sys


def main(path: str) -> None:
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError as e:
        print(f"::error title=soak::no report ({e.strerror}); see the log for a failed scenario")
        return
    shown = False
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        row = row.get("round") if isinstance(row, dict) else None
        found = row.get("findings") if isinstance(row, dict) else None
        if found:
            text = json.dumps({"seed": row.get("seed"), "findings": found})[:3500]
            text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            print(f"::error title=soak::{text}")
            shown = True
    if not shown:
        print("::error title=soak::no finding in the random run; see the log for a failed scenario")


if __name__ == "__main__":
    main(sys.argv[1])
