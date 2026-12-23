#!/usr/bin/env python3
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
"""Derive spec/sas-words.txt, the 2048 words of the safety number
(protocol.md 9.1 step 3, SCR-16, ADR 0744), from the EFF large word list
(crates/pr-gen/data/eff_large_wordlist.txt, CC BY 3.0 US).

A word is a candidate if it has 4 to 7 letters a-z and is not in SKIP (product
names, insults and words nobody wants to read out). Candidates are taken
shortest first, then alphabetically; one is skipped if an earlier one starts
with the same 4 letters or differs from it by a single edit (one letter
replaced, added or removed), so two words of the list are hard to mistake for
each other, on screen or read aloud. The first 2048 are kept, sorted.

Usage: gen_sas_words.py [--check]
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SOURCE = os.path.join(ROOT, "crates", "pr-gen", "data", "eff_large_wordlist.txt")
TARGET = os.path.join(ROOT, "spec", "sas-words.txt")
COUNT = 2048
SKIP = set("""
android badass bunion chemo coke cussed diaper douche dropbox drown dweeb ebay eskimo fetal fetus geek gigolo
google gonad gory groin hate hatred ipad iphone itunes maggot nerd nerdy pelvis prozac skype snot suicide thong
twerp velcro womb xbox xerox yahoo
""".split())


def edit_keys(word):
    """Patterns of which two words within one edit of each other share one."""
    keys = {word}
    for i in range(len(word)):
        keys.add(word[:i] + "?" + word[i + 1:])
    for i in range(len(word) + 1):
        keys.add(word[:i] + "?" + word[i:])
    return keys


def words():
    with open(SOURCE, encoding="ascii") as f:
        source = [line.split()[1] for line in f if line.strip()]
    candidates = [w for w in source if 4 <= len(w) <= 7 and w.isalpha() and w.islower() and w not in SKIP]
    kept, prefixes, taken = [], set(), set()
    for w in sorted(candidates, key=lambda w: (len(w), w)):
        keys = edit_keys(w)
        if w[:4] in prefixes or taken & keys:
            continue
        kept.append(w)
        prefixes.add(w[:4])
        taken |= keys
        if len(kept) == COUNT:
            return sorted(kept)
    raise SystemExit("only %d words left" % len(kept))


def main():
    text = "".join(w + "\n" for w in words())
    if "--check" in sys.argv[1:]:
        with open(TARGET, encoding="ascii") as f:
            if f.read() != text:
                raise SystemExit("spec/sas-words.txt is not what this script derives")
        print("sas-words: ok")
        return
    with open(TARGET, "w", encoding="ascii", newline="\n") as f:
        f.write(text)
    print("wrote %d words" % COUNT)


if __name__ == "__main__":
    main()
