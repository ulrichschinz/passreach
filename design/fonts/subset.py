# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
"""Subset the three bundled fonts to Latin + Latin Extended as WOFF2.

Usage: python -I subset.py <source dir> <output dir>
Run through build-fonts.sh, which provides the pinned fonttools (ADR 0441).
"""

import io
import sys
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

# Latin, Latin-1, Latin Extended-A/B/Additional, combining marks, general
# punctuation, currency, letterlike symbols, and the arrows and key symbols
# used in key hints (↵ ⇧ ⌘ ⌥ ⎋ ← ↑ → ↓). Code points a font lacks are skipped.
UNICODES = (
    "U+0000-024F,U+0259,U+02BB-02BC,U+02C6-02DD,U+0300-036F,U+1E00-1EFF,"
    "U+2000-206F,U+20A0-20CF,U+2100-214F,U+2190-21FF,U+2212,U+2215,"
    "U+2303,U+2318,U+2325,U+2326,U+232B,U+238B,U+23CE,U+25CF,U+FEFF,U+FFFD"
)

# (source, output, axis limits). Weights are limited to what the design uses.
FONTS = [
    ("AtkinsonHyperlegibleNext.ttf", "atkinson-hyperlegible-next.woff2", {"wght": (400, 700)}),
    ("AtkinsonHyperlegibleMono.ttf", "atkinson-hyperlegible-mono.woff2", {"wght": (400, 700)}),
    # 09 §3: optical size on, SOFT 50, weight 500; WONK off.
    ("Fraunces.ttf", "fraunces.woff2", {"SOFT": 50, "WONK": 0, "wght": 500}),
]


def main() -> int:
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    for source, target, limits in FONTS:
        font = TTFont(src / source)
        font = instancer.instantiateVariableFont(font, limits, updateFontNames=False)
        # Round-trip through bytes so the subsetter sees fully built tables.
        buf = io.BytesIO()
        font.save(buf)
        buf.seek(0)
        font = TTFont(buf)
        options = subset.Options()
        options.flavor = "woff2"
        options.layout_features = ["*"]
        options.name_IDs = ["*"]
        options.name_languages = ["*"]
        options.notdef_outline = True
        options.hinting = False
        options.desubroutinize = True
        sub = subset.Subsetter(options)
        sub.populate(unicodes=subset.parse_unicodes(UNICODES))
        sub.subset(font)
        font.flavor = "woff2"
        font.save(out / target)
        print(f"{target}: {(out / target).stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
