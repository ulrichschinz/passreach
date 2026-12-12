#!/bin/sh
# NEON gate for libcrux builds (ADR 0301). Demangles the symbol table and looks
# for libcrux's SIMD128/NEON code. Mangled v0 names contain e.g.
# "instantiations4neon", so matching mangled names would always pass.
#
#   ci/check-no-neon.sh <portable-only binary> <default binary (positive control)>
#
# Fails if the portable-only binary contains NEON symbols, or if the control
# binary does not (then the pattern or the demangler is broken and the gate
# would pass vacuously).
set -eu
PATTERN='neon|simd128|simd::arm64|uint64x2'
count() { nm -C "$1" | grep -cE "$PATTERN" || true; }

portable=$1
control=$2
n_control=$(count "$control")
n_portable=$(count "$portable")
echo "positive control $control: $n_control symbols matching /$PATTERN/"
if [ "$n_control" -eq 0 ]; then
  echo "FAIL: control has no NEON symbols; gate cannot detect NEON" >&2
  exit 1
fi
echo "portable-only    $portable: $n_portable symbols matching /$PATTERN/"
if [ "$n_portable" -ne 0 ]; then
  nm -C "$portable" | grep -E "$PATTERN" | head -5 >&2
  echo "FAIL: NEON code present in portable-only build" >&2
  exit 1
fi
echo "OK: no NEON code in the portable-only build"
