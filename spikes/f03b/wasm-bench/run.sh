#!/bin/sh
# Build every WASM variant, record sizes, run the Node harness REPEAT times.
#   sh wasm-bench/run.sh [repeat=5] [runs=300]
set -eu
cd "$(dirname "$0")/.."
REPEAT="${1:-5}"; RUNS="${2:-300}"
OUT=target/wasm; mkdir -p "$OUT"
T=wasm32-unknown-unknown
build() { # profile dir features name
  cargo build -q -p f03b-wasm-bench --profile "$1" --target $T --no-default-features --features "$3"
  cp "target/$T/$2/f03b_wasm_bench.wasm" "$OUT/$4.wasm"
}
build release release "" baseline-speed
build release release "verify" verify-speed
build release release "sign,verify" full-speed
build release-size release-size "" baseline-size
build release-size release-size "verify" verify-size
build release-size release-size "sign,verify" full-size
if command -v wasm-opt >/dev/null; then
  for n in baseline verify full; do wasm-opt -Os "$OUT/$n-size.wasm" -o "$OUT/$n-size-opt.wasm"; done
fi
echo "variant bytes gzip9 brotli"
for f in "$OUT"/*.wasm; do
  printf '%s %s %s %s\n' "$(basename "$f" .wasm)" "$(wc -c <"$f" | tr -d ' ')" \
    "$(gzip -9c "$f" | wc -c | tr -d ' ')" \
    "$(node -e 'process.stdout.write(String(require("zlib").brotliCompressSync(require("fs").readFileSync(process.argv[1])).length))' "$f")"
done | tee "$OUT/sizes.txt"
for v in full-speed full-size; do
  i=1
  while [ "$i" -le "$REPEAT" ]; do
    node wasm-bench/bench.mjs "$OUT/$v.wasm" "$RUNS" 1024 "$OUT/$v-run$i.json" >/dev/null
    node -e '
      const r=require(process.argv[1]); const t=r.timings_ms;
      const f=k=>`${k} ${t[k].median}/${t[k].p95}`;
      console.log(process.argv[2], "checks:"+r.checks.length, Object.keys(t).map(f).join("  "));
    ' "$PWD/$OUT/$v-run$i.json" "$v#$i"
    i=$((i+1))
  done
done
cargo run -q --release --example verify_json -- "$OUT/full-speed-run1.sig.json"
