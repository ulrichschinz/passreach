// F-03b: time the same WASM in Chromium without Playwright's node package.
// Uses a chrome-headless-shell binary directly (e.g. from the Playwright cache):
//   CHROME=/path/to/chrome-headless-shell node wasm-bench/chrome.mjs target/wasm/full-speed.wasm [runs=300]
// The page runs everything in one synchronous script and writes JSON into <pre id=out>;
// `--dump-dom` prints it. Timings only; correctness is covered by bench.mjs.
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const [wasmPath, runs = '300'] = process.argv.slice(2);
const chrome = process.env.CHROME;
if (!chrome || !wasmPath) throw new Error('usage: CHROME=<chrome-headless-shell> node chrome.mjs <wasm> [runs]');
const b64 = readFileSync(wasmPath).toString('base64');

const page = `<!doctype html><meta charset=utf-8><pre id=out>pending</pre><script>
try {
const RUNS = ${Number(runs)};
const bin = Uint8Array.from(atob("${b64}"), c => c.charCodeAt(0));
let mem;
const inst = new WebAssembly.Instance(new WebAssembly.Module(bin), { env: { random_fill(p, n) {
  crypto.getRandomValues(new Uint8Array(mem.buffer, p, n)); return 0; } } });
const x = inst.exports; mem = x.memory;
const put = (b) => { const p = x.alloc(b.length); new Uint8Array(mem.buffer).set(b, p); return p; };
const seeds = new Uint8Array(80).fill(0x11, 0, 32).fill(0x22, 32);
const seedP = put(seeds), pkP = x.alloc(2689), sigBuf = x.alloc(4731);
const sk = x.sk_new(seedP); x.sk_public(sk, pkP); const vk = x.vk_new(pkP, 2689);
const label = new TextEncoder().encode('vault-commit'), msg = crypto.getRandomValues(new Uint8Array(1024));
const lp = put(label), mp = put(msg);
const sigs = [];
for (let i = 0; i < 32; i++) { const n = x.sk_sign(sk, lp, label.length, mp, msg.length, sigBuf);
  sigs.push([put(new Uint8Array(mem.buffer).slice(sigBuf, sigBuf + n)), n]); }
function measure(f) {
  for (let i = 0; i < Math.max(20, RUNS / 10); i++) f(i);
  const a = [];
  for (let i = 0; i < RUNS; i++) { const t = performance.now(); f(i); a.push(performance.now() - t); }
  a.sort((p, q) => p - q);
  const q = (r) => +a[Math.max(0, Math.min(a.length - 1, Math.ceil(r * a.length) - 1))].toFixed(3);
  return { median: q(0.5), p95: q(0.95), min: q(0), max: q(1) };
}
const bad = () => { throw new Error('operation failed'); };
const t = {};
t.keygen_from_seeds = measure(() => x.sk_free(x.sk_new(seedP)));
t.sign_warm = measure(() => x.sk_sign(sk, lp, label.length, mp, msg.length, sigBuf) || bad());
t.verify_warm = measure((i) => x.vk_verify(vk, lp, label.length, mp, msg.length, ...sigs[i % 32]) === 1 || bad());
t.verify_cold_incl_pk_decode = measure((i) => { const k = x.vk_new(pkP, 2689);
  x.vk_verify(k, lp, label.length, mp, msg.length, ...sigs[i % 32]) === 1 || bad(); x.vk_free(k); });
document.getElementById('out').textContent = JSON.stringify({ ua: navigator.userAgent, runs: RUNS,
  crossOriginIsolated: self.crossOriginIsolated, timings_ms: t });
} catch (e) { document.getElementById('out').textContent = JSON.stringify({ error: String(e) }); }
</script>`;
const dir = mkdtempSync(join(tmpdir(), 'f03b-'));
const file = join(dir, 'bench.html');
writeFileSync(file, page);
const dom = execFileSync(chrome, ['--headless', '--no-sandbox', '--disable-gpu', '--dump-dom', 'file://' + resolve(file)],
  { encoding: 'utf8', maxBuffer: 1 << 26, stdio: ['ignore', 'pipe', 'ignore'] });
const m = dom.match(/<pre id="out">([\s\S]*?)<\/pre>/);
const text = m ? m[1].replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>') : '{"error":"no output"}';
console.log(JSON.stringify(JSON.parse(text)));
