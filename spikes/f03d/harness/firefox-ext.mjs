// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// WASM in a Firefox MV3 extension (event page, and a worker it starts),
// loaded as a temporary add-on by the pinned web-ext of tools/web-ext
// (`npm ci --ignore-scripts` there) into headless Firefox.
//
//   FIREFOX=/Applications/Firefox.app/Contents/MacOS/firefox \
//     node harness/firefox-ext.mjs <base|simd> [runs=7] [impls=rustcrypto_wipe] [ms=64,128,256]
//
// Firefox ends an idle event page after about 30 s, and a long benchmark
// counts as idle (no extension events). So every (impl, m) gets its own
// Firefox launch with a fresh profile; the results are merged. Each launch
// has a 180 s limit; a launch that sends no result is reported in `errors`
// with the last progress line. A collector on 127.0.0.1 receives progress
// and results; it, web-ext and Firefox are stopped at the end.
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, cpSync, copyFileSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir, loadavg } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const spike = resolve(here, '..');
const repo = resolve(spike, '../..');
const [variant = 'base', runs = '7', impls = 'rustcrypto_wipe', ms = '64,128,256'] = process.argv.slice(2);
const firefoxBin = process.env.FIREFOX;
if (!firefoxBin) throw new Error('set FIREFOX to a Firefox binary');
const webExt = join(repo, 'tools/web-ext/node_modules/.bin/web-ext');
if (!existsSync(webExt)) throw new Error('run npm ci --ignore-scripts in tools/web-ext');
const load_before = loadavg();

let onResult = () => {};
let lastLog = '';
const srv = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    res.writeHead(204, { 'access-control-allow-origin': '*' }).end();
    if (req.method !== 'POST') return;
    if (req.url.endsWith('/log')) { lastLog = body; process.stderr.write(`[firefox-ext] ${body}\n`); } else onResult(JSON.parse(body));
  });
});
await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));

async function launch(impl, m) {
  const ext = mkdtempSync(join(tmpdir(), 'f03d-ffext-'));
  cpSync(join(here, 'firefox-ext'), ext, { recursive: true });
  for (const f of ['bench-core.mjs', 'worker.mjs']) copyFileSync(join(here, f), join(ext, f));
  copyFileSync(join(spike, 'expected-tags.json'), join(ext, 'expected-tags.json'));
  copyFileSync(join(spike, 'target/wasm', `${variant}.wasm`), join(ext, `${variant}.wasm`));
  writeFileSync(join(ext, 'config.json'), JSON.stringify({
    collector: `http://127.0.0.1:${srv.address().port}/result`,
    wasm: `${variant}.wasm`, runs: Number(runs), impls: [impl], ms: [m],
  }));
  lastLog = '';
  const result = new Promise((ok) => {
    onResult = ok;
    setTimeout(() => ok({ error: `no result within 180 s; last progress: ${lastLog || 'none'}` }), 180_000);
  });
  const child = spawn(webExt, ['run', '--source-dir', ext, '--firefox', firefoxBin, '--arg=-headless',
    '--no-reload', '--no-input'], { detached: true, stdio: ['ignore', 'ignore', 'inherit'] });
  const r = await result;
  try { process.kill(-child.pid, 'SIGTERM'); } catch { /* already gone */ }
  await new Promise((ok) => setTimeout(ok, 3000));
  try { process.kill(-child.pid, 'SIGKILL'); } catch { /* already gone */ }
  rmSync(ext, { recursive: true, force: true });
  return r;
}

const merged = { event_page: null, worker_from_event_page: null };
const errors = [];
let env;
const mergeInto = (key, part) => {
  if (!merged[key]) { merged[key] = { ...part, timings_ms: {}, tags: {}, tag_match: {}, memory_bytes: {}, errors: [] }; }
  const t = merged[key];
  Object.assign(t.timings_ms, part.timings_ms); Object.assign(t.tags, part.tags);
  Object.assign(t.tag_match, part.tag_match); Object.assign(t.memory_bytes, part.memory_bytes);
  t.errors.push(...(part.errors ?? []));
  if (part.selftest && !part.selftest.passed) t.selftest = part.selftest;
};
for (const impl of impls.split(',')) {
  for (const m of ms.split(',').map(Number)) {
    const r = await launch(impl, m);
    if (r.error) { errors.push(`${impl} m=${m}: ${r.error}`); continue; }
    env = r.env;
    for (const key of ['event_page', 'worker_from_event_page']) {
      if (r[key]?.error) errors.push(`${impl} m=${m} ${key}: ${r[key].error}`);
      else mergeInto(key, r[key]);
    }
  }
}
srv.close();
console.log(JSON.stringify({ target: 'firefox-mv3-event-page', variant, firefox: firefoxBin, env, load_before,
  load_after: loadavg(), errors, ...merged }));
