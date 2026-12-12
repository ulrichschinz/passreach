// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// WASM in a Firefox MV3 extension (event page, and a worker it starts),
// loaded as a temporary add-on by the pinned web-ext of tools/web-ext
// (`npm ci --ignore-scripts` there) into headless Firefox.
//
//   FIREFOX=/Applications/Firefox.app/Contents/MacOS/firefox \
//     node harness/firefox-ext.mjs <base|simd> [runs=7] [impls=rustcrypto_wipe]
//
// Starts a collector on 127.0.0.1 and web-ext; stops both when the result
// arrives (or after 15 minutes).
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, cpSync, copyFileSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir, loadavg } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const spike = resolve(here, '..');
const repo = resolve(spike, '../..');
const [variant = 'base', runs = '7', impls = 'rustcrypto_wipe'] = process.argv.slice(2);
const firefoxBin = process.env.FIREFOX;
if (!firefoxBin) throw new Error('set FIREFOX to a Firefox binary');
const webExt = join(repo, 'tools/web-ext/node_modules/.bin/web-ext');
if (!existsSync(webExt)) throw new Error('run npm ci --ignore-scripts in tools/web-ext');
const load_before = loadavg();

let gotResult;
const result = new Promise((ok) => { gotResult = ok; });
const srv = createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => { res.writeHead(204, { 'access-control-allow-origin': '*' }).end(); if (req.method === 'POST') gotResult(JSON.parse(body)); });
});
await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));

const ext = mkdtempSync(join(tmpdir(), 'f03d-ffext-'));
cpSync(join(here, 'firefox-ext'), ext, { recursive: true });
for (const f of ['bench-core.mjs', 'worker.mjs']) copyFileSync(join(here, f), join(ext, f));
copyFileSync(join(spike, 'expected-tags.json'), join(ext, 'expected-tags.json'));
copyFileSync(join(spike, 'target/wasm', `${variant}.wasm`), join(ext, `${variant}.wasm`));
writeFileSync(join(ext, 'config.json'), JSON.stringify({
  collector: `http://127.0.0.1:${srv.address().port}/result`,
  wasm: `${variant}.wasm`, runs: Number(runs), impls: impls.split(','),
}));

const child = spawn(webExt, ['run', '--source-dir', ext, '--firefox', firefoxBin, '--arg=-headless',
  '--no-reload', '--no-input'], { detached: true, stdio: ['ignore', 'ignore', 'inherit'] });
const timer = setTimeout(() => gotResult({ error: 'timeout after 15 minutes' }), 15 * 60 * 1000);
const r = await result;
clearTimeout(timer);
try { process.kill(-child.pid, 'SIGTERM'); } catch { /* already gone */ }
await new Promise((ok) => setTimeout(ok, 2000));
try { process.kill(-child.pid, 'SIGKILL'); } catch { /* already gone */ }
srv.close();
rmSync(ext, { recursive: true, force: true });
console.log(JSON.stringify({ target: 'firefox-mv3-event-page', variant, firefox: firefoxBin, load_before, load_after: loadavg(), ...r }));
