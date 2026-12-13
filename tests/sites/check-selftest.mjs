#!/usr/bin/env node
// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Mutation self-test of check.mjs: copies the pages to a temporary tree,
// applies one deliberate defect at a time and requires that the static check
// rejects it (and accepts the unmutated copy). Usage: node tests/sites/check-selftest.mjs

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA = path.join(HERE, 'expectation.schema.json');

const jsonFiles = (d) => fs.readdirSync(d, { withFileTypes: true })
  .flatMap((e) => (e.isDirectory() ? jsonFiles(path.join(d, e.name)) : e.name.endsWith('.json') ? [path.join(d, e.name)] : []));

function makeTree() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sites-selftest-'));
  fs.cpSync(path.join(HERE, 'hosts'), path.join(dir, 'hosts'), { recursive: true });
  for (const f of jsonFiles(path.join(dir, 'hosts'))) {
    const e = JSON.parse(fs.readFileSync(f, 'utf8'));
    e.$schema = path.relative(path.dirname(f), SCHEMA).split(path.sep).join('/');
    fs.writeFileSync(f, JSON.stringify(e, null, 2) + '\n');
  }
  return dir;
}

function runCheck(dir) {
  const r = spawnSync(process.execPath, [path.join(HERE, 'check.mjs'), '--dir', dir, '--min', '0,0', '--no-browser'], { encoding: 'utf8' });
  return { rc: r.status, out: r.stdout + r.stderr };
}

const mutate = (dir, page, fn) => {
  const f = path.join(dir, 'hosts', `${page}.json`);
  const e = JSON.parse(fs.readFileSync(f, 'utf8'));
  fn(e);
  fs.writeFileSync(f, JSON.stringify(e, null, 2) + '\n');
};

const PAGE = 'www.travel.test/agent-login';
// [name, mutation, expected message, page (default PAGE)]
const mutations = [
  ['locked-drop-flag', (e) => { for (const c of e.submit) if (c.id.endsWith('-locked')) delete c.vaultLocked; }, /vaultLocked|locked/],
  ['locked-cases-removed', (e) => { e.submit = e.submit.filter((c) => !c.id.endsWith('-locked')); }, /without a "-locked" case/],
  ['after-fill-removed', (e) => { e.submit = e.submit.filter((c) => !c.id.endsWith('-after-fill')); }, /no "-after-fill" case/],
  ['locked-differs-from-typed', (e) => { e.submit.find((c) => c.id.endsWith('-locked')).prompt.username = 'other'; }, /same steps/],
  ['after-fill-without-fill-step', (e) => { const c = e.submit.find((x) => x.id.endsWith('-after-fill')); c.steps = c.steps.filter((s) => s.do !== 'fill'); }, /needs a "fill" step|fill/],
  ['scriptSubmit-without-target', (e) => { for (const c of e.submit) for (const s of c.steps) if (s.do === 'scriptSubmit') delete s.css; }, /needs "field" or "css"/],
  ['set-without-text', (e) => { for (const c of e.submit) for (const s of c.steps) if (s.do === 'set') delete s.text; }, /needs "text"/],
  // The SCR-03 T-03 decision itself.
  ['already-saved-as-none', (e) => { const c = e.submit.find((x) => x.id === 'known-login'); c.prompt = { type: 'none', opening: 'none' }; }, /are "already-saved"/, 'login.shop.test/login'],
  ['already-saved-wrong-item', (e) => { e.submit.find((x) => x.id === 'known-login').prompt.item = 'login.news'; }, /names the Match item/, 'login.shop.test/login'],
  ['badge-opening-on-none', (e) => { e.submit.find((x) => x.id === 'known-login-after-fill').prompt.opening = 'badge'; }, /opening|const/, 'login.shop.test/login'],
  ['opening-auto', (e) => { e.submit.find((x) => x.id === 'known-login').prompt.opening = 'auto'; }, /opening|enum/, 'login.shop.test/login'],
  ['reuse-warning-dropped', (e) => { for (const c of e.submit) { delete c.prompt.warning; delete c.prompt.reuseItem; delete c.prompt.defaultAction; } }, /needs warning "reuse"/, 'login.shop.test/x-http'],
  ['reuse-default-action', (e) => { for (const c of e.submit) delete c.prompt.defaultAction; }, /defaultAction/, 'login.shop.test/x-http'],
  ['http-save-as-update', (e) => { const c = e.submit.find((x) => x.id === 'typed'); c.existing = 'other-password'; c.prompt = { type: 'update', opening: 'badge', origin: c.prompt.origin, password: c.prompt.password, item: 'login.shop' }; }, /an update needs a Match/, 'login.shop.test/x-http'],
  ['reuse-hidden-as-new-login', (e) => { for (const c of e.submit) { c.existing = 'none'; delete c.item; delete c.prompt.warning; delete c.prompt.reuseItem; delete c.prompt.defaultAction; } }, /which is no Match/, 'login.shop.test/x-http'],
  ['update-on-related-host', (e) => { const c = e.submit.find((x) => x.id === 'change'); c.existing = 'other-password'; c.item = 'login.shop'; c.prompt = { ...c.prompt, type: 'update', item: 'login.shop' }; }, /an update needs a Match/, 'accounts.shop.test/passwort-aendern'],
  ['related-on-other-port', (e) => { e.served.origin = 'https://accounts.shop.test:47444'; }, /related needs the same scheme and port/, 'accounts.shop.test/passwort-aendern'],
];

let failed = 0;
const base = makeTree();
try {
  const r = runCheck(base);
  if (r.rc !== 0) { failed++; console.log(`FAIL unmutated copy rejected (rc=${r.rc})\n${r.out.slice(-1500)}`); } else console.log('ok   unmutated copy accepted');
  // The data must exercise the step kinds the checker handles.
  const all = jsonFiles(path.join(base, 'hosts')).map((f) => fs.readFileSync(f, 'utf8')).join('\n');
  for (const k of ['set', 'scriptSubmit']) {
    if (!all.includes(`"do": "${k}"`)) { failed++; console.log(`FAIL no page uses step kind "${k}"`); } else console.log(`ok   a page uses step kind "${k}"`);
  }
} finally { fs.rmSync(base, { recursive: true, force: true }); }

for (const [name, fn, re, page = PAGE] of mutations) {
  const dir = makeTree();
  try {
    mutate(dir, page, fn);
    const r = runCheck(dir);
    if (r.rc === 0) { failed++; console.log(`FAIL ${name}: accepted (rc=0)`); }
    else if (!re.test(r.out)) { failed++; console.log(`FAIL ${name}: rejected, but not for the expected reason\n${r.out.slice(-800)}`); }
    else console.log(`ok   ${name}: rejected`);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}
if (failed) { console.log(`${failed} self-test(s) failed`); process.exit(1); }
console.log('check self-test: ok');
