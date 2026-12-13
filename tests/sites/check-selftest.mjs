#!/usr/bin/env node
// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Mutation self-test of check.mjs: copies the pages to a temporary tree,
// applies one deliberate defect at a time and requires that the static check
// rejects it (and accepts the unmutated copy).
// Usage: node tests/sites/check-selftest.mjs [--only <mutation>,<mutation>]

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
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
// [name, mutation, expected message (null: the edit is valid and must be accepted), page (default PAGE), setup(dir) (optional)]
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
  // Related needs the same scheme too: an item stored for http on the same port number is Unrelated.
  ['related-on-other-scheme', (e) => { e.fill.push({ ...structuredClone(e.fill[0]), item: 'login.selftesthttp' }); }, /"login.selftesthttp" is "unrelated"/, 'accounts.shop.test/passwort-aendern',
    (dir) => fs.writeFileSync(path.join(dir, 'fixtures.json'), JSON.stringify({ formatVersion: 1, logins: { 'login.selftesthttp': { name: 'Self-test', uris: ['http://login.shop.test:47443'], username: 'x', password: 'Selftest-Http-1!' } } }))],
  // Prompt rules of the T-03 decision (one rule per mutation; each message is that rule's).
  ['update-names-other-item', (e) => { e.submit.find((x) => x.id === 'changed-password').prompt.item = 'login.news'; }, /names the item it updates/, 'login.shop.test/login'],
  ['already-saved-without-same', (e) => { e.submit.find((x) => x.id === 'known-login').existing = 'other-password'; }, /"already-saved" needs existing "same"/, 'login.shop.test/login'],
  ['already-saved-off-match', (e) => { const c = e.submit.find((x) => x.id === 'typed'); c.prompt = { type: 'already-saved', opening: 'badge', origin: c.prompt.origin, username: c.prompt.username, password: c.prompt.password, item: 'login.shop' }; }, /"already-saved" needs a Match/, 'login.shop.test/x-http'],
  ['already-saved-wrong-password', (e) => { const c = e.submit.find((x) => x.id === 'known-login'); c.prompt.password = 'Not-The-Stored-1!'; for (const s of c.steps) if (s.field === 'pass') s.text = 'Not-The-Stored-1!'; }, /stores another password than prompt.password/, 'login.shop.test/login'],
  ['already-saved-other-username', (e) => { const c = e.submit.find((x) => x.id === 'known-login'); c.prompt.username = 'someone.else@example.test'; for (const s of c.steps) if (s.field === 'user') s.text = 'someone.else@example.test'; }, /"already-saved" with username/, 'login.shop.test/login'],
  ['update-with-stored-password', (e) => { const c = e.submit.find((x) => x.id === 'changed-password'); c.prompt.password = 'Qv7!shop-Lantern-52'; for (const s of c.steps) if (s.field === 'pass') s.text = 'Qv7!shop-Lantern-52'; }, /stores exactly prompt.password/, 'login.shop.test/login'],
  ['save-same-on-match', (e) => { const c = e.submit.find((x) => x.id === 'known-login'); c.prompt = { ...c.prompt, type: 'save', warning: 'reuse', reuseItem: 'login.shop', defaultAction: 'none' }; delete c.prompt.item; }, /the same password there is "already-saved"/, 'login.shop.test/login'],
  ['reuse-item-unknown', (e) => { e.submit.find((x) => x.id === 'typed').prompt.reuseItem = 'login.nonexistent'; }, /needs reuseItem naming a fixture item/, 'login.shop.test/x-http'],
  ['reuse-on-none', (e) => { Object.assign(e.submit.find((x) => x.id === 'known-login-after-fill').prompt, { warning: 'reuse', reuseItem: 'login.shop', defaultAction: 'none' }); }, /a "reuse" warning needs a prompt/, 'login.shop.test/login'],
  ['stray-reuse-item', (e) => { e.submit.find((x) => x.id === 'known-login').prompt.reuseItem = 'login.shop'; }, /belong to warning "reuse"/, 'login.shop.test/login'],
  // M1: a prompt only for a password entered into a password field.
  ['totp-already-saved', (e) => { const c = e.submit[0]; c.existing = 'same'; c.item = 'login.bank'; c.prompt = { type: 'already-saved', opening: 'badge', origin: 'https://banking.bank.test:47443', password: 'Tk3#bank-Harbor-19', item: 'login.bank' }; }, /prompt.password is entered in no "type" or "set" step/, 'banking.bank.test/tan'],
  ['totp-code-as-save', (e) => { const c = e.submit[0]; c.steps.unshift({ do: 'type', field: 'd1', text: '123456' }); c.prompt = { type: 'save', opening: 'badge', origin: 'https://banking.bank.test:47443', password: '123456' }; }, /only into a field that is no password field/, 'banking.bank.test/tan'],
  ['prompt-password-not-typed', (e) => { for (const c of e.submit) if (c.id.startsWith('new-login') && c.prompt.password) c.prompt.password = 'Never-Typed-9!'; }, /prompt.password is entered in no "type" or "set" step/, 'login.shop.test/login'],
  // Fill steps and the vault state.
  ['after-fill-existing-none', (e) => { const c = e.submit.find((x) => x.id === 'known-login-after-fill'); c.existing = 'none'; }, /the item is stored: existing must be "same"/, 'login.shop.test/login'],
  ['after-fill-names-other-item', (e) => { e.submit.find((x) => x.id === 'known-login-after-fill').item = 'login.news'; }, /the "fill" step must name the item/, 'login.shop.test/login'],
  ['fill-with-locked-vault', (e) => { e.submit.find((x) => x.id === 'known-login-after-fill').vaultLocked = true; }, /a PassReach fill needs an unlocked vault/, 'login.shop.test/login'],
  ['none-with-locked-vault', (e) => { e.submit[0].vaultLocked = true; }, /"vaultLocked" is only for cases that raise a prompt/, 'banking.bank.test/tan'],
  ['fill-step-without-fill-case', (e) => { const c = e.submit.find((x) => x.id === 'known-login-after-fill'); c.item = 'login.news'; c.steps[0].item = 'login.news'; }, /no fill case with outcome "fill"/, 'login.shop.test/login'],
  // Locked, after-fill and scripted cases mirror their typed case.
  ['locked-without-base', (e) => { e.submit.find((x) => x.id === 'new-login-locked').id = 'other-locked'; }, /no typed case "other" to mirror/, 'login.shop.test/login'],
  ['locked-without-suffix', (e) => { const c = e.submit.find((x) => x.id === 'new-login-locked'); c.id = 'locked-variant'; c.prompt = { type: 'update', opening: 'badge', origin: c.prompt.origin, password: c.prompt.password, item: 'login.shop' }; c.existing = 'other-password'; c.item = 'login.shop'; }, /exactly on the "-locked" cases/, 'login.shop.test/login'],
  ['after-fill-without-submit', (e) => { const c = e.submit.find((x) => x.id === 'known-login-after-fill'); c.steps = c.steps.filter((s) => s.do === 'fill'); }, /repeats the submission of "known-login"/, 'login.shop.test/login'],
  ['after-fill-without-base', (e) => { e.submit.find((x) => x.id === 'known-login-after-fill').id = 'orphan-after-fill'; }, /whose submission it repeats/, 'login.shop.test/login'],
  ['after-fill-drops-typed-prompt', (e) => { const c = e.submit.find((x) => x.id === 'change-after-fill'); c.prompt = { type: 'none', opening: 'none' }; c.existing = 'same'; }, /a password is still typed after the fill/, 'banking.bank.test/pin-aendern'],
  ['after-fill-still-prompts', (e) => { const c = e.submit.find((x) => x.id === 'known-login-after-fill'); c.prompt = { type: 'already-saved', opening: 'badge', origin: 'https://login.shop.test:47443', password: 'Qv7!shop-Lantern-52', item: 'login.shop' }; }, /every password field was filled by PassReach/, 'login.shop.test/login'],
  ['scripted-prompt-differs', (e) => { const c = e.submit.find((x) => x.id === 'new-login-scripted'); c.prompt = { type: 'none', opening: 'none' }; c.existing = 'none'; c.note = 'x'; }, /a "-scripted" case sets the same values/, 'www.travel.test/login'],
  ['scripted-values-differ', (e) => { const c = e.submit.find((x) => x.id === 'new-login-scripted'); for (const s of c.steps) if (s.do === 'set' && s.field === 'user') s.text = 'someone.else@example.test'; }, /a "-scripted" case sets the same values/, 'www.travel.test/login'],
  ['scripted-typed', (e) => { const c = e.submit.find((x) => x.id === 'new-login-scripted'); for (const s of c.steps) if (s.do === 'set') s.do = 'type'; }, /uses "set" steps and a "scriptSubmit" step/, 'www.travel.test/login'],
  // M2: every page that raises a prompt carries a locked case, and an after-fill case where a hit fill exists.
  ['change-password-without-locked', (e) => { e.submit = e.submit.filter((c) => !c.vaultLocked); }, /without a "-locked" case/, 'banking.bank.test/pin-aendern'],
  ['registration-without-locked', (e) => { e.submit = e.submit.filter((c) => !c.vaultLocked); }, /without a "-locked" case/, 'devhub.test/join'],
  ['multistep-without-after-fill', (e) => { e.submit = e.submit.filter((c) => !c.id.endsWith('-after-fill')); }, /no "-after-fill" case/, 'www.airline.test/signin'],
  // Critique round 2 (n1): guard gaps found by hostile edits and code mutations.
  ['prompt-password-overwritten', (e) => { for (const c of e.submit) if (c.id === 'new-login' || c.id === 'new-login-locked') c.steps.splice(2, 0, { do: 'type', field: 'pass', text: 'Really-Submitted-1!' }); }, /replaced before the submission/, 'login.shop.test/login'],
  ['save-username-not-typed', (e) => { for (const c of e.submit) if (c.id.startsWith('new-login') && c.prompt.type === 'save') c.prompt.username = 'never.typed@example.test'; }, /is not what the username field holds/, 'login.shop.test/login'],
  ['update-written-as-save', (e) => { const c = e.submit.find((x) => x.id === 'changed-password'); c.prompt = { type: 'save', opening: 'badge', origin: c.prompt.origin, username: c.prompt.username, password: c.prompt.password }; }, /is an "update" of that item, not a "save"/, 'login.shop.test/login'],
  ['other-password-off-match', (e) => { for (const c of e.submit) if (c.id === 'typed' || c.id === 'typed-locked') { c.existing = 'other-password'; c.prompt = { type: 'save', opening: 'badge', origin: c.prompt.origin, password: 'Fresh-Http-Pass-3!' }; for (const s of c.steps) if (s.field === 'pass') s.text = 'Fresh-Http-Pass-3!'; } }, /is no Match for .*: for this origin it does not exist/, 'login.shop.test/x-http'],
  ['update-without-other-password', (e) => { for (const c of e.submit) if (c.prompt.type === 'update') c.existing = 'none'; }, /an update prompt needs existing "other-password"/, 'banking.bank.test/pin-aendern'],
  ['after-fill-other-detection', (e) => { const c = e.submit.find((x) => x.id === 'new-login-after-fill'); c.detection = c.detection === 'auto-send' ? 'none' : 'auto-send'; }, /repeats the submission of "new-login"/, 'login.shop.test/login'],
  ['locked-other-after', (e) => { e.actions = { ...(e.actions ?? {}), extra: [{ do: 'click', css: '#anmeldung button[type="submit"]' }] }; e.submit.find((x) => x.id === 'new-login-locked').after = 'extra'; }, /a "-locked" case has the same steps/, 'login.shop.test/login'],
  // Critique round 3 (r3-m1, r3-m2): the username rules.
  ['update-with-other-username', (e) => { const c = e.submit.find((x) => x.id === 'changed-password'); c.prompt.username = 'someone.else@example.test'; for (const s of c.steps) if (s.field === 'user') s.text = 'someone.else@example.test'; }, /another username on the same origin is a new login/, 'login.shop.test/login'],
  ['typed-username-without-prompt-username', (e) => { for (const c of e.submit) if (c.id === 'new-login' || c.id === 'new-login-locked') delete c.prompt.username; }, /type or set a username field .* but the prompt has no prompt.username/, 'login.shop.test/login'],
  ['username-filled-over', (e) => { const c = e.submit.find((x) => x.id === 'changed-password'); c.prompt.username = 'invented@example.test'; c.steps.splice(c.steps.findIndex((s) => s.field === 'user') + 1, 0, { do: 'fill', item: 'login.shop' }); }, /prompt.username "invented@example.test" is not what the username field holds at the submission \("mara/, 'login.shop.test/login'],
  // Critique round 3 (r3-m3): rules that two code mutations removed unnoticed.
  ['password-filled-over', (e) => { const c = e.submit.find((x) => x.id === 'changed-password'); c.steps.splice(c.steps.findIndex((s) => s.do === 'click' || s.do === 'press'), 0, { do: 'fill', item: 'login.shop' }); }, /replaced before the submission/, 'login.shop.test/login'],
  ['update-without-username-as-save', (e) => { for (const c of e.submit) if (c.prompt.type === 'update') { c.prompt.type = 'save'; delete c.prompt.item; } }, /is an "update" of that item, not a "save"/, 'banking.bank.test/pin-aendern'],
  // Positive: a password typed only in the case's "after" action counts as typed (accepted).
  ['ok-password-typed-in-after-action', (e) => { const c = e.submit.find((x) => x.id === 'changed-password'); e.actions = { ...(e.actions ?? {}), typedFirst: c.steps.filter((s) => s.do === 'type') }; c.steps = c.steps.filter((s) => s.do !== 'type'); c.after = 'typedFirst'; }, null, 'login.shop.test/login'],
];

// --only a,b runs just the named mutations (the unmutated copy is always checked).
const only = process.argv.includes('--only') ? new Set(process.argv[process.argv.indexOf('--only') + 1].split(',')) : null;
if (only) {
  const unknown = [...only].filter((n) => !mutations.some(([name]) => name === n));
  if (unknown.length) { console.log(`unknown mutation(s): ${unknown.join(', ')}`); process.exit(2); }
  mutations.splice(0, mutations.length, ...mutations.filter(([name]) => only.has(name)));
}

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

// Mutations run a few at a time (each in its own tree); results print in list order.
const runAsync = (dir) => new Promise((resolve) => {
  const ch = spawn(process.execPath, [path.join(HERE, 'check.mjs'), '--dir', dir, '--min', '0,0', '--no-browser']);
  let out = '';
  ch.stdout.on('data', (d) => { out += d; });
  ch.stderr.on('data', (d) => { out += d; });
  ch.on('close', (rc) => resolve({ rc, out }));
});
const results = new Array(mutations.length);
let next = 0;
const worker = async () => {
  while (next < mutations.length) {
    const i = next++;
    const [name, fn, re, page = PAGE, setup] = mutations[i];
    const dir = makeTree();
    try {
      setup?.(dir);
      mutate(dir, page, fn);
      const r = await runAsync(dir);
      if (re === null) results[i] = r.rc === 0 ? `ok   ${name}: accepted` : `FAIL ${name}: valid edit rejected (rc=${r.rc})\n${r.out.slice(-800)}`;
      else if (r.rc === 0) results[i] = `FAIL ${name}: accepted (rc=0)`;
      else if (!re.test(r.out)) results[i] = `FAIL ${name}: rejected, but not for the expected reason\n${r.out.slice(-800)}`;
      else results[i] = `ok   ${name}: rejected`;
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
};
await Promise.all(Array.from({ length: Math.min(6, os.availableParallelism()) }, worker));
for (const line of results) { if (line.startsWith('FAIL')) failed++; console.log(line); }
if (failed) { console.log(`${failed} self-test(s) failed`); process.exit(1); }
console.log('check self-test: ok');
