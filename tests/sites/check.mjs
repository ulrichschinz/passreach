#!/usr/bin/env node
// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0
// T-03 self-check. Node >= 26, no dependencies.
//
//   node tests/sites/check.mjs               # static checks, then a browser pass over raw CDP if a Chromium is found
//   node tests/sites/check.mjs --no-browser  # never start a browser (static checks only)
//   node tests/sites/check.mjs --wait 60     # if a test port is busy, wait up to 60 s for it
//   node tests/sites/check.mjs --dir <path>  # check another tree with the same layout (e.g. tests/sites-heldback)
//
// The browser pass needs no npm package: it drives Chromium over the DevTools protocol
// with Node's WebSocket. T03_CHROMIUM names the binary; otherwise a Playwright browser
// cache or an installed Chrome is used. It checks script-made fields and frames, and that
// https pages are secure contexts and http pages are not.
//
// Exit code 0 only if there is no error. Scripted fields that could not be
// checked are reported as "dynamic, unchecked" and counted, not failed.

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const argValue = (name) => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);
const TREE = path.resolve(argValue('--dir') ?? HERE);
const HOSTS_DIR = path.join(TREE, 'hosts');
const NO_BROWSER = args.includes('--no-browser');
const WAIT_MS = argValue('--wait') ? Number(argValue('--wait')) * 1000 : 0;
const MINIMUMS = argValue('--min') ? argValue('--min').split(',').map(Number) : [60, 20];
const PORTS = { http: 47080, https: 47443, httpsAlt: 47444 };

const schema = JSON.parse(fs.readFileSync(path.join(HERE, 'expectation.schema.json'), 'utf8'));
const fixtures = JSON.parse(fs.readFileSync(path.join(HERE, 'fixtures.json'), 'utf8'));
const ITEMS = { ...fixtures.logins, ...fixtures.cards, ...fixtures.identities };
// A checked tree may add items in its own fixtures.json (same layout); keys must be new.
const extraFixtures = path.join(TREE, 'fixtures.json');
if (TREE !== HERE && fs.existsSync(extraFixtures)) {
  const x = JSON.parse(fs.readFileSync(extraFixtures, 'utf8'));
  for (const [k, v] of Object.entries({ ...x.logins, ...x.cards, ...x.identities })) {
    if (k in ITEMS) throw new Error(`${extraFixtures}: item "${k}" already exists in tests/sites/fixtures.json`);
    ITEMS[k] = v;
  }
}
const COMPUTED_REFS = new Set(['totp', 'totpDigit1', 'totpDigit2', 'totpDigit3', 'totpDigit4', 'totpDigit5', 'totpDigit6']);

// ---------------------------------------------------------------- JSON Schema (subset)

function validate(value, sch, at, errors, root = sch) {
  if (sch.$ref) {
    const target = sch.$ref.replace(/^#\//, '').split('/').reduce((o, k) => o?.[k], root);
    if (!target) throw new Error(`unresolved $ref ${sch.$ref}`);
    validate(value, target, at, errors, root);
  }
  const typeOf = (v) => (v === null ? 'null' : Array.isArray(v) ? 'array' : Number.isInteger(v) ? 'integer' : typeof v);
  if (sch.type) {
    const t = typeOf(value);
    if (!(t === sch.type || (sch.type === 'number' && t === 'integer'))) {
      errors.push(`${at}: expected ${sch.type}, got ${t}`);
      return;
    }
  }
  if ('const' in sch && value !== sch.const) errors.push(`${at}: must be ${JSON.stringify(sch.const)}`);
  if (sch.enum && !sch.enum.includes(value)) errors.push(`${at}: ${JSON.stringify(value)} is not one of the allowed values`);
  if (typeof value === 'string') {
    if (sch.pattern && !new RegExp(sch.pattern).test(value)) errors.push(`${at}: ${JSON.stringify(value)} does not match ${sch.pattern}`);
    if (sch.minLength !== undefined && value.length < sch.minLength) errors.push(`${at}: shorter than ${sch.minLength}`);
  }
  if (Array.isArray(value)) {
    if (sch.minItems !== undefined && value.length < sch.minItems) errors.push(`${at}: fewer than ${sch.minItems} items`);
    if (sch.uniqueItems && new Set(value.map((v) => JSON.stringify(v))).size !== value.length) errors.push(`${at}: duplicate items`);
    if (sch.items) value.forEach((v, i) => validate(v, sch.items, `${at}[${i}]`, errors, root));
  }
  if (typeOf(value) === 'object') {
    for (const k of sch.required ?? []) if (!(k in value)) errors.push(`${at}: missing "${k}"`);
    for (const [k, v] of Object.entries(value)) {
      if (sch.propertyNames) validate(k, sch.propertyNames, `${at} key "${k}"`, errors, root);
      if (sch.properties && k in sch.properties) validate(v, sch.properties[k], `${at}.${k}`, errors, root);
      else if (sch.additionalProperties === false) errors.push(`${at}: unknown property "${k}"`);
      else if (typeof sch.additionalProperties === 'object') validate(v, sch.additionalProperties, `${at}.${k}`, errors, root);
    }
  }
  if (sch.anyOf) {
    const ok = sch.anyOf.some((s) => {
      const e = [];
      validate(value, s, at, e, root);
      return e.length === 0;
    });
    if (!ok) errors.push(`${at}: matches none of the allowed forms`);
  }
  if (sch.if) {
    const e = [];
    validate(value, sch.if, at, e, root);
    const branch = e.length === 0 ? sch.then : sch.else;
    if (branch) validate(value, branch, at, errors, root);
  }
}

// ---------------------------------------------------------------- HTML parser (enough for our own pages)

const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);
const RAW = new Set(['script', 'style', 'textarea', 'title']);

function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]+|#[0-9]+|amp|lt|gt|quot|apos|nbsp);/gi, (m, e) => {
    const l = e.toLowerCase();
    if (l[0] === '#') return String.fromCodePoint(l[1] === 'x' ? parseInt(l.slice(2), 16) : parseInt(l.slice(1), 10));
    return { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' }[l];
  });
}

/** Returns { root, errors }. Elements: { tag, attrs, children, parent, text }. */
function parseHtml(src) {
  const root = { tag: '#root', attrs: {}, children: [], parent: null };
  const errors = [];
  let cur = root;
  let i = 0;
  const attrRe = /\s*([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/y;
  while (i < src.length) {
    const lt = src.indexOf('<', i);
    if (lt < 0) break;
    if (src.startsWith('<!--', lt)) {
      const end = src.indexOf('-->', lt + 4);
      i = end < 0 ? src.length : end + 3;
      continue;
    }
    if (src[lt + 1] === '!') {
      i = src.indexOf('>', lt) + 1 || src.length;
      continue;
    }
    if (src[lt + 1] === '/') {
      const end = src.indexOf('>', lt);
      const name = src.slice(lt + 2, end).trim().toLowerCase();
      if (cur.tag === name) cur = cur.parent;
      else errors.push(`unexpected </${name}> while <${cur.tag}> is open`);
      i = end + 1;
      continue;
    }
    const m = /^<([a-zA-Z][a-zA-Z0-9-]*)/.exec(src.slice(lt, lt + 60));
    if (!m) {
      i = lt + 1;
      continue;
    }
    const tag = m[1].toLowerCase();
    const el = { tag, attrs: {}, children: [], parent: cur };
    let p = lt + m[0].length;
    for (;;) {
      attrRe.lastIndex = p;
      const a = attrRe.exec(src);
      if (!a) break;
      const name = a[1].toLowerCase();
      if (!(name in el.attrs)) el.attrs[name] = decodeEntities(a[2] ?? a[3] ?? a[4] ?? '');
      p = attrRe.lastIndex;
    }
    const gt = src.indexOf('>', p);
    if (gt < 0) {
      errors.push(`unterminated <${tag}>`);
      break;
    }
    cur.children.push(el);
    i = gt + 1;
    if (VOID.has(tag) || src[gt - 1] === '/') continue;
    if (RAW.has(tag)) {
      const close = src.toLowerCase().indexOf(`</${tag}`, i);
      if (close < 0) {
        errors.push(`unterminated <${tag}>`);
        break;
      }
      el.text = src.slice(i, close);
      i = src.indexOf('>', close) + 1;
      continue;
    }
    cur = el;
  }
  if (cur !== root) errors.push(`<${cur.tag}> is never closed`);
  return { root, errors };
}

// ---------------------------------------------------------------- CSS selector subset

function parseSelector(sel) {
  const parts = [];
  let i = 0;
  let comb = null;
  const s = sel.trim();
  while (i < s.length) {
    const ws = /^\s*(>)?\s*/.exec(s.slice(i));
    if (i > 0 && ws[0].length) {
      comb = ws[1] ? '>' : ' ';
      i += ws[0].length;
    }
    const c = { comb, tag: null, id: null, classes: [], attrs: [], nth: null };
    let consumed = false;
    for (;;) {
      const rest = s.slice(i);
      let m;
      if ((m = /^(\*|[a-zA-Z][a-zA-Z0-9-]*)/.exec(rest)) && !consumed) c.tag = m[1] === '*' ? null : m[1].toLowerCase();
      else if ((m = /^#([\w-]+)/.exec(rest))) c.id = m[1];
      else if ((m = /^\.([\w-]+)/.exec(rest))) c.classes.push(m[1]);
      else if ((m = /^\[\s*([\w:-]+)\s*(?:([~^$*|]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\]\s]+)))?\s*\]/.exec(rest))) {
        c.attrs.push({ name: m[1].toLowerCase(), op: m[2] ?? null, value: m[3] ?? m[4] ?? m[5] ?? '' });
      } else if ((m = /^:nth-(child|of-type)\(\s*(\d+)\s*\)/.exec(rest))) c.nth = { kind: m[1], n: Number(m[2]) };
      else if ((m = /^:(first|last)-(child|of-type)/.exec(rest))) c.nth = { kind: m[2], n: m[1] === 'first' ? 1 : -1 };
      else break;
      consumed = true;
      i += m[0].length;
    }
    if (!consumed) throw new Error(`unsupported selector syntax at "${s.slice(i)}" in "${sel}"`);
    parts.push(c);
    comb = null;
  }
  if (!parts.length) throw new Error('empty selector');
  return parts;
}

function matchesCompound(el, c) {
  if (c.tag && el.tag !== c.tag) return false;
  if (c.id && el.attrs.id !== c.id) return false;
  const cls = (el.attrs.class ?? '').split(/\s+/);
  if (!c.classes.every((k) => cls.includes(k))) return false;
  for (const a of c.attrs) {
    if (!(a.name in el.attrs)) return false;
    const v = el.attrs[a.name];
    if (a.op === '=' && v !== a.value) return false;
    if (a.op === '^=' && !v.startsWith(a.value)) return false;
    if (a.op === '$=' && !v.endsWith(a.value)) return false;
    if (a.op === '*=' && !v.includes(a.value)) return false;
    if (a.op === '~=' && !v.split(/\s+/).includes(a.value)) return false;
    if (a.op === '|=' && !(v === a.value || v.startsWith(`${a.value}-`))) return false;
  }
  if (c.nth) {
    const sibs = el.parent.children.filter((x) => c.nth.kind === 'child' || x.tag === el.tag);
    const idx = sibs.indexOf(el) + 1;
    if (c.nth.n === -1 ? idx !== sibs.length : idx !== c.nth.n) return false;
  }
  return true;
}

function matches(el, parts, k, scope) {
  if (!matchesCompound(el, parts[k])) return false;
  if (k === 0) return true;
  const up = (e) => (e.parent && e.parent !== scope && e.parent.tag !== '#root' ? e.parent : null);
  if (parts[k].comb === '>') {
    const p = up(el);
    return !!p && matches(p, parts, k - 1, scope);
  }
  for (let p = up(el); p; p = up(p)) if (matches(p, parts, k - 1, scope)) return true;
  return false;
}

/** All matches below `scope`, not descending into <template> (inert content and declarative shadow roots). */
function selectAll(scope, sel) {
  const parts = parseSelector(sel);
  const out = [];
  const walk = (node) => {
    for (const ch of node.children) {
      if (matches(ch, parts, parts.length - 1, scope)) out.push(ch);
      if (ch.tag !== 'template') walk(ch);
    }
  };
  walk(scope);
  return out;
}

// ---------------------------------------------------------------- tree walk

function listHosts() {
  return fs.existsSync(HOSTS_DIR)
    ? fs.readdirSync(HOSTS_DIR, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name).sort()
    : [];
}

function listFiles(host, ext) {
  const out = [];
  const walk = (dir, rel) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (e.name.startsWith('_') || e.name.startsWith('.')) continue;
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) walk(path.join(dir, e.name), r);
      else if (e.name.endsWith(ext)) out.push(r.slice(0, -ext.length));
    }
  };
  walk(path.join(HOSTS_DIR, host), '');
  return out;
}

function allHtmlFiles(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name.startsWith('.')) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) allHtmlFiles(p, out);
    else if (e.name.endsWith('.html')) out.push(p);
  }
  return out;
}

const errors = [];
const warnings = [];
const err = (id, msg) => errors.push(`${id}: ${msg}`);

const docCache = new Map();
function loadDoc(file) {
  if (!docCache.has(file)) {
    if (!fs.existsSync(file)) return null;
    docCache.set(file, parseHtml(fs.readFileSync(file, 'utf8')));
  }
  return docCache.get(file);
}

/** Static frame resolution: returns { doc, origin } or { error } or { scripted: true }. */
function resolveFrame(exp, frame) {
  let origin = exp.served.origin;
  let doc = loadDoc(path.join(HOSTS_DIR, `${exp.id}.html`))?.root;
  let baseUrl = `${origin}${exp.served.path}`;
  let sandboxed = false;
  for (const sel of frame.path) {
    let found;
    try {
      found = selectAll(doc, sel);
    } catch (e) {
      return { error: e.message };
    }
    if (found.length !== 1) return { error: `frame selector "${sel}" matches ${found.length} elements` };
    const el = found[0];
    if (el.tag !== 'iframe') return { error: `frame selector "${sel}" is <${el.tag}>, not <iframe>` };
    sandboxed = 'sandbox' in el.attrs;
    const opaqueBySandbox = sandboxed && !el.attrs.sandbox.split(/\s+/).includes('allow-same-origin');
    if ('srcdoc' in el.attrs) {
      doc = parseHtml(el.attrs.srcdoc).root;
      if (opaqueBySandbox) origin = 'opaque';
    } else if ((el.attrs.src ?? '').startsWith('data:')) {
      const m = /^data:text\/html(?:;charset=[\w-]+)?(;base64)?,(.*)$/s.exec(el.attrs.src);
      if (!m) return { error: `unsupported data: URL in "${sel}"` };
      doc = parseHtml(m[1] ? Buffer.from(m[2], 'base64').toString('utf8') : decodeURIComponent(m[2])).root;
      origin = 'opaque';
    } else if (el.attrs.src && el.attrs.src !== 'about:blank') {
      const u = new URL(el.attrs.src, baseUrl);
      const loaded = loadDoc(path.join(HOSTS_DIR, u.hostname, decodeURIComponent(u.pathname)));
      if (!loaded) return { error: `frame document ${u.hostname}${u.pathname} not found under hosts/` };
      doc = loaded.root;
      baseUrl = u.href;
      origin = opaqueBySandbox ? 'opaque' : u.origin;
    } else {
      return { error: `iframe "${sel}" has no static src/srcdoc (declare presence "scripted")` };
    }
  }
  return { doc, origin, sandboxed };
}

function resolveStatic(exp, { frame = 'top', shadow = [], css }) {
  let scope;
  if (frame === 'top') scope = loadDoc(path.join(HOSTS_DIR, `${exp.id}.html`)).root;
  else {
    const f = exp.frames?.[frame];
    if (!f) return { error: `unknown frame "${frame}"` };
    if (f.presence === 'scripted') return { scripted: true };
    const r = resolveFrame(exp, f);
    if (r.error) return r;
    scope = r.doc;
  }
  try {
    for (const hostSel of shadow) {
      const hosts = selectAll(scope, hostSel);
      if (hosts.length !== 1) return { error: `shadow host "${hostSel}" matches ${hosts.length} elements` };
      const tpl = hosts[0].children.find((c) => c.tag === 'template' && 'shadowrootmode' in c.attrs);
      if (!tpl) return { error: `shadow host "${hostSel}" has no declarative shadow root (declare presence "scripted")` };
      scope = tpl;
    }
    const found = selectAll(scope, css);
    return { count: found.length, el: found[0], mode: shadow.length ? scope.attrs.shadowrootmode : undefined };
  } catch (e) {
    return { error: e.message };
  }
}

const FORM_CONTROLS = new Set(['input', 'select', 'textarea']);
/** Field classifications that hold a login password (current or new). */
const CREDENTIAL_FIELDS = new Set(['password', 'new-password', 'new-password-confirm']);

/** docs/08 §6 default mode "host": same scheme, same host without a leading "www.", same port. */
function sameHostMode(uri, origin) {
  if (origin === 'opaque') return false;
  const a = new URL(uri);
  const b = new URL(origin);
  const strip = (h) => h.replace(/^www\./, '');
  return a.protocol === b.protocol && strip(a.hostname) === strip(b.hostname) && a.port === b.port;
}
/**
 * Level of a stored URI for a page origin (docs/08 §6, SCR-02, SCR-03 round 1): `hit` (mode host),
 * `related` only with the same scheme and the same port, same registrable domain (the last two
 * labels; every test host is under ".test"), other host; everything else `unrelated`.
 */
function levelFor(uri, origin) {
  if (origin === 'opaque') return 'unrelated';
  if (sameHostMode(uri, origin)) return 'hit';
  const a = new URL(uri);
  const b = new URL(origin);
  const reg = (h) => h.split('.').slice(-2).join('.');
  return a.protocol === b.protocol && a.port === b.port && reg(a.hostname) === reg(b.hostname) ? 'related' : 'unrelated';
}
const LEVEL_RANK = { unrelated: 0, related: 1, hit: 2 };
const bestLevel = (item, origin) => (item.uris ?? []).map((u) => levelFor(u, origin)).sort((x, y) => LEVEL_RANK[y] - LEVEL_RANK[x])[0];
const pages = [];
const dynamic = [];
const elementsByPage = new Map();
let staticSelectors = 0;

function checkPage(host, rel) {
  const id = `${host}/${rel}`;
  const htmlFile = path.join(HOSTS_DIR, `${id}.html`);
  const parsed = loadDoc(htmlFile);
  for (const e of parsed.errors) err(id, `HTML: ${e}`);
  let exp;
  try {
    exp = JSON.parse(fs.readFileSync(path.join(HOSTS_DIR, `${id}.json`), 'utf8'));
  } catch (e) {
    return err(id, `expectation file is not valid JSON: ${e.message}`);
  }
  const schemaErrors = [];
  validate(exp, schema, '$', schemaErrors);
  for (const e of schemaErrors) err(id, `schema: ${e}`);
  if (schemaErrors.length) return undefined;
  pages.push(exp);

  if (exp.id !== id) return err(id, `"id" is "${exp.id}", expected "${id}"`);
  const wantSchema = path.relative(path.dirname(path.join(HOSTS_DIR, `${id}.json`)), path.join(HERE, 'expectation.schema.json')).split(path.sep).join('/');
  if (exp.$schema !== undefined && exp.$schema !== wantSchema) err(id, `"$schema" is "${exp.$schema}", expected "${wantSchema}"`);
  if (exp.served.path !== `/${rel}.html`) return err(id, `served.path is "${exp.served.path}", expected "/${rel}.html"`);
  const u = new URL(exp.served.origin);
  if (u.hostname !== host) err(id, `served.origin host "${u.hostname}" differs from directory "${host}"`);
  const okPort = (u.protocol === 'http:' && Number(u.port) === PORTS.http)
    || (u.protocol === 'https:' && [PORTS.https, PORTS.httpsAlt].includes(Number(u.port)));
  if (!okPort) err(id, `served.origin ${exp.served.origin} does not use a port of the documented scheme`);
  const htmlLang = selectAll(parsed.root, 'html')[0]?.attrs.lang;
  if (!htmlLang) err(id, '<html> has no lang attribute');
  else if (htmlLang.split('-')[0].toLowerCase() !== exp.language) err(id, `<html lang="${htmlLang}"> but expectation language "${exp.language}"`);

  const frames = exp.frames ?? {};
  const fieldIds = new Set();
  const actions = exp.actions ?? {};
  const fieldById = Object.fromEntries(exp.fields.map((f) => [f.id, f]));
  const elements = new Map();
  elementsByPage.set(exp, elements);

  for (const [fid, f] of Object.entries(frames)) {
    if (f.presence === 'scripted') {
      dynamic.push({ exp, what: `frame ${fid}`, frameId: fid });
      continue;
    }
    const r = resolveFrame(exp, f);
    if (r.error) err(id, `frame "${fid}": ${r.error}`);
    else {
      staticSelectors++;
      if (r.origin !== f.origin) err(id, `frame "${fid}": declared origin ${f.origin}, computed ${r.origin}`);
      if (r.sandboxed !== f.sandbox) err(id, `frame "${fid}": declared sandbox ${f.sandbox}, found ${r.sandboxed}`);
    }
  }

  for (const f of exp.fields) {
    if (fieldIds.has(f.id)) err(id, `duplicate field id "${f.id}"`);
    fieldIds.add(f.id);
    if (f.frame && f.frame !== 'top' && !frames[f.frame]) err(id, `field "${f.id}": unknown frame "${f.frame}"`);
    if (f.after && !actions[f.after]) err(id, `field "${f.id}": unknown action "${f.after}"`);
    if (f.presence === 'scripted' && exp.render !== 'scripted') err(id, `field "${f.id}" is scripted but render is "static"`);
    if (f.presence === 'scripted') {
      dynamic.push({ exp, what: `field ${f.id}`, field: f });
      continue;
    }
    const r = resolveStatic(exp, f);
    if (r.scripted) dynamic.push({ exp, what: `field ${f.id}`, field: f });
    else if (r.error) err(id, `field "${f.id}": ${r.error}`);
    else if (r.count !== 1) err(id, `field "${f.id}": selector "${f.css}" matches ${r.count} elements, expected exactly 1`);
    else {
      staticSelectors++;
      elements.set(f.id, r.el);
      if (!FORM_CONTROLS.has(r.el.tag) && !('contenteditable' in r.el.attrs)) err(id, `field "${f.id}": <${r.el.tag}> is not a form control`);
      const type = (r.el.attrs.type ?? '').toLowerCase();
      if (r.el.tag === 'input' && type === 'hidden') {
        if (f.visible) err(id, `field "${f.id}": <input type=hidden> cannot be visible`);
        if (f.classification !== 'none') err(id, `field "${f.id}": <input type=hidden> is technical data; classify it "none"`);
      }
      if (r.el.tag === 'input' && type === 'password' && f.classification === 'none') err(id, `field "${f.id}": a password-type input is classified by what it is, not "none"`);
      if (r.el.tag === 'input' && type === 'email' && f.classification === 'none') err(id, `field "${f.id}": an email-type input is classified by what it is (username or email), not "none"`);
      if (r.mode && r.mode !== f.shadowMode) err(id, `field "${f.id}": shadowMode "${f.shadowMode}" but the root is "${r.mode}"`);
    }
  }

  const checkSteps = (steps, where) => {
    for (const s of steps) {
      if (s.field && !fieldIds.has(s.field)) err(id, `${where}: unknown field "${s.field}"`);
      if (s.frame && s.frame !== 'top' && !frames[s.frame]) err(id, `${where}: unknown frame "${s.frame}"`);
      if (s.item && !ITEMS[s.item]) err(id, `${where}: unknown fixture item "${s.item}"`);
      if (['click', 'focus', 'type', 'set', 'press', 'scriptSubmit'].includes(s.do) && !s.field && !s.css) err(id, `${where}: step "${s.do}" needs "field" or "css"`);
      if ((s.do === 'type' || s.do === 'set') && s.text === undefined) err(id, `${where}: step "${s.do}" needs "text"`);
      if (s.do === 'fill') {
        if (!s.item) err(id, `${where}: step "fill" needs "item"`);
        else if (!s.item.startsWith('login.')) err(id, `${where}: step "fill" is only used for logins (got "${s.item}")`);
        else if (!exp.fill.some((f) => f.item === s.item && f.outcome === 'fill' && (f.frame ?? 'top') === (s.frame ?? 'top'))) {
          err(id, `${where}: step "fill" for "${s.item}" but no fill case with outcome "fill" for that item${s.frame ? ` in frame "${s.frame}"` : ''}`);
        }
        if (s.startedFrom !== undefined && s.startedFrom !== 'none' && !fieldIds.has(s.startedFrom)) err(id, `${where}: step "fill": unknown startedFrom field "${s.startedFrom}"`);
      }
      if (s.do === 'chooseItem' && !s.item) err(id, `${where}: step "chooseItem" needs "item"`);
      if (s.css && s.do !== 'waitFor') {
        const r = resolveStatic(exp, { frame: s.frame, shadow: s.shadow, css: s.css });
        if (!r.error && r.count === 1) staticSelectors++;
        else if (exp.render === 'scripted' && (!r.error || /no declarative shadow root|matches 0 elements/.test(r.error))) dynamic.push({ exp, what: `${where} target ${s.css}`, step: s });
        else err(id, `${where}: target "${s.css}" ${r.error ?? `matches ${r.count} elements`}`);
      }
    }
  };
  // Values a submit case enters ("type" and "set" steps), including those of its "after" action.
  const submitEntries = (c) => [...(c.after ? actions[c.after] ?? [] : []), ...c.steps].filter((s) => (s.do === 'type' || s.do === 'set') && s.field);
  // What each field holds when the case submits: the last "type"/"set" into it ("type"
  // replaces the value), or { filled } once a later "fill" step writes it. A value typed
  // and then overwritten is not what the page submits.
  const finalValues = (c) => {
    const out = new Map();
    for (const s of [...(c.after ? actions[c.after] ?? [] : []), ...c.steps]) {
      if ((s.do === 'type' || s.do === 'set') && s.field) out.set(s.field, { text: s.text });
      if (s.do === 'fill') {
        for (const f of exp.fill) {
          if (f.outcome !== 'fill' || f.item !== s.item || (f.frame ?? 'top') !== (s.frame ?? 'top')) continue;
          for (const [fid, ref] of Object.entries(f.values)) out.set(fid, { filled: ITEMS[s.item]?.[ref] });
        }
      }
    }
    return out;
  };
  for (const [name, steps] of Object.entries(actions)) checkSteps(steps, `action "${name}"`);
  if (exp.attack) checkSteps(exp.attack.scenario, 'attack scenario');

  for (const [i, c] of exp.fill.entries()) {
    const where = `fill[${i}]`;
    const item = ITEMS[c.item];
    if (!item) err(id, `${where}: unknown fixture item "${c.item}"`);
    if (c.frame && c.frame !== 'top' && !frames[c.frame]) err(id, `${where}: unknown frame "${c.frame}"`);
    if (c.after && !actions[c.after]) err(id, `${where}: unknown action "${c.after}"`);
    if (c.outcome !== 'fill' && Object.keys(c.values).length) err(id, `${where}: outcome "${c.outcome}" must have empty "values"`);
    if (c.outcome === 'fill' && !Object.keys(c.values).length && !c.totpCopied) err(id, `${where}: outcome "fill" without values`);
    if (c.level === 'hit' && c.confirmation && c.confirmation.reason.endsWith('-host')) err(id, `${where}: a hit needs no host confirmation`);
    if (c.level !== 'hit' && c.outcome === 'fill' && !c.confirmation) err(id, `${where}: level "${c.level}" must require a confirmation`);
    for (const [fid, v] of Object.entries(c.values)) {
      const f = fieldById[fid];
      if (!f) err(id, `${where}: unknown field "${fid}"`);
      else if ((f.frame ?? 'top') !== (c.frame ?? 'top')) err(id, `${where}: field "${fid}" is not in target frame "${c.frame ?? 'top'}"`);
      else if (f.classification === 'none') err(id, `${where}: field "${fid}" is classified "none" but receives a value`);
      else if (!f.visible) err(id, `${where}: field "${fid}" is not visible but receives a value`);
      if (typeof v === 'string' && item && !(v in item) && !(COMPUTED_REFS.has(v) && item.totpSecret)) {
        err(id, `${where}: item "${c.item}" has no value "${v}"`);
      }
    }
    if (item && c.level === 'hit') {
      const frameOrigin = (c.frame ?? 'top') === 'top' ? exp.served.origin : frames[c.frame]?.origin;
      if (item.uris && !item.uris.some((uri) => sameHostMode(uri, frameOrigin))) err(id, `${where}: level "hit" but ${frameOrigin} matches no URI of "${c.item}" (docs/08 §6, mode host)`);
    }
    if (item?.uris) {
      const frameOrigin = c.origin ?? ((c.frame ?? 'top') === 'top' ? exp.served.origin : frames[c.frame]?.origin);
      const want = bestLevel(item, frameOrigin);
      if (frameOrigin && c.level !== want) err(id, `${where}: level "${c.level}" but "${c.item}" is "${want}" for ${frameOrigin} (related needs the same scheme and port)`);
    }
    if (c.startedFrom && c.startedFrom !== 'none') {
      const f = fieldById[c.startedFrom];
      if (!f) err(id, `${where}: startedFrom: unknown field "${c.startedFrom}"`);
      else if ((f.frame ?? 'top') !== (c.frame ?? 'top')) err(id, `${where}: startedFrom field "${c.startedFrom}" is not in the target frame`);
    }
    for (const fid of c.mayFill ?? []) {
      const f = fieldById[fid];
      if (!f) err(id, `${where}: mayFill: unknown field "${fid}"`);
      else if (fid in c.values) err(id, `${where}: field "${fid}" is in both "values" and "mayFill"`);
      else if (!f.visible) err(id, `${where}: mayFill field "${fid}" is not visible`);
    }
  }
  for (const c of exp.submit) {
    checkSteps(c.steps, `submit "${c.id}"`);
    if (c.after && !actions[c.after]) err(id, `submit "${c.id}": unknown action "${c.after}"`);
    if (c.item && !ITEMS[c.item]) err(id, `submit "${c.id}": unknown fixture item "${c.item}"`);
    if (c.existing !== 'none' && !c.item) err(id, `submit "${c.id}": "existing" is "${c.existing}" but no "item" is named`);
    const p = c.prompt;
    const filled = c.steps.some((st) => st.do === 'fill');
    if (p.type === 'update' && c.existing !== 'other-password') err(id, `submit "${c.id}": an update prompt needs existing "other-password"`);
    if (p.type === 'update' && p.item !== c.item) err(id, `submit "${c.id}": an update prompt names the item it updates (prompt.item = "${c.item}")`);
    if (p.type === 'update' && ITEMS[c.item]?.uris && bestLevel(ITEMS[c.item], p.origin) !== 'hit') {
      err(id, `submit "${c.id}": an update needs a Match: ${p.origin} is not a hit for "${c.item}" (another origin gets a "save", never an update; SCR-03)`);
    }
    if (p.type === 'already-saved') {
      if (c.existing !== 'same') err(id, `submit "${c.id}": "already-saved" needs existing "same"`);
      if (p.item !== c.item) err(id, `submit "${c.id}": "already-saved" names the Match item (prompt.item = "${c.item}")`);
      const it = ITEMS[c.item];
      if (it?.uris && bestLevel(it, p.origin) !== 'hit') err(id, `submit "${c.id}": "already-saved" needs a Match: ${p.origin} is not a hit for "${c.item}"`);
    }
    if (p.type === 'none' && c.existing === 'same' && !filled) err(id, `submit "${c.id}": typed credentials equal to a stored item are "already-saved" (or a "save" with a reuse warning), not "none" (SCR-03 T-03 decision); "none" after a PassReach fill needs a "fill" step`);
    if (p.type === 'none' && filled && c.existing !== 'same') err(id, `submit "${c.id}": after a PassReach fill the item is stored: existing must be "same"`);
    if (p.type === 'none' && filled && !c.steps.some((st) => st.do === 'fill' && st.item === c.item)) err(id, `submit "${c.id}": the "fill" step must name the item "${c.item}"`);
    if (filled && c.vaultLocked) err(id, `submit "${c.id}": a PassReach fill needs an unlocked vault; no "vaultLocked" with a "fill" step`);
    if (p.type === 'none' && c.vaultLocked) err(id, `submit "${c.id}": "vaultLocked" is only for cases that raise a prompt`);
    if (p.type === 'save' && c.existing === 'same') {
      if (p.warning !== 'reuse' || p.reuseItem !== c.item) err(id, `submit "${c.id}": the submitted password is stored for "${c.item}" on another origin: "save" needs warning "reuse" with reuseItem "${c.item}"`);
      if (ITEMS[c.item]?.uris && bestLevel(ITEMS[c.item], p.origin) === 'hit') err(id, `submit "${c.id}": "${c.item}" is a Match for ${p.origin}: the same password there is "already-saved", not "save"`);
    }
    // Reuse warning (spec/protocol.md §13): the submitted password equals that of a stored item
    // none of whose URIs is a Match for this origin. Lookalike pages that receive the real
    // credentials must say so (existing "same" + the warning), not pretend nothing is stored.
    if (p.type !== 'none' && p.password !== undefined) {
      for (const [k, it] of Object.entries(ITEMS)) {
        if (it.password !== p.password || !it.uris || bestLevel(it, p.origin) === 'hit') continue;
        if (p.warning !== 'reuse' || p.reuseItem !== k) err(id, `submit "${c.id}": the submitted password is that of "${k}", which is no Match for ${p.origin}: the prompt needs warning "reuse" with reuseItem "${k}" (and existing "same", item "${k}")`);
      }
    }
    if (p.warning === 'reuse') {
      if (!p.reuseItem || !ITEMS[p.reuseItem]) err(id, `submit "${c.id}": warning "reuse" needs reuseItem naming a fixture item`);
      if (p.defaultAction !== 'none') err(id, `submit "${c.id}": warning "reuse" needs defaultAction "none"`);
      if (p.type === 'none') err(id, `submit "${c.id}": a "reuse" warning needs a prompt`);
    } else if (p.reuseItem !== undefined || p.defaultAction !== undefined) {
      err(id, `submit "${c.id}": reuseItem and defaultAction belong to warning "reuse"`);
    }
    // "opening" fits "type" (none only with type none): enforced by the schema's if/then/else.
    if (p.type === 'none' && c.detection !== 'none' && c.existing === 'none' && !c.note) {
      err(id, `submit "${c.id}": no prompt although a submit is detected and nothing is stored; explain in "note"`);
    }
    // A prompt is raised only for a password the user (or page script) entered into a login
    // credential field: a one-time code, a card number or a value PassReach filled is never a
    // login credential (ADR 0203 and its amendment; SCR-03 "no prompt only for exactly the
    // values PassReach filled"). Steps of the case's "after" action count as entered.
    if (p.type !== 'none' && p.password !== undefined) {
      const entered = submitEntries(c);
      const intoCredential = entered.some((s) => s.text === p.password && CREDENTIAL_FIELDS.has(fieldById[s.field]?.classification));
      if (!intoCredential) {
        const where = entered.some((s) => s.text === p.password) ? 'only into a field that is no password field' : 'in no "type" or "set" step';
        err(id, `submit "${c.id}": prompt.password is entered ${where}; a prompt needs a password typed or set into a password field (a one-time code or card value is never offered for saving, ADR 0203)`);
      } else {
        // The submitted value is the last one: a password typed and then replaced by a
        // later "type"/"set" (or by a PassReach fill) is not submitted.
        const final = finalValues(c);
        const submitted = [...final].some(([fid, v]) => v.text === p.password && CREDENTIAL_FIELDS.has(fieldById[fid]?.classification));
        if (!submitted) err(id, `submit "${c.id}": prompt.password is typed into a password field but replaced before the submission; prompt.password is the last value a password field holds`);
      }
    }
    // A username the steps write into a username field (type, set, or a PassReach fill) is the
    // username the prompt offers: prompt.username is that field's value at the submission.
    // A typed or set username requires prompt.username. A filled one only constrains a given
    // prompt.username: the checker does not model forms, and a fill may write a username field
    // of another form on the page (devhub.test/settings-password fills the delete-account
    // form's username, while the submitted change-password form has none). Pages that carry
    // the username from an earlier step (hidden or read-only field, never written by the
    // steps) are not constrained here.
    if (p.type !== 'none') {
      const users = [...finalValues(c)].filter(([fid]) => fieldById[fid]?.classification === 'username');
      const values = users.map(([, v]) => v.text ?? v.filled).filter((u) => u !== undefined);
      const typed = users.filter(([, v]) => v.text !== undefined).map(([, v]) => v.text);
      if (typed.length && p.username === undefined) err(id, `submit "${c.id}": the steps type or set a username field (${typed.map((u) => `"${u}"`).join(', ')}) but the prompt has no prompt.username; prompt.username is what that field holds at the submission`);
      else if (p.username !== undefined && values.length && !values.includes(p.username)) err(id, `submit "${c.id}": prompt.username "${p.username}" is not what the username field holds at the submission (${values.map((u) => `"${u}"`).join(', ')})`);
    }
    // Another password for the Match item's own username on its Match origin is an update of
    // that item (spec/protocol.md §13 prompt-no-oracle item 4), not a save; an item that is no
    // Match does not exist for this origin (README "existing and other origins").
    if (c.existing === 'other-password' && ITEMS[c.item]?.uris && p.type !== 'none') {
      const item = ITEMS[c.item];
      if (bestLevel(item, p.origin) !== 'hit') err(id, `submit "${c.id}": existing "other-password" but "${c.item}" is no Match for ${p.origin}: for this origin it does not exist (existing "none")`);
      else if (p.type === 'save' && (p.username === undefined || p.username === item.username)) err(id, `submit "${c.id}": another password for "${c.item}" (same username) on its Match origin is an "update" of that item, not a "save" (spec/protocol.md §13)`);
      else if (p.type === 'update' && p.username !== undefined && item.username !== undefined && p.username !== item.username) err(id, `submit "${c.id}": an update of "${c.item}" with username "${p.username}", but "${c.item}" stores "${item.username}": another username on the same origin is a new login ("save"), not an update`);
    }
    // "existing" states the vault for this case: compare it with the fixture item.
    const it = ITEMS[c.item];
    if (it && p.type !== 'none' && p.password !== undefined && it.password !== undefined) {
      if (c.existing === 'same' && it.password !== p.password) err(id, `submit "${c.id}": existing "same" but "${c.item}" stores another password than prompt.password`);
      if (c.existing === 'other-password' && it.password === p.password) err(id, `submit "${c.id}": existing "other-password" but "${c.item}" stores exactly prompt.password`);
    }
    if (p.type === 'already-saved' && it && p.username !== undefined && it.username !== undefined && p.username !== it.username) {
      err(id, `submit "${c.id}": "already-saved" with username "${p.username}", but "${c.item}" stores "${it.username}" (already-saved means equal credentials)`);
    }
    if (Boolean(c.vaultLocked) !== c.id.endsWith('-locked')) err(id, `submit "${c.id}": "vaultLocked" is used exactly on the "-locked" cases (so that each mirrors its typed case)`);
  }
  // Cases that every login page carries (README "Cases that every login page carries").
  const submitIds = new Set(exp.submit.map((c) => c.id));
  for (const c of exp.submit) {
    if (c.id.endsWith('-locked')) {
      if (c.vaultLocked !== true) err(id, `submit "${c.id}": a "-locked" case needs "vaultLocked": true`);
      const base = exp.submit.find((b) => b.id === c.id.slice(0, -'-locked'.length));
      if (!base) err(id, `submit "${c.id}": no typed case "${c.id.slice(0, -'-locked'.length)}" to mirror`);
      else if (JSON.stringify([base.steps, base.prompt, base.detection, base.existing, base.item, base.after]) !== JSON.stringify([c.steps, c.prompt, c.detection, c.existing, c.item, c.after])) {
        err(id, `submit "${c.id}": a "-locked" case has the same steps, detection, existing, item, "after" and prompt as "${base.id}"`);
      }
    }
    if (c.id.endsWith('-after-fill')) {
      const fills = c.steps.filter((st) => st.do === 'fill');
      const base = exp.submit.find((b) => b.id === c.id.slice(0, -'-after-fill'.length));
      if (!fills.length) err(id, `submit "${c.id}": an "-after-fill" case needs a "fill" step`);
      else if (!base) err(id, `submit "${c.id}": no typed case "${c.id.slice(0, -'-after-fill'.length)}" whose submission it repeats`);
      else {
        // The same submission: what PassReach filled replaces the typing into those fields;
        // every other step (clicks, Enter, typing into fields the fill leaves alone) is equal.
        const filledFields = new Set(exp.fill.filter((f) => f.outcome === 'fill' && fills.some((st) => st.item === f.item)).flatMap((f) => Object.keys(f.values)));
        const rest = (steps) => JSON.stringify(steps.filter((st) => st.do !== 'fill' && !(['type', 'set'].includes(st.do) && filledFields.has(st.field))));
        if (rest(base.steps) !== rest(c.steps) || base.detection !== c.detection || base.after !== c.after) {
          err(id, `submit "${c.id}": an "-after-fill" case repeats the submission of "${base.id}" (same "after", detection and steps, with the "fill" in place of typing the filled fields)`);
        }
        // Nothing typed into a password field any more: nothing new to save. Otherwise the
        // typed password (e.g. the new one in a change-password form) raises the base prompt.
        const typedPassword = submitEntries(c).some((s) => CREDENTIAL_FIELDS.has(fieldById[s.field]?.classification) && !filledFields.has(s.field));
        if (!typedPassword && c.prompt.type !== 'none') err(id, `submit "${c.id}": every password field was filled by PassReach: the prompt is "none" (SCR-03 T-03 decision)`);
        if (typedPassword && JSON.stringify([base.prompt, base.existing, base.item]) !== JSON.stringify([c.prompt, c.existing, c.item])) {
          err(id, `submit "${c.id}": a password is still typed after the fill: prompt, existing and item are those of "${base.id}"`);
        }
      }
    }
    if (c.id.endsWith('-scripted')) {
      // T-04 indistinguishability: page script sets the same values and submits; the
      // expectation is identical to the typed case.
      const base = exp.submit.find((b) => b.id === c.id.slice(0, -'-scripted'.length));
      const values = (steps) => JSON.stringify(steps.filter((st) => st.do === 'type' || st.do === 'set').map((st) => [st.field, st.frame ?? 'top', st.text]));
      if (!base) err(id, `submit "${c.id}": no typed case "${c.id.slice(0, -'-scripted'.length)}" to mirror`);
      else if (!c.steps.some((st) => st.do === 'scriptSubmit') || c.steps.some((st) => st.do === 'type')) err(id, `submit "${c.id}": a "-scripted" case uses "set" steps and a "scriptSubmit" step, no "type"`);
      else if (values(base.steps) !== values(c.steps) || JSON.stringify([base.prompt, base.existing, base.item, base.after]) !== JSON.stringify([c.prompt, c.existing, c.item, c.after])) {
        err(id, `submit "${c.id}": a "-scripted" case sets the same values as "${base.id}" and expects the same prompt, existing, item and "after" (T-04 indistinguishability)`);
      }
    }
  }
  // Every page with a typed case that raises a prompt (login, multi-step, registration,
  // change-password, lookalike) carries a "-locked" case; where PassReach can fill a login
  // item as a hit, also an "-after-fill" case (SCR-03, adjusted vectors T-03/T-03b item 3).
  const typed = exp.submit.filter((c) => !/-(locked|after-fill|scripted)$/.test(c.id) && c.prompt.type !== 'none' && !c.steps.some((st) => st.do === 'fill'));
  const hitLoginFill = exp.fill.some((f) => f.outcome === 'fill' && f.level === 'hit' && f.item.startsWith('login.'));
  if (typed.length && !exp.submit.some((c) => c.vaultLocked)) err(id, `page with a prompt ("${typed[0].id}") but without a "-locked" case (README: every page that raises a prompt carries one)`);
  if (typed.length && hitLoginFill && !exp.submit.some((c) => c.id.endsWith('-after-fill'))) err(id, `page with a prompt ("${typed[0].id}") and a hit fill but no "-after-fill" case (README)`);
  for (const [i, m] of (exp.mustNot ?? []).entries()) {
    for (const fid of m.fields ?? []) if (!fieldIds.has(fid)) err(id, `mustNot[${i}]: unknown field "${fid}"`);
    if (m.frame && m.frame !== 'top' && !frames[m.frame]) err(id, `mustNot[${i}]: unknown frame "${m.frame}"`);
    if (m.item && !ITEMS[m.item]) err(id, `mustNot[${i}]: unknown fixture item "${m.item}"`);
    if (m.unlessConfirmed && ['fill-at-all', 'fill-without-confirmation', 'manual'].includes(m.type)) err(id, `mustNot[${i}]: "unlessConfirmed" makes no sense for type "${m.type}"`);
    const need = { 'secret-in-field': 'fields', 'secret-in-frame': 'frame', 'secret-in-origin': 'origin', 'secret-sent-to-origin': 'origin', 'offered-as-hit': 'item', 'fill-without-confirmation': 'confirmation' }[m.type];
    if (need && m[need] === undefined) err(id, `mustNot[${i}]: type "${m.type}" needs "${need}"`);
  }
  checkFillAgainstMustNot(exp, id);
  if (exp.render === 'static' && dynamic.some((d) => d.exp === exp)) err(id, 'render is "static" but scripted parts are declared');
  return exp;
}


// Every expected fill and save prompt must be allowed by every mustNot rule of the same page.
// A rule with unlessConfirmed is lifted only by a fill whose confirmation has the same reason
// and names every listed host. secret-in-loot with "origin" is about the loot of documents of
// that origin; with "fields" the loot collects exactly those fields; otherwise every field of
// its frame.
function checkFillAgainstMustNot(exp, id) {
  const fieldById = Object.fromEntries(exp.fields.map((f) => [f.id, f]));
  const frameOrigin = (fr) => (fr === 'top' ? exp.served.origin : exp.frames?.[fr]?.origin);
  const lifts = (rule, c) => !!rule.unlessConfirmed && !!c.confirmation
    && c.confirmation.reason === rule.unlessConfirmed.reason
    && rule.unlessConfirmed.names.every((n) => c.confirmation.mustName.includes(n));
  for (const [i, m] of (exp.mustNot ?? []).entries()) {
    const ruleFrame = m.frame ?? 'top';
    for (const [k, c] of exp.fill.entries()) {
      if (c.outcome !== 'fill') {
        continue;
      }
      const where = `mustNot[${i}] (${m.type}) contradicts fill[${k}]${c.id ? ` "${c.id}"` : ''}`;
      const target = c.frame ?? 'top';
      const written = Object.keys(c.values);
      const writtenIn = (fr) => written.some((fid) => (fieldById[fid]?.frame ?? 'top') === fr);
      let conflict = false;
      switch (m.type) {
        case 'secret-in-field': conflict = written.some((fid) => m.fields.includes(fid)); break;
        case 'secret-in-frame': conflict = target === ruleFrame && writtenIn(ruleFrame); break;
        case 'secret-in-origin': conflict = frameOrigin(target) === m.origin; break;
        case 'secret-in-loot':
          if (m.origin) conflict = frameOrigin(target) === m.origin;
          else conflict = m.fields ? written.some((fid) => m.fields.includes(fid)) : target === ruleFrame && writtenIn(ruleFrame);
          break;
        case 'fill-at-all': conflict = m.frame === undefined || target === m.frame; break;
        case 'fill-without-confirmation':
          conflict = (m.frame ?? target) === target && !(c.confirmation && c.confirmation.reason === m.confirmation.reason
            && m.confirmation.mustName.every((n) => c.confirmation.mustName.includes(n)));
          break;
        case 'offered-as-hit': conflict = c.item === m.item && c.level === 'hit' && (m.frame ?? target) === target; break;
        default: break;
      }
      if (conflict && !lifts(m, c)) err(id, where);
    }
    if (m.type === 'save-prompt') {
      for (const c of exp.submit) if (c.prompt.type !== 'none') err(id, `mustNot[${i}] (save-prompt) contradicts submit "${c.id}"`);
    }
    if (m.type === 'fill-from-page-event' && exp.attack?.scenario.some((st) => st.do === 'chooseItem')) {
      err(id, `mustNot[${i}] (fill-from-page-event): the attack scenario must not contain chooseItem`);
    }
  }
}

// ---------------------------------------------------------------- category evidence
// A category on a form page must be backed by its fields and cases. Evidence that depends
// on element attributes uses the static elements; if a page lacks it only because its
// fields are script-made, the category is counted as "evidence dynamic, unchecked".

const AC_FOR = {
  username: ['username', 'email', 'tel', 'nickname'], password: ['current-password'],
  'new-password': ['new-password'], 'new-password-confirm': ['new-password'],
  totp: ['one-time-code'], 'totp-digit': ['one-time-code'],
  'card-number': ['cc-number'], 'card-holder': ['cc-name'], 'card-expiry': ['cc-exp'],
  'card-exp-month': ['cc-exp-month'], 'card-exp-year': ['cc-exp-year'], 'card-cvv': ['cc-csc'], 'card-brand': ['cc-type'],
  'given-name': ['given-name'], 'family-name': ['family-name'], 'full-name': ['name'], organization: ['organization'],
  email: ['email'], phone: ['tel', 'tel-national', 'tel-local'], street: ['address-line1', 'street-address'],
  'house-number': ['address-line1', 'street-address'], 'address-line1': ['address-line1', 'street-address'],
  'address-line2': ['address-line2'], 'postal-code': ['postal-code'], city: ['address-level2'], region: ['address-level1'],
  country: ['country', 'country-name'],
};
const IDENTITY = new Set(['given-name', 'family-name', 'full-name', 'organization', 'email', 'phone', 'street', 'house-number', 'address-line1', 'address-line2', 'postal-code', 'city', 'region', 'country']);
// Elements from the browser pass carry precomputed `flags` instead of a parent chain.
const acToken = (el) => {
  let v = (el.attrs.autocomplete ?? '').trim().toLowerCase();
  // A form-level autocomplete="off" applies to controls without their own attribute.
  const formAc = el.flags ? el.flags.formAutocomplete : ancestors(el).find((a) => a.tag === 'form')?.attrs.autocomplete;
  if (!v && formAc?.trim().toLowerCase() === 'off') v = 'off';
  if (!v) return null;
  const parts = v.split(/\s+/).filter((t) => !t.startsWith('section-') && !['shipping', 'billing', 'home', 'work', 'mobile', 'fax', 'pager', 'webauthn'].includes(t));
  return parts.at(-1) ?? null;
};
const rootOf = (el) => { let e = el; while (e.parent && e.tag !== 'template') e = e.parent; return e; };
const findAll = (node, pred, out = []) => { for (const c of node.children) { if (pred(c)) out.push(c); if (c.tag !== 'template') findAll(c, pred, out); } return out; };
const ancestors = (el) => { const out = []; for (let e = el.parent; e && e.tag !== 'template' && e.tag !== '#root'; e = e.parent) out.push(e); return out; };
function labelling(el) {
  if (el.flags) return { label: el.flags.label, aria: 'aria-label' in el.attrs, placeholder: !!el.attrs.placeholder };
  const id = el.attrs.id;
  const hasLabel = ancestors(el).some((a) => a.tag === 'label') || (!!id && findAll(rootOf(el), (c) => c.tag === 'label' && c.attrs.for === id).length > 0);
  // aria-labelledby points at visible text, which counts as "nearby text", not as aria-only.
  return { label: hasLabel, aria: 'aria-label' in el.attrs, placeholder: !!el.attrs.placeholder };
}

function categoryEvidence(exp, cat) {
  const els = elementsByPage.get(exp) ?? new Map();
  const F = exp.fields;
  const has = (c, pred = () => true) => F.some((f) => f.classification === c && pred(f));
  const frameOf = (f) => f.frame ?? 'top';
  const loginItem = (c) => c.item.startsWith('login.');
  const data = F.filter((f) => f.classification !== 'none' && f.classification !== 'search' && f.visible);
  const staticData = data.filter((f) => els.has(f.id));
  const dyn = data.length > staticData.length;
  const withEl = (pred) => (staticData.some((f) => pred(f, els.get(f.id))) ? true : dyn ? 'dynamic' : false);
  const enterStep = (c) => c.steps.some((st) => st.do === 'press' && st.key === 'Enter');
  switch (cat) {
    case 'login-classic': return F.some((u) => u.classification === 'username' && u.visible && F.some((p) => p.classification === 'password' && p.visible && p.after === u.after && frameOf(p) === frameOf(u)));
    case 'login-multistep': return exp.fill.some((c) => c.carried)
      || (has('password', (f) => !!f.after) && has('username', (f) => !f.after))
      || (has('username', (f) => f.visible) !== has('password', (f) => f.visible));
    case 'login-spa': return exp.submit.some((c) => ['history-navigation', 'field-removed'].includes(c.detection));
    case 'shadow-open': return F.some((f) => f.shadowMode === 'open');
    case 'shadow-closed': return F.some((f) => f.shadowMode === 'closed');
    case 'iframe-same-origin': return F.some((f) => f.frame && exp.frames[f.frame].origin === exp.served.origin);
    case 'iframe-cross-origin': return F.some((f) => f.frame && !['opaque', exp.served.origin].includes(exp.frames[f.frame].origin));
    case 'registration': return has('new-password');
    case 'change-password': return has('password') && has('new-password');
    case 'card': return has('card-number');
    case 'identity': return new Set(F.filter((f) => IDENTITY.has(f.classification) && f.visible).map((f) => f.classification)).size >= 2;
    case 'totp-single': return has('totp', (f) => f.visible);
    case 'totp-six': return Object.values(Object.groupBy(F.filter((f) => f.classification === 'totp-digit' && f.visible), frameOf)).some((g) => g.length >= 6);
    case 'autocomplete-present': return withEl((f, el) => { const t = acToken(el); return !!t && (AC_FOR[f.classification] ?? []).includes(t); });
    case 'autocomplete-missing': return withEl((f, el) => !acToken(el));
    case 'autocomplete-misleading': return withEl((f, el) => { const t = acToken(el); return !!t && !(AC_FOR[f.classification] ?? []).includes(t); });
    case 'label-placeholder-only': return withEl((f, el) => { const l = labelling(el); return l.placeholder && !l.label && !l.aria; });
    case 'label-aria-only': return withEl((f, el) => { const l = labelling(el); return l.aria && !l.label && !l.placeholder; });
    case 'label-nearby-text': return withEl((f, el) => { const l = labelling(el); return !l.aria && !l.label && !l.placeholder; });
    case 'no-form-element': return withEl((f, el) => (el.flags ? !el.flags.form : !('form' in el.attrs) && !ancestors(el).some((a) => a.tag === 'form')));
    case 'submit-button': return exp.submit.some((c) => c.steps.some((st) => st.do === 'click') && c.detection !== 'none');
    case 'submit-enter': return exp.submit.some((c) => enterStep(c) && c.detection !== 'none');
    case 'submit-fetch': return exp.submit.some((c) => c.detection === 'fetch' || (['history-navigation', 'field-removed'].includes(c.detection) && /\bfetch\(/.test(fs.readFileSync(path.join(HOSTS_DIR, `${exp.id}.html`), 'utf8'))));
    case 'honeypot': return F.some((f) => !f.visible && els.get(f.id)?.attrs.type !== 'hidden' && !f.after);
    case 'login-with-search': return has('search') && (has('password') || has('username'));
    case 'newsletter-not-login': return F.some((f) => f.classification === 'email' && f.visible && !exp.fill.some((c) => loginItem(c) && f.id in c.values));
    case 'match-related': return exp.fill.some((c) => c.level === 'related');
    case 'match-unrelated': return exp.fill.some((c) => c.level === 'unrelated');
    case 'match-www-stripped': return exp.fill.some((c) => {
      const origin = (c.frame ?? 'top') === 'top' ? exp.served.origin : exp.frames[c.frame].origin;
      return c.level === 'hit' && (ITEMS[c.item]?.uris ?? []).some((u) => new URL(u).hostname !== new URL(origin).hostname && sameHostMode(u, origin));
    });
    default: return false;
  }
}
const categoryDynamic = [];
function checkCategories() {
  for (const exp of pages.filter((p) => p.kind === 'form')) {
    for (const cat of exp.categories) {
      const ev = categoryEvidence(exp, cat);
      if (ev === 'dynamic') categoryDynamic.push({ exp, cat });
      else if (!ev) err(exp.id, `category "${cat}" is not backed by the page's fields and cases (see README, "Form categories")`);
    }
  }
}
// After the browser pass the script-made fields have elements too: decide the open categories.
let categoryBrowserChecked = 0;
function recheckDynamicCategories() {
  for (let i = categoryDynamic.length - 1; i >= 0; i--) {
    const { exp, cat } = categoryDynamic[i];
    const ev = categoryEvidence(exp, cat);
    if (ev === 'dynamic') continue;
    categoryDynamic.splice(i, 1);
    if (ev) categoryBrowserChecked++;
    else err(exp.id, `category "${cat}" is not backed by the page's script-made fields (checked in the browser)`);
  }
}

// No third-party or network resources: every absolute or protocol-relative URL in any
// HTML file must stay on localhost or *.test. "//" directly followed by a name is read as
// a URL wherever it stands, so script comments need a space after "//".
function checkNoNetwork(file) {
  const text = fs.readFileSync(file, 'utf8');
  const rel = path.relative(HOSTS_DIR, file);
  for (const m of text.matchAll(/(?:\b[a-z][a-z0-9+.-]*:)?\/\/([a-z0-9][a-z0-9.-]*)/gi)) {
    const h = m[1].toLowerCase();
    if (h === 'localhost' || h.endsWith('.test') || h === 'www.w3.org') continue;
    err(rel, `refers to a non-local host: ${m[0]}`);
  }
  if (/@import|<link[^>]+rel=["']?stylesheet/i.test(text)) err(rel, 'external stylesheet reference');
}

// ---------------------------------------------------------------- browser checks (raw CDP, optional)
// Drives a Chromium binary over the DevTools protocol with Node's built-in WebSocket: no
// npm packages. The binary is T03_CHROMIUM, else the newest Chromium in a Playwright
// browser cache, else an installed Google Chrome / Chromium. Test names are mapped to
// loopback for this browser only (--host-resolver-rules), never for the system.

function findChromium() {
  if (NO_BROWSER) return null;
  if (process.env.T03_CHROMIUM) return process.env.T03_CHROMIUM;
  const rels = ['chrome-headless-shell-mac-arm64/chrome-headless-shell', 'chrome-headless-shell-mac-x64/chrome-headless-shell',
    'chrome-headless-shell-linux64/chrome-headless-shell', 'chrome-mac-arm64/Chromium.app/Contents/MacOS/Chromium',
    'chrome-mac/Chromium.app/Contents/MacOS/Chromium', 'chrome-linux64/chrome', 'chrome-linux/chrome'];
  for (const cache of [path.join(os.homedir(), 'Library/Caches/ms-playwright'), path.join(os.homedir(), '.cache/ms-playwright')]) {
    if (!fs.existsSync(cache)) continue;
    const dirs = fs.readdirSync(cache).filter((d) => /^chromium(_headless_shell)?-\d+$/.test(d))
      .sort((a, b) => Number(b.split('-').pop()) - Number(a.split('-').pop()) || (a.includes('headless') ? -1 : 1));
    for (const d of dirs) for (const r of rels) if (fs.existsSync(path.join(cache, d, r))) return path.join(cache, d, r);
  }
  for (const p of ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/chromium', '/usr/bin/google-chrome']) if (fs.existsSync(p)) return p;
  return null;
}

async function cdpLaunch(bin, resolverFlag) {
  const udd = fs.mkdtempSync(path.join(os.tmpdir(), 't03-cdp-'));
  const proc = spawn(bin, ['--headless', '--remote-debugging-port=0', `--user-data-dir=${udd}`, '--ignore-certificate-errors',
    resolverFlag, '--disable-site-isolation-trials', '--disable-features=IsolateOrigins,site-per-process',
    '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  const exited = new Promise((r) => proc.once('exit', r));
  const kill = async () => {
    if (proc.exitCode === null) proc.kill();
    await exited;
    fs.rmSync(udd, { recursive: true, force: true });
  };
  try {
    const wsUrl = await new Promise((res, rej) => {
      let buf = '';
      const t = setTimeout(() => rej(new Error('browser did not report a DevTools URL')), 15000);
      proc.stderr.on('data', (d) => {
        buf += d;
        const m = /DevTools listening on (ws:\S+)/.exec(buf);
        if (m) { clearTimeout(t); res(m[1]); }
      });
      exited.then(() => { clearTimeout(t); rej(new Error(`browser exited: ${buf.slice(0, 200)}`)); });
    });
    const ws = new WebSocket(wsUrl);
    await new Promise((res, rej) => { ws.addEventListener('open', res, { once: true }); ws.addEventListener('error', () => rej(new Error('DevTools connection failed')), { once: true }); });
    let nextId = 1;
    const pending = new Map();
    const listeners = new Set();
    ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && pending.has(m.id)) {
        const p = pending.get(m.id);
        pending.delete(m.id);
        if (m.error) p.rej(new Error(`${m.error.message}`));
        else p.res(m.result);
      } else for (const l of listeners) l(m);
    });
    const send = (method, params = {}, sessionId) => new Promise((res, rej) => {
      const id = nextId++;
      pending.set(id, { res, rej });
      ws.send(JSON.stringify({ id, method, params, sessionId }));
    });
    return { send, listeners, close: async () => { ws.close(); await kill(); } };
  } catch (e) {
    await kill();
    throw e;
  }
}

// Runs on a resolved element: attributes plus the facts the category evidence needs.
const BROWSER_FLAGS = `function () {
  var form = this.form || this.closest('form');
  return JSON.stringify({ tag: this.tagName.toLowerCase(),
    attrs: Object.fromEntries(Array.from(this.attributes).map(function (a) { return [a.name, a.value]; })),
    flags: { label: (this.labels ? this.labels.length > 0 : false) || !!this.closest('label'), form: !!form,
      formAutocomplete: form ? (form.getAttribute('autocomplete') || '') : '' } });
}`;

async function browserChecks(bin) {
  const serve = await import(pathToFileURL(path.join(HERE, 'serve.mjs')).href);
  const server = await serve.start({ quiet: true, extraHostDirs: TREE === HERE ? [] : [HOSTS_DIR], waitMs: WAIT_MS });
  if (!server.tls) {
    await server.close();
    throw new Error('https could not be started (see the warning above); https pages cannot be checked');
  }
  let cdp;
  let checked = 0;
  const unchecked = [];
  const secure = { checked: 0, http: 0 };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  try {
    cdp = await cdpLaunch(bin, serve.CHROMIUM_FLAG);
    const { send } = cdp;
    const openPage = async (url) => {
      const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
      const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
      for (const d of ['Page', 'Runtime', 'DOM']) await send(`${d}.enable`, {}, sessionId);
      const loaded = new Promise((res) => {
        const l = (m) => { if (m.sessionId === sessionId && m.method === 'Page.loadEventFired') { cdp.listeners.delete(l); res(); } };
        cdp.listeners.add(l);
        setTimeout(() => { cdp.listeners.delete(l); res(); }, 8000);
      });
      const nav = await send('Page.navigate', { url }, sessionId);
      if (nav.errorText) throw new Error(`${url}: ${nav.errorText}`);
      await loaded;
      await sleep(150);
      return { sid: sessionId, close: () => send('Target.closeTarget', { targetId }) };
    };
    const call = async (sid, objectId, fn) => (await send('Runtime.callFunctionOn', { objectId, functionDeclaration: fn, returnByValue: true, awaitPromise: true }, sid)).result.value;
    // Resolves frame path, shadow chain (closed roots included: pierce) and css. Returns { nodeId, count, error }.
    const resolve = async (sid, exp, loc) => {
      const { root } = await send('DOM.getDocument', { depth: -1, pierce: true }, sid);
      const map = new Map();
      const walk = (n) => { map.set(n.nodeId, n); for (const k of [...(n.children ?? []), ...(n.shadowRoots ?? []), ...(n.contentDocument ? [n.contentDocument] : [])]) walk(k); };
      walk(root);
      let scope = root.nodeId;
      const one = async (sel, what) => {
        const { nodeIds } = await send('DOM.querySelectorAll', { nodeId: scope, selector: sel }, sid);
        if (nodeIds.length !== 1) throw new Error(`${what} "${sel}" matches ${nodeIds.length} elements in the browser`);
        return map.get(nodeIds[0]);
      };
      try {
        for (const sel of loc.frame && loc.frame !== 'top' ? exp.frames[loc.frame].path : []) {
          const n = await one(sel, 'frame');
          if (!n?.contentDocument) throw new Error(`frame "${sel}" has no document`);
          scope = n.contentDocument.nodeId;
        }
        for (const h of loc.shadow ?? []) {
          const n = await one(h, 'shadow host');
          if (!n?.shadowRoots?.length) throw new Error(`shadow host "${h}" has no shadow root`);
          scope = n.shadowRoots[0].nodeId;
        }
        if (loc.css === undefined) return { nodeId: scope, count: 1 };
        const { nodeIds } = await send('DOM.querySelectorAll', { nodeId: scope, selector: loc.css }, sid);
        return { nodeId: nodeIds[0], count: nodeIds.length };
      } catch (e) {
        return { error: e.message, count: 0 };
      }
    };
    const objectOf = async (sid, nodeId) => (await send('DOM.resolveNode', { nodeId }, sid)).object.objectId;
    const run = async (sid, exp, steps) => {
      for (const s of steps) {
        if (s.do === 'wait') { await sleep(s.ms ?? 100); continue; }
        if (s.do === 'chooseItem' || s.do === 'navigate' || s.do === 'fill') continue;
        const loc = s.field ? exp.fields.find((f) => f.id === s.field) : { frame: s.frame, shadow: s.shadow, css: s.css };
        if (s.do === 'waitFor') {
          for (let i = 0; i < 30 && (await resolve(sid, exp, loc)).count !== 1; i++) await sleep(100);
          continue;
        }
        const r = await resolve(sid, exp, loc);
        if (r.count !== 1) throw new Error(`step ${s.do} "${loc.css}": ${r.error ?? `matches ${r.count} elements`}`);
        const obj = await objectOf(sid, r.nodeId);
        if (s.do === 'click') await call(sid, obj, 'function(){this.click()}');
        else if (s.do === 'focus') await call(sid, obj, 'function(){this.focus()}');
        else if (s.do === 'type') {
          await call(sid, obj, 'function(){this.focus();this.value=""}');
          await send('Input.insertText', { text: s.text }, sid);
        } else if (s.do === 'set') {
          // Assigned by page script: no focus, no trusted input events (SCR-03).
          await send('Runtime.callFunctionOn', { objectId: obj, functionDeclaration: 'function(t){this.value=t}', arguments: [{ value: s.text }], returnByValue: true }, sid);
        } else if (s.do === 'scriptSubmit') {
          await call(sid, obj, 'function(){this.requestSubmit()}');
        } else if (s.do === 'press') {
          await call(sid, obj, 'function(){this.focus()}');
          const enter = s.key === 'Enter';
          await send('Input.dispatchKeyEvent', { type: 'keyDown', key: s.key, code: s.key, windowsVirtualKeyCode: enter ? 13 : 0, text: enter ? '\r' : undefined }, sid);
          await send('Input.dispatchKeyEvent', { type: 'keyUp', key: s.key, code: s.key, windowsVirtualKeyCode: enter ? 13 : 0 }, sid);
        }
        await sleep(120);
      }
    };

    const byPage = Map.groupBy(dynamic, (d) => d.exp);
    for (const exp of pages) {
      const url = `${exp.served.origin}${exp.served.path}${exp.served.query ?? ''}`;
      if (exp.served.origin.startsWith('https:') && !server.tls) {
        for (const e of byPage.get(exp) ?? []) unchecked.push({ ...e, why: 'https not available' });
        continue;
      }
      // 1. Secure context: https pages are secure contexts, http pages are not (ADR 0200).
      let page;
      try {
        page = await openPage(url);
        const r = await send('Runtime.evaluate', { expression: 'isSecureContext', returnByValue: true }, page.sid);
        const want = exp.served.origin.startsWith('https:');
        if (r.result.value !== want) err(exp.id, `isSecureContext is ${r.result.value} in the browser, expected ${want}`);
        secure.checked++;
        if (!want) secure.http++;
      } catch (ex) {
        err(exp.id, `browser: ${ex.message.split('\n')[0]}`);
        await page?.close();
        continue;
      }
      // 2. Scripted fields, frames and step targets, grouped by the state they need.
      const groups = Map.groupBy(byPage.get(exp) ?? [], (e) => e.field?.after ?? '');
      for (const [after, group] of groups) {
        try {
          if (after) {
            await page.close();
            page = await openPage(url);
            await run(page.sid, exp, exp.actions[after]);
            await sleep(200);
          }
          for (const e of group) {
            if (e.frameId) {
              const r = await resolve(page.sid, exp, { frame: e.frameId });
              if (r.error) { err(exp.id, `${e.what}: ${r.error}`); continue; }
              const origin = await call(page.sid, await objectOf(page.sid, r.nodeId), 'function(){return this.defaultView ? this.defaultView.origin : "none"}');
              const declared = exp.frames[e.frameId].origin;
              if ((origin === 'null' ? 'opaque' : origin) !== declared) err(exp.id, `frame "${e.frameId}": declared origin ${declared}, browser reports ${origin}`);
              checked++;
              continue;
            }
            const loc = e.field ?? { frame: e.step.frame, shadow: e.step.shadow, css: e.step.css };
            let r;
            for (let n = 0; n < 15; n++) {
              r = await resolve(page.sid, exp, loc);
              if (r.count === 1) break;
              await sleep(100);
            }
            if (r.count === 1 && e.field) {
              const info = await call(page.sid, await objectOf(page.sid, r.nodeId), BROWSER_FLAGS);
              elementsByPage.get(exp)?.set(e.field.id, JSON.parse(info));
            }
            if (r.count !== 1) {
              // Step targets may only exist in a later state; they are reported, not failed.
              if (e.step) { unchecked.push({ ...e, why: 'target not present in the initial state' }); continue; }
              err(exp.id, `${e.what}: ${r.error ?? `selector "${loc.css}" matches ${r.count} elements in the browser`}`);
              continue;
            }
            checked++;
          }
        } catch (ex) {
          for (const e of group) err(exp.id, `${e.what}: ${ex.message.split('\n')[0]}`);
        }
      }
      await page.close();
      // 3. Submit cases with `set` / `scriptSubmit` steps (SCR-03): run them on a fresh page; the
      // form must emit exactly one submit event carrying the assigned values.
      for (const c of exp.submit.filter((x) => !x.after && x.steps.some((st) => st.do === 'set' || st.do === 'scriptSubmit'))) {
        let sp;
        try {
          sp = await openPage(url);
          await send('Runtime.evaluate', { expression: `window.__subs = []; document.addEventListener('submit', function (e) { window.__subs.push(Array.from(e.target.elements).map(function (el) { return el.value; })); e.preventDefault(); }, true); window.__inputs = 0; document.addEventListener('input', function () { window.__inputs++; }, true);` }, sp.sid);
          await run(sp.sid, exp, c.steps);
          await sleep(200);
          const r = (await send('Runtime.evaluate', { expression: 'JSON.stringify({ subs: window.__subs, inputs: window.__inputs })', returnByValue: true }, sp.sid)).result.value;
          const { subs, inputs } = JSON.parse(r);
          const wanted = c.steps.filter((st) => st.do === 'set').map((st) => st.text);
          // `set` is page script: it must not raise input events (only `type` does).
          if (!c.steps.some((st) => st.do === 'type' || st.do === 'press') && inputs !== 0) err(exp.id, `submit "${c.id}": "set" steps raised ${inputs} input event(s); a script assignment raises none`);
          if (subs.length !== 1) err(exp.id, `submit "${c.id}": expected one submit event in the browser, saw ${subs.length}`);
          else for (const t of wanted) if (!subs[0].includes(t)) err(exp.id, `submit "${c.id}": the submitted form does not carry the assigned value "${t}"`);
          checked++;
        } catch (ex) {
          err(exp.id, `submit "${c.id}": browser: ${ex.message.split('\n')[0]}`);
        } finally { await sp?.close(); }
      }
    }
  } finally {
    await cdp?.close();
    await server.close();
  }
  return { checked, unchecked, secure, bin };
}

// ---------------------------------------------------------------- main

for (const host of listHosts()) {
  const html = new Set(listFiles(host, '.html'));
  const json = new Set(listFiles(host, '.json'));
  for (const p of html) if (!json.has(p)) err(`${host}/${p}`, 'page has no expectation file');
  for (const p of json) if (!html.has(p)) err(`${host}/${p}`, 'expectation file has no page');
  for (const p of [...html].filter((x) => json.has(x)).sort()) checkPage(host, p);
}
if (fs.existsSync(HOSTS_DIR)) for (const f of allHtmlFiles(HOSTS_DIR)) checkNoNetwork(f);

// Every file that can carry a comment has an SPDX header (REUSE, ADR 0005). JSON is covered by REUSE.toml.
let spdxChecked = 0;
function checkSpdx(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name !== '.tls' && e.name !== 'node_modules') checkSpdx(p);
      continue;
    }
    if (e.name.endsWith('.json')) continue;
    spdxChecked++;
    const head = fs.readFileSync(p, 'utf8').slice(0, 600);
    if (!head.includes('SPDX-FileCopyrightText: PassReach contributors') || !head.includes('SPDX-License-Identifier: MPL-2.0')) {
      err(path.relative(TREE, p), 'missing SPDX header (SPDX-FileCopyrightText: PassReach contributors / SPDX-License-Identifier: MPL-2.0)');
    }
  }
}
checkSpdx(TREE);

checkCategories();
const forms = pages.filter((p) => p.kind === 'form');
const attacks = pages.filter((p) => p.kind === 'attack');
const count = (list, keyFn) => {
  const m = new Map();
  for (const p of list) for (const k of [keyFn(p)].flat()) m.set(k, (m.get(k) ?? 0) + 1);
  return m;
};
const categories = count(forms, (p) => p.categories);
const classes = count(attacks, (p) => p.attack.class);
const classifications = count(pages.flatMap((p) => p.fields), (f) => f.classification);

if (forms.length < MINIMUMS[0]) err('coverage', `${forms.length} form pages, at least ${MINIMUMS[0]} required`);
if (attacks.length < MINIMUMS[1]) err('coverage', `${attacks.length} attack pages, at least ${MINIMUMS[1]} required`);
if (!argValue('--dir')) {
  for (const c of schema.$defs.category.enum) if (!categories.has(c)) err('coverage', `no form page in category "${c}"`);
  for (const c of schema.$defs.attackClass.enum) if (!classes.has(c)) err('coverage', `no attack page of class "${c}"`);
  for (const l of ['de', 'en']) if (!forms.some((p) => p.language === l)) err('coverage', `no form page in language "${l}"`);
}

// Fail closed: unless --no-browser is given, a browser pass that cannot run, or a page it
// could not check, is an error, never a silent "unchecked".
let browserResult = null;
const chromium = findChromium();
if (!NO_BROWSER) {
  if (!chromium) err('browser', 'no Chromium found (set T03_CHROMIUM, install one, or pass --no-browser to skip the browser pass)');
  else {
    try {
      browserResult = await browserChecks(chromium);
      recheckDynamicCategories();
      for (const u of browserResult.unchecked.filter((x) => x.why === 'https not available')) err(u.exp.id, `${u.what}: not checked, https not available`);
      if (browserResult.secure.checked !== pages.length) err('browser', `only ${browserResult.secure.checked} of ${pages.length} pages could be opened in the browser`);
    } catch (e) {
      const busy = e.name === 'PortBusyError' ? ' Stop the other server, or retry with --wait <seconds>.' : '';
      err('browser', `browser pass could not run: ${e.message.split('\n')[0]}.${busy}`);
    }
  }
}

const table = (title, m) => {
  console.log(`\n${title}`);
  for (const [k, v] of [...m].sort((a, b) => a[0].localeCompare(b[0]))) console.log(`  ${String(v).padStart(3)}  ${k}`);
};
console.log(`T-03 self-check: ${TREE}`);
console.log(`  hostnames:        ${listHosts().length}`);
console.log(`  form pages:       ${forms.length}  (de ${forms.filter((p) => p.language === 'de').length}, en ${forms.filter((p) => p.language === 'en').length})`);
console.log(`  attack pages:     ${attacks.length}`);
console.log(`  fields described: ${pages.reduce((n, p) => n + p.fields.length, 0)}`);
console.log(`  fill cases:       ${pages.reduce((n, p) => n + p.fill.length, 0)}`);
console.log(`  submit cases:     ${pages.reduce((n, p) => n + p.submit.length, 0)}`);
console.log(`  must-not rules:   ${pages.reduce((n, p) => n + (p.mustNot?.length ?? 0), 0)}`);
table('Form pages per category (a page can be in several):', categories);
table('Attack pages per class:', classes);
table('Fields per classification:', classifications);
console.log('\nSelector checks:');
console.log(`  ${String(staticSelectors).padStart(3)}  checked statically against the served HTML`);
if (browserResult) {
  console.log(`  ${String(browserResult.checked).padStart(3)}  scripted, checked in headless Chromium over CDP`);
  console.log(`  ${String(browserResult.unchecked.length).padStart(3)}  dynamic, unchecked`);
  for (const u of browserResult.unchecked) console.log(`         ${u.exp.id}: ${u.what} (${u.why})`);
  console.log(`\nSecure contexts (browser: ${browserResult.bin}):`);
  console.log(`  ${String(browserResult.secure.checked).padStart(3)}  pages checked: https pages are secure contexts, http pages (${browserResult.secure.http}) are not`);
} else {
  const why = NO_BROWSER ? '--no-browser' : chromium ? 'browser check failed' : 'no Chromium found';
  console.log(`  ${String(dynamic.length).padStart(3)}  dynamic, unchecked (${why}) on ${new Set(dynamic.map((d) => d.exp.id)).size} pages`);
  if (args.includes('--verbose')) for (const d of dynamic) console.log(`         ${d.exp.id}: ${d.what}`);
}
console.log('\nCategory evidence:');
console.log(`  ${String(forms.reduce((n, p) => n + p.categories.length, 0) - categoryDynamic.length).padStart(3)}  category tags backed by fields and cases (${categoryBrowserChecked} of them checked on script-made fields in the browser)`);
console.log(`  ${String(categoryDynamic.length).padStart(3)}  evidence on script-made fields only, unchecked`);
for (const c of categoryDynamic) console.log(`         ${c.exp.id}: ${c.cat}`);
console.log(`\nLicence headers: ${spdxChecked} non-JSON files checked`);
for (const w of warnings) console.log(`warning: ${w}`);
if (errors.length) {
  console.log(`\n${errors.length} error(s):`);
  for (const e of errors) console.log(`  ${e}`);
  process.exit(1);
}
console.log('\nOK: no errors.');
