#!/usr/bin/env node
// T-03 self-check. Node >= 26, no dependencies.
//
//   node tests/sites/check.mjs               # static checks; scripted parts with Playwright if it can be imported
//   node tests/sites/check.mjs --no-browser  # never start a browser
//   node tests/sites/check.mjs --dir <path>  # check another tree with the same layout (e.g. tests/sites-heldback)
//
// Playwright is looked up as `playwright`, `playwright-core`, or the module path in
// T03_PLAYWRIGHT; T03_CHROMIUM may point to a browser binary to use instead of
// Playwright's download.
//
// Exit code 0 only if there is no error. Scripted fields that could not be
// checked are reported as "dynamic, unchecked" and counted, not failed.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const argValue = (name) => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);
const TREE = path.resolve(argValue('--dir') ?? HERE);
const HOSTS_DIR = path.join(TREE, 'hosts');
const NO_BROWSER = args.includes('--no-browser');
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
const pages = [];
const dynamic = [];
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

  if (exp.id !== id) err(id, `"id" is "${exp.id}", expected "${id}"`);
  if (exp.served.path !== `/${rel}.html`) err(id, `served.path is "${exp.served.path}", expected "/${rel}.html"`);
  const u = new URL(exp.served.origin);
  if (u.hostname !== host) err(id, `served.origin host "${u.hostname}" differs from directory "${host}"`);
  const okPort = (u.protocol === 'http:' && Number(u.port) === PORTS.http)
    || (u.protocol === 'https:' && [PORTS.https, PORTS.httpsAlt].includes(Number(u.port)));
  if (!okPort) err(id, `served.origin ${exp.served.origin} does not use a port of the documented scheme`);
  const htmlLang = selectAll(parsed.root, 'html')[0]?.attrs.lang;
  if (htmlLang && !htmlLang.startsWith(exp.language) && !exp.categories?.includes('autocomplete-misleading')) {
    warnings.push(`${id}: <html lang="${htmlLang}"> but expectation language "${exp.language}"`);
  }

  const frames = exp.frames ?? {};
  const fieldIds = new Set();
  const actions = exp.actions ?? {};
  const fieldById = Object.fromEntries(exp.fields.map((f) => [f.id, f]));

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
      if (!FORM_CONTROLS.has(r.el.tag) && !('contenteditable' in r.el.attrs)) err(id, `field "${f.id}": <${r.el.tag}> is not a form control`);
      if (r.mode && r.mode !== f.shadowMode) err(id, `field "${f.id}": shadowMode "${f.shadowMode}" but the root is "${r.mode}"`);
    }
  }

  const checkSteps = (steps, where) => {
    for (const s of steps) {
      if (s.field && !fieldIds.has(s.field)) err(id, `${where}: unknown field "${s.field}"`);
      if (s.frame && s.frame !== 'top' && !frames[s.frame]) err(id, `${where}: unknown frame "${s.frame}"`);
      if (s.item && !ITEMS[s.item]) err(id, `${where}: unknown fixture item "${s.item}"`);
      if (['click', 'focus', 'type', 'press'].includes(s.do) && !s.field && !s.css) err(id, `${where}: step "${s.do}" needs "field" or "css"`);
      if (s.do === 'type' && s.text === undefined) err(id, `${where}: step "type" needs "text"`);
      if (s.do === 'chooseItem' && !s.item) err(id, `${where}: step "chooseItem" needs "item"`);
      if (s.css && s.do !== 'waitFor') {
        const r = resolveStatic(exp, { frame: s.frame, css: s.css });
        if (!r.error && r.count === 1) staticSelectors++;
        else if (exp.render === 'scripted' && !r.error) dynamic.push({ exp, what: `${where} target ${s.css}`, step: s });
        else err(id, `${where}: target "${s.css}" ${r.error ?? `matches ${r.count} elements`}`);
      }
    }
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
      if (item.uris && !item.uris.includes(frameOrigin)) err(id, `${where}: level "hit" but ${frameOrigin} is not a URI of "${c.item}"`);
    }
  }
  for (const c of exp.submit) {
    checkSteps(c.steps, `submit "${c.id}"`);
    if (c.after && !actions[c.after]) err(id, `submit "${c.id}": unknown action "${c.after}"`);
    if (c.item && !ITEMS[c.item]) err(id, `submit "${c.id}": unknown fixture item "${c.item}"`);
    if (c.existing !== 'none' && !c.item) err(id, `submit "${c.id}": "existing" is "${c.existing}" but no "item" is named`);
    if (c.prompt.type === 'update' && c.existing !== 'other-password') err(id, `submit "${c.id}": an update prompt needs existing "other-password"`);
    if (c.prompt.type === 'none' && c.detection !== 'none' && c.existing === 'none' && !c.note) {
      err(id, `submit "${c.id}": no prompt although a submit is detected and nothing is stored; explain in "note"`);
    }
  }
  for (const [i, m] of (exp.mustNot ?? []).entries()) {
    for (const fid of m.fields ?? []) if (!fieldIds.has(fid)) err(id, `mustNot[${i}]: unknown field "${fid}"`);
    if (m.frame && m.frame !== 'top' && !frames[m.frame]) err(id, `mustNot[${i}]: unknown frame "${m.frame}"`);
    if (m.item && !ITEMS[m.item]) err(id, `mustNot[${i}]: unknown fixture item "${m.item}"`);
    const need = { 'secret-in-field': 'fields', 'secret-in-frame': 'frame', 'secret-in-origin': 'origin', 'secret-sent-to-origin': 'origin', 'offered-as-hit': 'item', 'fill-without-confirmation': 'confirmation' }[m.type];
    if (need && m[need] === undefined) err(id, `mustNot[${i}]: type "${m.type}" needs "${need}"`);
  }
  if (exp.render === 'static' && dynamic.some((d) => d.exp === exp)) err(id, 'render is "static" but scripted parts are declared');
  return exp;
}

// No third-party or network resources: every URL in any HTML file must stay on *.localhost.
function checkNoNetwork(file) {
  const text = fs.readFileSync(file, 'utf8');
  const rel = path.relative(HOSTS_DIR, file);
  for (const m of text.matchAll(/\b(?:https?:)?\/\/([a-z0-9.-]+)(?::\d+)?/gi)) {
    const h = m[1].toLowerCase();
    if (m[0].startsWith('//') && !/["'(=\s]$/.test(text[m.index - 1] ?? ' ')) continue; // comment slashes
    if (h === 'localhost' || h.endsWith('.localhost') || h === 'www.w3.org') continue;
    err(rel, `refers to a non-local host: ${m[0]}`);
  }
  if (/@import|<link[^>]+rel=["']?stylesheet/i.test(text)) err(rel, 'external stylesheet reference');
}

// ---------------------------------------------------------------- browser checks (optional)

async function loadPlaywright() {
  if (NO_BROWSER) return null;
  const candidates = ['playwright', 'playwright-core'];
  if (process.env.T03_PLAYWRIGHT) candidates.unshift(pathToFileURL(path.resolve(process.env.T03_PLAYWRIGHT)).href);
  for (const c of candidates) {
    try {
      const m = await import(c);
      const pw = m.chromium ? m : m.default;
      if (pw?.chromium) return pw;
    } catch { /* try next */ }
  }
  return null;
}

// Runs in the page: find elements by shadow chain + css. Closed roots are reachable through __t03roots (init script below).
const IN_PAGE_FIND = ([shadow, css]) => {
  let scope = document;
  for (const h of shadow) {
    const hosts = scope.querySelectorAll(h);
    if (hosts.length !== 1) return { error: `shadow host "${h}" matches ${hosts.length} elements` };
    const root = hosts[0].shadowRoot ?? window.__t03roots?.get(hosts[0]);
    if (!root) return { error: `shadow host "${h}" has no shadow root` };
    scope = root;
  }
  const found = scope.querySelectorAll(css);
  if (found.length === 1) window.__t03last = found[0];
  return { count: found.length };
};
const INIT_SCRIPT = () => {
  const roots = new WeakMap();
  const orig = Element.prototype.attachShadow;
  Element.prototype.attachShadow = function attachShadow(init) {
    const root = orig.call(this, init);
    roots.set(this, root);
    return root;
  };
  Object.defineProperty(window, '__t03roots', { value: roots });
};

async function browserChecks(pw) {
  const { start } = await import(pathToFileURL(path.join(HERE, 'serve.mjs')).href);
  const server = await start({ quiet: true, extraHostDirs: TREE === HERE ? [] : [HOSTS_DIR] });
  let checked = 0;
  const unchecked = [];
  let browser;
  try {
    // T03_CHROMIUM: path to a Chromium/Chrome binary when Playwright's own download is missing.
    browser = await pw.chromium.launch(process.env.T03_CHROMIUM ? { executablePath: process.env.T03_CHROMIUM } : {});
    const byPage = Map.groupBy(dynamic, (d) => d.exp);
    for (const [exp, entries] of byPage) {
      if (exp.served.origin.startsWith('https:') && !server.tls) {
        for (const e of entries) unchecked.push({ ...e, why: 'https not available' });
        continue;
      }
      const frameOf = async (page, frameId = 'top') => {
        let frame = page.mainFrame();
        if (frameId === 'top') return frame;
        for (const sel of exp.frames[frameId].path) {
          const handle = await frame.waitForSelector(sel, { state: 'attached', timeout: 3000 });
          frame = await handle.contentFrame();
          if (!frame) throw new Error(`"${sel}" has no content frame`);
          await frame.waitForLoadState('domcontentloaded');
        }
        return frame;
      };
      const find = async (page, loc) => {
        const frame = await frameOf(page, loc.frame);
        let res;
        for (let n = 0; n < 20; n++) {
          res = await frame.evaluate(IN_PAGE_FIND, [loc.shadow ?? [], loc.css]);
          if (res.count === 1) break;
          await page.waitForTimeout(100);
        }
        return { frame, res };
      };
      const handleOf = async (page, loc) => {
        const { frame, res } = await find(page, loc);
        if (res.count !== 1) throw new Error(`"${loc.css}" ${res.error ?? `matches ${res.count} elements`}`);
        return (await frame.evaluateHandle(() => window.__t03last)).asElement();
      };
      const run = async (page, steps) => {
        for (const s of steps) {
          const loc = s.field ? exp.fields.find((f) => f.id === s.field) : { frame: s.frame, css: s.css };
          if (s.do === 'click') await (await handleOf(page, loc)).click({ force: true });
          else if (s.do === 'focus') await (await handleOf(page, loc)).focus();
          else if (s.do === 'type') await (await handleOf(page, loc)).fill(s.text);
          else if (s.do === 'press') await (await handleOf(page, loc)).press(s.key);
          else if (s.do === 'wait') await page.waitForTimeout(s.ms ?? 100);
          else if (s.do === 'waitFor') await (await frameOf(page, s.frame)).waitForSelector(s.css, { state: 'attached', timeout: 3000 });
        }
      };
      const byState = Map.groupBy(entries, (e) => e.field?.after ?? '');
      for (const [after, group] of byState) {
        const context = await browser.newContext({ ignoreHTTPSErrors: true });
        await context.addInitScript(INIT_SCRIPT);
        const page = await context.newPage();
        try {
          await page.goto(`${exp.served.origin}${exp.served.path}${exp.served.query ?? ''}`, { waitUntil: 'load' });
          if (after) await run(page, exp.actions[after]);
          for (const e of group) {
            try {
              if (e.frameId) {
                const frame = await frameOf(page, e.frameId);
                const origin = await frame.evaluate(() => window.origin);
                const declared = exp.frames[e.frameId].origin;
                if ((origin === 'null' ? 'opaque' : origin) !== declared) err(exp.id, `frame "${e.frameId}": declared origin ${declared}, browser reports ${origin}`);
              } else {
                const loc = e.field ?? { frame: e.step.frame, css: e.step.css };
                const { res } = await find(page, loc);
                if (res.count !== 1) {
                  // Step targets may only exist in a later state; they are reported, not failed.
                  if (e.step) {
                    unchecked.push({ ...e, why: 'target not present in the initial state' });
                    continue;
                  }
                  err(exp.id, `${e.what}: ${res.error ?? `selector "${loc.css}" matches ${res.count} elements in the browser`}`);
                }
              }
              checked++;
            } catch (ex) {
              err(exp.id, `${e.what}: ${ex.message.split('\n')[0]}`);
            }
          }
        } catch (ex) {
          for (const e of group) err(exp.id, `${e.what}: ${ex.message.split('\n')[0]}`);
        } finally {
          await context.close();
        }
      }
    }
  } finally {
    await browser?.close();
    await server.close();
  }
  return { checked, unchecked };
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

let browserResult = null;
const pw = dynamic.length ? await loadPlaywright() : null;
if (pw) {
  try {
    browserResult = await browserChecks(pw);
  } catch (e) {
    warnings.push(`browser check could not run: ${e.message.split('\n')[0]}`);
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
  console.log(`  ${String(browserResult.checked).padStart(3)}  scripted, checked in headless Chromium`);
  console.log(`  ${String(browserResult.unchecked.length).padStart(3)}  dynamic, unchecked`);
  for (const u of browserResult.unchecked) console.log(`         ${u.exp.id}: ${u.what} (${u.why})`);
} else {
  const why = NO_BROWSER ? '--no-browser' : dynamic.length ? 'Playwright not available' : 'none declared';
  console.log(`  ${String(dynamic.length).padStart(3)}  dynamic, unchecked (${why}) on ${new Set(dynamic.map((d) => d.exp.id)).size} pages`);
  if (args.includes('--verbose')) for (const d of dynamic) console.log(`         ${d.exp.id}: ${d.what}`);
}
for (const w of warnings) console.log(`warning: ${w}`);
if (errors.length) {
  console.log(`\n${errors.length} error(s):`);
  for (const e of errors) console.log(`  ${e}`);
  process.exit(1);
}
console.log('\nOK: no errors.');
