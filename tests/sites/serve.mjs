#!/usr/bin/env node
// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0
// T-03 test sites: local multi-host static server. Node >= 26, no dependencies.
//
//   node tests/sites/serve.mjs            # http + https (https needs `openssl` on PATH)
//   node tests/sites/serve.mjs --no-tls   # http only
//   node tests/sites/serve.mjs --dir tests/sites-heldback   # also serve the hosts/ of another tree
//   node tests/sites/serve.mjs --print-hosts   # print the browser mapping (Chromium flag, Firefox pref) and exit
//   node tests/sites/serve.mjs --wait 60       # if a port is busy, wait up to 60 s for it
//
// Ports are fixed (47080 http, 47443 and 47444 https): the expectation files carry these
// origins. If one is taken the server says which and exits with code 2, leaving nothing bound.
//
// The server picks the site from the Host header: `hosts/<hostname>/<path>`.
// All test names end in `.test` (RFC 6761). They are mapped to loopback by the
// browser under test, never by the system: Chromium with
// --host-resolver-rules="MAP *.test 127.0.0.1", Firefox with the pref
// network.dns.localDomains. Nothing outside `tests/sites/` is read or written;
// no system setting is touched. See README.md for the hostname and port scheme.

import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const ROOT = path.dirname(fileURLToPath(import.meta.url));
export const HOSTS_DIR = path.join(ROOT, 'hosts');
/** Host trees that are served; the first one that has a host directory wins. */
const hostDirs = [HOSTS_DIR];
const hostDir = (host) => hostDirs.map((d) => path.join(d, host)).find((d) => fs.existsSync(d));
// Fixed: the origins with these ports are part of the expectation data (ADR 0200, 0202).
export const PORTS = Object.freeze({ http: 47080, https: 47443, httpsAlt: 47444 });
const INDEX_HOSTS = new Set(['localhost', 'index.test', '127.0.0.1', '[::1]']);
const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8',
};
const MAX_BODY = 64 * 1024;
const MAX_LOG = 200;

/** Hostnames that have a directory under hosts/. */
export function listHosts() {
  const names = new Set();
  for (const dir of hostDirs) {
    if (!fs.existsSync(dir)) continue;
    for (const d of fs.readdirSync(dir, { withFileTypes: true })) if (d.isDirectory() && HOST_RE.test(d.name)) names.add(d.name);
  }
  return [...names].sort();
}

/** All page files (relative to a host dir), excluding `_aux/` helper documents. */
export function listPages(host) {
  const out = [];
  const seen = new Set();
  const walk = (dir, rel) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (e.name.startsWith('_') || e.name.startsWith('.')) continue;
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) walk(path.join(dir, e.name), r);
      else if (e.name.endsWith('.html') && !seen.has(r)) {
        seen.add(r);
        out.push(r);
      }
    }
  };
  for (const d of hostDirs) if (fs.existsSync(path.join(d, host))) walk(path.join(d, host), '');
  return out.sort();
}

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

function readExpectation(host, page) {
  try {
    const dir = hostDirs.map((d) => path.join(d, host)).find((d) => fs.existsSync(path.join(d, page)));
    return JSON.parse(fs.readFileSync(path.join(dir, page.replace(/\.html$/, '.json')), 'utf8'));
  } catch {
    return null;
  }
}

function indexPage() {
  const rows = [];
  let forms = 0;
  let attacks = 0;
  for (const host of listHosts()) {
    for (const page of listPages(host)) {
      const exp = readExpectation(host, page);
      const kind = exp?.kind ?? '?';
      if (kind === 'form') forms++;
      if (kind === 'attack') attacks++;
      const origin = exp?.served?.origin ?? `http://${host}:${PORTS.http}`;
      const url = `${origin}/${page}`;
      const tags = kind === 'attack' ? exp?.attack?.class ?? '' : (exp?.categories ?? []).join(', ');
      rows.push(`<tr class="${esc(kind)}"><td>${esc(kind)}</td><td><a href="${esc(url)}">${esc(url)}</a></td>`
        + `<td>${esc(exp?.title ?? '(no expectation file)')}</td><td>${esc(tags)}</td>`
        + `<td><a href="${esc(url.replace(/\.html$/, '.json'))}">json</a></td></tr>`);
    }
  }
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>PassReach T-03 test sites</title>
<style>body{font:14px/1.45 system-ui,sans-serif;margin:2rem;color:#1c2430}table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid #d8dde4;padding:.3rem .6rem;text-align:left;vertical-align:top}tr.attack td:first-child{color:#a3271c;font-weight:600}
code{background:#eef1f5;padding:0 .25rem}</style></head><body>
<h1>PassReach T-03 test sites</h1>
<p>${forms} form pages, ${attacks} attack pages, ${listHosts().length} hostnames.
Ports: <code>http ${PORTS.http}</code>, <code>https ${PORTS.https}</code>, <code>https (second port) ${PORTS.httpsAlt}</code>.
Each link uses the canonical origin from the page's expectation file. All data on these pages is fictitious.</p>
<table><thead><tr><th>Kind</th><th>URL</th><th>Title</th><th>Categories / attack class</th><th>Expectation</th></tr></thead>
<tbody>
${rows.join('\n')}
</tbody></table></body></html>`;
}

function hostIndexPage(host) {
  const items = listPages(host).map((p) => `<li><a href="/${esc(p)}">${esc(p)}</a></li>`).join('');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(host)}</title></head><body>
<h1>${esc(host)}</h1><ul>${items}</ul><p><a href="http://localhost:${PORTS.http}/">All test pages</a></p></body></html>`;
}

const submissions = [];

function send(res, status, type, body, extra = {}) {
  res.writeHead(status, {
    'Content-Type': type,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...extra,
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size <= MAX_BODY) chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(''));
  });
}

function donePage(host) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>OK</title></head>
<body data-t03-done="1"><h1>Request received / Anfrage angenommen</h1><p>${esc(host)}</p><p><a href="/">back</a></p></body></html>`;
}

async function handle(req, res, scheme) {
  const hostHeader = String(req.headers.host ?? '').toLowerCase();
  const host = hostHeader.replace(/:\d+$/, '');
  let url;
  try {
    url = new URL(req.url, `${scheme}://${hostHeader || 'localhost'}`);
  } catch {
    return send(res, 400, TYPES['.txt'], 'bad request');
  }
  let pathname;
  try {
    pathname = decodeURIComponent(url.pathname);
  } catch {
    return send(res, 400, TYPES['.txt'], 'bad request');
  }

  // Test-control endpoints on the index host only.
  if (INDEX_HOSTS.has(host)) {
    if (pathname === '/' && req.method === 'GET') return send(res, 200, TYPES['.html'], indexPage());
    if (pathname === '/__log' && req.method === 'GET') return send(res, 200, TYPES['.json'], JSON.stringify(submissions));
    if (pathname === '/__log' && req.method === 'DELETE') {
      submissions.length = 0;
      return send(res, 204, TYPES['.txt'], '');
    }
    if (['/fixtures.json', '/expectation.schema.json'].includes(pathname)) {
      return send(res, 200, TYPES['.json'], fs.readFileSync(path.join(ROOT, pathname.slice(1))));
    }
    return send(res, 404, TYPES['.txt'], 'not found');
  }

  if (!HOST_RE.test(host) || !hostDir(host)) {
    return send(res, 404, TYPES['.txt'], `unknown test host: ${host}`);
  }

  // Generic form/API sinks. Bodies are kept in memory only (test data), see /__log.
  if (pathname === '/__submit' || pathname.startsWith('/__api/')) {
    if (req.method === 'OPTIONS') return send(res, 204, TYPES['.txt'], '');
    const body = req.method === 'POST' ? await readBody(req) : url.search.slice(1);
    submissions.push({
      time: Date.now(), scheme, host: hostHeader, path: pathname, method: req.method,
      contentType: String(req.headers['content-type'] ?? ''), origin: String(req.headers.origin ?? ''), body,
    });
    if (submissions.length > MAX_LOG) submissions.shift();
    if (pathname === '/__submit') return send(res, 303, TYPES['.txt'], '', { Location: '/__done' });
    const fail = url.searchParams.get('result') === 'fail';
    return send(res, fail ? 401 : 200, TYPES['.json'], JSON.stringify({ ok: !fail }));
  }
  if (pathname === '/__done') return send(res, 200, TYPES['.html'], donePage(host));
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, TYPES['.txt'], 'method not allowed');
  if (pathname === '/') return send(res, 200, TYPES['.html'], hostIndexPage(host));

  if (pathname.split('/').some((s) => s.startsWith('.'))) return send(res, 403, TYPES['.txt'], 'forbidden');
  let file = null;
  for (const d of hostDirs) {
    const base = path.join(d, host);
    const f = path.normalize(path.join(base, pathname));
    if (!f.startsWith(base + path.sep)) return send(res, 403, TYPES['.txt'], 'forbidden');
    if (fs.existsSync(f) && fs.statSync(f).isFile()) {
      file = f;
      break;
    }
  }
  // Single-page apps: hosts/<host>/_routes.json maps History API paths to the page that serves them,
  // so a reload of a pushed URL works like on a real server.
  if (!file) {
    for (const d of hostDirs) {
      const routesFile = path.join(d, host, '_routes.json');
      if (!fs.existsSync(routesFile)) continue;
      const routes = JSON.parse(fs.readFileSync(routesFile, 'utf8'));
      const target = routes[pathname];
      if (typeof target === 'string' && /^\/[A-Za-z0-9/_-]+\.html$/.test(target) && fs.existsSync(path.join(d, host, target))) {
        file = path.join(d, host, target);
        break;
      }
    }
  }
  if (!file) return send(res, 404, TYPES['.txt'], 'not found');
  const type = TYPES[path.extname(file)];
  if (!type) return send(res, 404, TYPES['.txt'], 'not found');
  return send(res, 200, type, req.method === 'HEAD' ? '' : fs.readFileSync(file));
}

/** Self-signed certificate for all test hostnames, generated with the system `openssl`. Never trusted system-wide. */
function tlsMaterial() {
  const dir = path.join(ROOT, '.tls');
  const hosts = ['localhost', 'index.test', ...listHosts()];
  const stamp = crypto.createHash('sha256').update(hosts.join(',')).digest('hex');
  const files = { key: path.join(dir, 'key.pem'), cert: path.join(dir, 'cert.pem'), stamp: path.join(dir, 'stamp') };
  const fresh = fs.existsSync(files.cert) && fs.existsSync(files.key) && fs.existsSync(files.stamp)
    && fs.readFileSync(files.stamp, 'utf8') === stamp
    && Date.now() - fs.statSync(files.cert).mtimeMs < 20 * 24 * 3600 * 1000;
  if (!fresh) {
    fs.mkdirSync(dir, { recursive: true });
    const cfg = path.join(dir, 'openssl.cnf');
    fs.writeFileSync(cfg, [
      '[req]', 'distinguished_name = dn', 'x509_extensions = v3', 'prompt = no',
      '[dn]', 'CN = PassReach T-03 test sites (untrusted)',
      '[v3]', 'subjectAltName = @alt', 'basicConstraints = critical,CA:FALSE', 'keyUsage = critical,digitalSignature',
      'extendedKeyUsage = serverAuth',
      '[alt]', ...hosts.map((h, i) => `DNS.${i + 1} = ${h}`), 'IP.1 = 127.0.0.1', 'IP.2 = ::1', '',
    ].join('\n'));
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30',
      '-keyout', files.key, '-out', files.cert, '-config', cfg], { stdio: 'ignore' });
    fs.chmodSync(files.key, 0o600);
    fs.writeFileSync(files.stamp, stamp);
  }
  return { key: fs.readFileSync(files.key), cert: fs.readFileSync(files.cert) };
}

/** Thrown when a port of the scheme is taken; `port` names it. */
export class PortBusyError extends Error {
  constructor(port, cause) {
    super(`port ${port} is already in use (another T-03 server or another session?)`);
    this.name = 'PortBusyError';
    this.port = port;
    this.cause = cause;
  }
}

const closeAll = (list) => Promise.all(list.map((s) => new Promise((r) => {
  s.closeAllConnections?.();
  s.close(() => r());
})));

function bind(factory, port, addr) {
  return new Promise((resolve, reject) => {
    const s = factory();
    s.once('error', reject);
    s.listen(port, addr, () => {
      s.removeListener('error', reject);
      resolve(s);
    });
  });
}

/**
 * Binds 127.0.0.1 (required) and ::1 (when the system has IPv6 loopback). On any
 * failure every server this call has bound is closed before the error is passed on,
 * so a half-bound port never keeps the process alive.
 */
async function listen(factory, port) {
  const v4 = await bind(factory, port, '127.0.0.1').catch((e) => {
    throw e.code === 'EADDRINUSE' ? new PortBusyError(port, e) : e;
  });
  try {
    return [v4, await bind(factory, port, '::1')];
  } catch (e) {
    if (e.code === 'EADDRNOTAVAIL' || e.code === 'EAFNOSUPPORT') return [v4];
    await closeAll([v4]);
    throw e.code === 'EADDRINUSE' ? new PortBusyError(port, e) : e;
  }
}

/** Resolves once none of the ports is taken, or rejects with PortBusyError after `waitMs`. */
async function listenAll(specs, waitMs, warn) {
  const deadline = Date.now() + waitMs;
  let told = false;
  for (;;) {
    const bound = [];
    try {
      for (const [factory, port] of specs) bound.push(...await listen(factory, port));
      return bound;
    } catch (e) {
      await closeAll(bound);
      if (!(e instanceof PortBusyError) || Date.now() >= deadline) throw e;
      if (!told) warn(`T-03: ${e.message}; waiting up to ${Math.ceil((deadline - Date.now()) / 1000)} s for it to become free.`);
      told = true;
      await new Promise((r) => setTimeout(r, 500));
    }
  }
}

/**
 * Starts the listeners. Returns { close(), tls: boolean }. Rejects with PortBusyError if a
 * port stays taken for `waitMs`; nothing is left listening then. Warnings go to stderr
 * even when `quiet` is set.
 */
export async function start({ tls = true, quiet = false, extraHostDirs = [], waitMs = 0 } = {}) {
  for (const d of extraHostDirs) if (!hostDirs.includes(path.resolve(d))) hostDirs.push(path.resolve(d));
  const log = quiet ? () => {} : (m) => console.log(m);
  const warn = (m) => console.error(m);
  const wrap = (scheme) => (req, res) => handle(req, res, scheme).catch(() => {
    if (!res.headersSent) send(res, 500, TYPES['.txt'], 'error');
  });
  const specs = [[() => http.createServer(wrap('http')), PORTS.http]];
  let tlsOn = false;
  if (tls) {
    try {
      const material = tlsMaterial();
      specs.push([() => https.createServer(material, wrap('https')), PORTS.https]);
      specs.push([() => https.createServer(material, wrap('https')), PORTS.httpsAlt]);
      tlsOn = true;
    } catch (e) {
      warn(`WARNING: https disabled (${e.code === 'ENOENT' ? '`openssl` not found' : e.message}). Pages with an https origin are not reachable.`);
    }
  }
  const servers = await listenAll(specs, waitMs, warn);
  log(`T-03 test sites: index at http://localhost:${PORTS.http}/`);
  log(`  browser mapping: ${CHROMIUM_FLAG}  (Firefox: node tests/sites/serve.mjs --print-hosts)`);
  log(`  http  :${PORTS.http}${tlsOn ? `   https :${PORTS.https}   https (second port) :${PORTS.httpsAlt}` : ''}`);
  log(`  ${listHosts().length} hostnames, loopback only. Stop with Ctrl+C.`);
  return {
    tls: tlsOn,
    close: () => closeAll(servers),
  };
}

/** Chromium command-line flag that maps every test name to loopback for that browser only. */
export const CHROMIUM_FLAG = '--host-resolver-rules=MAP *.test 127.0.0.1';

/** Value for the Firefox pref network.dns.localDomains (exact names, no wildcards). */
export function firefoxLocalDomains() {
  return ['index.test', ...listHosts()].join(',');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const extra = argv.includes('--dir') ? [path.join(path.resolve(argv[argv.indexOf('--dir') + 1]), 'hosts')] : [];
  if (argv.includes('--print-hosts')) {
    for (const d of extra) if (!hostDirs.includes(d)) hostDirs.push(d);
    console.log(`Chromium flag:\n  ${CHROMIUM_FLAG}\n  --ignore-certificate-errors`);
    console.log(`Firefox (user.js of the test profile):\n  user_pref("network.dns.localDomains", "${firefoxLocalDomains()}");`);
    process.exit(0);
  }
  const waitMs = argv.includes('--wait') ? Number(argv[argv.indexOf('--wait') + 1] ?? 0) * 1000 : 0;
  let running;
  try {
    running = await start({ tls: !argv.includes('--no-tls'), extraHostDirs: extra, waitMs });
  } catch (e) {
    if (!(e instanceof PortBusyError)) throw e;
    console.error(`T-03: cannot start: ${e.message}.`);
    console.error(`  The ports ${PORTS.http}, ${PORTS.https} and ${PORTS.httpsAlt} are fixed (they are part of the expected origins).`);
    console.error(`  Find the holder with: lsof -nP -iTCP:${e.port} -sTCP:LISTEN`);
    console.error('  Stop it, or retry with --wait <seconds>.');
    process.exit(2);
  }
  const stop = () => running.close().then(() => process.exit(0));
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}
