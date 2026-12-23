// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Runs pr-store's IndexedDB tests in headless browsers (ADR 0643, 0644).
//
// Usage: node browser.mjs <pkg dir> <out dir> <chromium|firefox> [...]
//
// Serves the wasm-bindgen (--target web) output of pr-store-browser on
// 127.0.0.1 (port PR_STORE_PORT, default: any free port) and, per browser:
//   1. runs the shared suite and the transaction-abort tests (run_suite),
//      and the cases only IndexedDB has (idbCases below): refusing newer
//      and foreign databases unchanged, and closing on versionchange;
//   2. measures loading the 50 000 records (measure_load; reported, the
//      < 1 s acceptance is native), and for comparison the same read in
//      plain JavaScript with getAll and with a cursor;
//   3. the background kill test (workerKills): a worker opens the store and
//      commits generations, and is terminated at many moments, as a
//      browser ends an extension's background, also while the database is
//      being created; the store must open, whole, with every generation
//      the worker had reported;
//   4. the kill test: in a persistent profile the page commits generation
//      after generation, the harness kills the whole browser process tree
//      with SIGKILL at a varying moment, restarts the browser on the same
//      profile and checks that every key holds one generation (kill_check)
//      and that no generation the page had seen acknowledged was lost.
// Writes <out dir>/<browser>.json and exits non-zero on any failure.
// Playwright comes from apps/extension (pinned in its lockfile); on macOS
// Firefox starts through the wrapper of ADR 0008 when `just ext-browsers`
// has built it.

import { execFileSync } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const require = createRequire(join(repo, "apps/extension/package.json"));
const playwright = require("@playwright/test");

const [pkgDir, outDir, ...browsers] = process.argv.slice(2);
if (!pkgDir || !outDir || browsers.length === 0) {
    console.error("usage: node browser.mjs <pkg dir> <out dir> <chromium|firefox> [...]");
    process.exit(2);
}
const KILL_ROUNDS = Number(process.env.PR_STORE_KILL_ROUNDS ?? 8);
const WORKER_KILL_ROUNDS = Number(process.env.PR_STORE_WORKER_KILL_ROUNDS ?? 40);

const page = `<!doctype html><meta charset="utf-8"><title>pr-store</title>
<script type="module">
import init, * as store from "./pr_store_browser.js";
await init();
window.prStore = store;
window.prReady = true;
</script>`;

// The stand-in for the extension's background: `create` makes the database
// first, then generation after generation is committed. Each completed
// commit is reported at once (the store sets prGeneration after it).
const worker = `import init, * as store from "./pr_store_browser.js";
Object.defineProperty(globalThis, "prGeneration", { set: (g) => postMessage({ acked: g }) });
onmessage = async ({ data }) => {
    try {
        await init();
        postMessage({ started: true });
        if (data.create) {
            await store.kill_prepare(data.db);
            postMessage({ acked: 0 });
        }
        await store.kill_write_forever(data.db);
    } catch (e) {
        postMessage({ error: String((e && e.message) || e) });
    }
};`;

const files = {
    "/worker.js": ["text/javascript", Buffer.from(worker)],
    "/": ["text/html", Buffer.from(page)],
    "/pr_store_browser.js": ["text/javascript", readFileSync(join(pkgDir, "pr_store_browser.js"))],
    "/pr_store_browser_bg.wasm": ["application/wasm", readFileSync(join(pkgDir, "pr_store_browser_bg.wasm"))],
};
const server = createServer((req, res) => {
    const f = files[req.url];
    if (!f) {
        res.writeHead(404).end();
        return;
    }
    res.writeHead(200, { "content-type": f[0] }).end(f[1]);
});
await new Promise((ok) => server.listen(Number(process.env.PR_STORE_PORT ?? 0), "127.0.0.1", ok));
const url = `http://127.0.0.1:${server.address().port}/`;

const firefoxWrapper = join(repo, "target/playwright-firefox-macos/firefox");
function launchOptions(name) {
    const options = { headless: true };
    if (name === "firefox" && process.platform === "darwin" && existsSync(firefoxWrapper)) {
        options.executablePath = firefoxWrapper;
    }
    return options;
}

async function openPage(context) {
    const tab = context.pages()[0] ?? (await context.newPage());
    await tab.goto(url);
    await tab.waitForFunction(() => window.prReady === true, null, { timeout: 60_000 });
    return tab;
}

/// Every process whose command line names `marker`, and all their descendants.
function processTree(marker) {
    const rows = execFileSync("ps", ["-A", "-o", "pid=,ppid=,command="], { encoding: "utf8", maxBuffer: 1 << 26 })
        .split("\n")
        .map((line) => line.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/))
        .filter(Boolean)
        .map(([, pid, ppid, command]) => ({ pid: Number(pid), ppid: Number(ppid), command }));
    const tree = new Set(rows.filter((r) => r.command.includes(marker)).map((r) => r.pid));
    for (let grew = true; grew; ) {
        grew = false;
        for (const r of rows) {
            if (tree.has(r.ppid) && !tree.has(r.pid)) {
                tree.add(r.pid);
                grew = true;
            }
        }
    }
    return [...tree];
}

function alive(pid) {
    try {
        process.kill(pid, 0);
        return true;
    } catch {
        return false;
    }
}

async function killTree(marker) {
    const pids = processTree(marker);
    if (pids.length === 0) throw new Error(`no browser process names ${marker}`);
    for (const pid of pids) {
        try {
            process.kill(pid, "SIGKILL");
        } catch {
            // already gone
        }
    }
    for (let i = 0; i < 100 && pids.some(alive); i++) await new Promise((ok) => setTimeout(ok, 50));
    if (pids.some(alive)) throw new Error("browser survived SIGKILL");
    return pids.length;
}

// Runs in the page: the cases of IdbStore that need a database made by
// someone else or a second connection. Returns [{ name, ok, error? }].
async function idbCases() {
    const store = window.prStore;
    const TABLES = ["meta", "records", "commits", "bases", "outbox", "blobs"];
    const NEWER = "local store: open: the database is newer than this version of PassReach";
    const FOREIGN = "local store: open: the database is not a PassReach store";
    const request = (r) =>
        new Promise((ok, fail) => {
            r.onsuccess = () => ok(r.result);
            r.onerror = () => fail(r.error);
        });
    const within = (promise, ms, what) =>
        Promise.race([promise, new Promise((_, fail) => setTimeout(() => fail(new Error(`${what}: no result after ${ms} ms`)), ms))]);
    // Deletes `name`; fails if a connection blocks it.
    const remove = async (name) => {
        const r = indexedDB.deleteDatabase(name);
        let blocked = false;
        r.onblocked = () => (blocked = true);
        await within(request(r), 5000, `deleting ${name}`);
        if (blocked) throw new Error(`deleting ${name} was blocked by an open connection`);
    };
    const create = async (name, version, stores, [table, key, value]) => {
        await remove(name);
        const r = indexedDB.open(name, version);
        r.onupgradeneeded = () => stores.forEach((s) => r.result.createObjectStore(s));
        const db = await request(r);
        const tx = db.transaction(table, "readwrite");
        tx.objectStore(table).put(value, key);
        await new Promise((ok, fail) => {
            tx.oncomplete = ok;
            tx.onabort = () => fail(tx.error);
        });
        db.close();
    };
    // Version, object stores and every entry of the database.
    const describe = async (name) => {
        const db = await request(indexedDB.open(name));
        const stores = [...db.objectStoreNames].sort();
        const entries = [];
        for (const s of stores) {
            const tx = db.transaction(s);
            const done = new Promise((ok) => (tx.oncomplete = ok));
            const os = tx.objectStore(s);
            entries.push([s, await request(os.getAllKeys()), await request(os.getAll())]);
            // A connection closed with a transaction still running would
            // count as open and block the deletion that follows.
            await done;
        }
        db.close();
        return JSON.stringify({ version: db.version, stores, entries });
    };
    const refused = async (name, version, stores, entry, want) => {
        await create(name, version, stores, entry);
        const before = await describe(name);
        const got = await store.open_result(name);
        if (got !== want) throw new Error(`open gave "${got}", expected "${want}"`);
        const after = await describe(name);
        if (after !== before) throw new Error(`database changed: ${before} -> ${after}`);
        await remove(name); // also proves the refused open left no connection
    };
    // An old tab holds an IdbStore; a second connection's request must
    // complete without being blocked, and the old store then fails cleanly.
    const yields = async (name, makeRequest) => {
        await remove(name);
        await store.hold_open(name);
        try {
            const r = makeRequest();
            let blocked = false;
            r.onblocked = () => (blocked = true);
            const result = await within(request(r), 5000, "request while a store is open");
            if (blocked) throw new Error("the open store blocked the request");
            if (result && result.close) result.close();
            const got = await store.held_get();
            if (!got.startsWith("local store: transaction: ")) throw new Error(`old store after versionchange: "${got}"`);
        } finally {
            store.release_held();
        }
        await remove(name);
    };
    const cases = {
        commits_ask_for_strict_durability: async () => {
            const got = await store.commit_durability("pr-store-idb-durability");
            const supported = "durability" in IDBTransaction.prototype;
            if (got !== (supported ? "strict" : "unsupported")) throw new Error(`durability "${got}"`);
        },
        newer_database_is_refused_and_unchanged: () =>
            refused("pr-store-idb-newer", 3, TABLES, ["records", "k", "keep me"], NEWER),
        database_with_foreign_stores_is_refused_and_unchanged: () =>
            refused("pr-store-idb-foreign", 1, ["notes"], ["notes", "k", "mine"], FOREIGN),
        database_missing_a_store_is_refused_and_unchanged: () =>
            refused("pr-store-idb-missing", 1, TABLES.slice(0, 5), ["meta", "k", "v"], FOREIGN),
        current_database_with_foreign_stores_is_refused_and_unchanged: () =>
            refused("pr-store-idb-foreign2", 2, ["notes"], ["notes", "k", "mine"], FOREIGN),
        version_1_database_opens_and_keeps_its_content: async () => {
            const name = "pr-store-idb-v1";
            await create(name, 1, TABLES, ["outbox", "k", "keep me"]);
            const before = JSON.parse(await describe(name));
            const got = await store.open_result(name);
            if (got !== "ok") throw new Error(`open gave "${got}"`);
            const after = JSON.parse(await describe(name));
            if (after.version !== 2) throw new Error(`version ${after.version}`);
            before.version = 2;
            if (JSON.stringify(after) !== JSON.stringify(before)) throw new Error(`content changed: ${JSON.stringify(after)}`);
            await remove(name);
        },
        open_store_yields_to_delete_database: () =>
            yields("pr-store-idb-vc-delete", () => indexedDB.deleteDatabase("pr-store-idb-vc-delete")),
        open_store_yields_to_upgrade: () =>
            yields("pr-store-idb-vc-upgrade", () => {
                const r = indexedDB.open("pr-store-idb-vc-upgrade", 3);
                r.onupgradeneeded = () => r.result.createObjectStore("v2");
                return r;
            }),
    };
    const results = [];
    for (const [name, run] of Object.entries(cases)) {
        try {
            await run();
            results.push({ name, ok: true });
        } catch (e) {
            results.push({ name, ok: false, error: String((e && e.message) || e) });
        }
    }
    return results;
}

// Runs in the page: terminates a committing worker `rounds` times, at
// moments spread over the first commits; every second round starts without
// a database. Returns { ok, rounds: [{ create, delay, acked, found }], error? }.
async function workerKills(rounds) {
    const store = window.prStore;
    const db = "pr-store-worker-kill";
    const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
    const remove = () =>
        new Promise((ok, fail) => {
            const r = indexedDB.deleteDatabase(db);
            r.onsuccess = ok;
            r.onerror = () => fail(r.error);
        });
    const done = [];
    try {
        for (let round = 0; round < rounds; round++) {
            const create = round % 2 === 0;
            if (create) await remove();
            else await store.kill_prepare(db);
            const w = new Worker("/worker.js", { type: "module" });
            let acked = create ? -1 : 0;
            let error;
            await new Promise((ok, fail) => {
                w.onerror = () => fail(new Error("the worker did not load"));
                w.onmessage = ({ data }) => {
                    if (data.started) ok();
                    if (data.acked !== undefined) acked = data.acked;
                    if (data.error) error = data.error;
                };
                w.postMessage({ db, create });
            });
            // 0 to 120 ms in uneven steps: opening, creating, writing, committing.
            const delay = (round * 37) % 121;
            await sleep(delay);
            w.terminate();
            if (error) throw new Error(`round ${round}: the worker failed: ${error}`);
            // A report that is still under way counts too.
            await sleep(0);
            let found = -1;
            const opened = await store.open_result(db);
            if (opened !== "ok") throw new Error(`round ${round}: open after the kill: ${opened}`);
            if (acked >= 0 || (await store.has_entries(db))) found = await store.kill_check(db);
            done.push({ create, delay, acked, found });
            if (found < acked) throw new Error(`round ${round}: generation ${found} after ${acked} was reported`);
        }
        await remove();
        // The moments must have hit commits, or the test proves little.
        if (rounds >= 20 && !done.some((r) => r.acked >= 1)) throw new Error("no round reached a reported commit");
        return { ok: true, rounds: done };
    } catch (e) {
        return { ok: false, rounds: done, error: String((e && e.message) || e) };
    }
}

// Runs in the page: reads the load database (made by measure_load) five
// times each in plain JavaScript with getAllKeys + getAll and with a cursor,
// to compare the reading strategies of ADR 0642; then deletes it.
async function compareReads([name, records]) {
    const request = (r) =>
        new Promise((ok, fail) => {
            r.onsuccess = () => ok(r.result);
            r.onerror = () => fail(r.error);
        });
    const lower = new Uint8Array(16).fill(0x42);
    const upper = new Uint8Array(16).fill(0x42);
    upper[15] = 0x43;
    const range = IDBKeyRange.bound(lower, upper, false, true);
    const time = async (read) => {
        const ms = [];
        for (let i = 0; i < 5; i++) {
            const t = performance.now();
            const db = await request(indexedDB.open(name));
            const n = await read(db.transaction("records").objectStore("records"));
            db.close();
            ms.push(performance.now() - t);
            if (n !== records) throw new Error(`read ${n} records`);
        }
        return ms;
    };
    const getAll = await time(async (os) => {
        const [keys, values] = await Promise.all([request(os.getAllKeys(range)), request(os.getAll(range))]);
        return keys.length === values.length ? keys.length : -1;
    });
    const cursor = await time(
        (os) =>
            new Promise((ok, fail) => {
                const out = [];
                const r = os.openCursor(range);
                r.onerror = () => fail(r.error);
                r.onsuccess = () => {
                    const c = r.result;
                    if (!c) return ok(out.length);
                    out.push([c.key, c.value]);
                    c.continue();
                };
            }),
    );
    await request(indexedDB.deleteDatabase(name));
    return { js_getall_ms: getAll, js_cursor_ms: cursor };
}

async function killTest(name, type) {
    const profile = resolve(outDir, `profile-${name}`);
    rmSync(profile, { recursive: true, force: true });
    mkdirSync(profile, { recursive: true });
    const db = "pr-store-kill";
    const rounds = [];
    let seed = 0xc05;
    try {
        let context = await type.launchPersistentContext(profile, launchOptions(name));
        let tab = await openPage(context);
        await tab.evaluate((db) => window.prStore.kill_prepare(db), db);
        await context.close();
        for (let round = 0; round < KILL_ROUNDS; round++) {
            seed = (seed * 1103515245 + 12345) % 2147483648;
            const delay = seed % 60;
            context = await type.launchPersistentContext(profile, launchOptions(name));
            tab = await openPage(context);
            // Never awaited: it runs until the browser dies.
            tab.evaluate((db) => {
                window.prStore.kill_write_forever(db).catch((e) => (window.prWriteError = String(e)));
            }, db);
            await tab.waitForFunction(() => (window.prGeneration ?? 0) >= 1 || window.prWriteError, null, {
                timeout: 60_000,
            });
            const writeError = await tab.evaluate(() => window.prWriteError);
            if (writeError) throw new Error(`writer failed: ${writeError}`);
            await new Promise((ok) => setTimeout(ok, delay));
            // A lower bound: commits after this read only raise it.
            const acked = await tab.evaluate(() => window.prGeneration ?? 0);
            const killed = await killTree(profile);
            await context.close().catch(() => {});

            context = await type.launchPersistentContext(profile, launchOptions(name));
            tab = await openPage(context);
            const generation = await tab.evaluate((db) => window.prStore.kill_check(db), db);
            await context.close();
            rounds.push({ round, delay_ms: delay, processes_killed: killed, acked, generation });
            if (generation < acked) {
                throw new Error(`round ${round}: generation ${generation} after generation ${acked} was acknowledged`);
            }
        }
        return { ok: true, rounds };
    } catch (e) {
        return { ok: false, rounds, error: String((e && e.stack) || e) };
    } finally {
        rmSync(profile, { recursive: true, force: true });
    }
}

mkdirSync(outDir, { recursive: true });
let failed = 0;
try {
    for (const name of browsers) {
        const type = playwright[name];
        if (!type) throw new Error(`unknown browser ${name}`);
        const browser = await type.launch(launchOptions(name));
        const version = browser.version();
        let suite;
        let load;
        let workerKill;
        try {
            const tab = await openPage(await browser.newContext());
            suite = JSON.parse(await tab.evaluate(() => window.prStore.run_suite("pr-store-suite")));
            const extra = await tab.evaluate(idbCases);
            suite.cases.push(...extra);
            suite.passed += extra.filter((c) => c.ok).length;
            suite.failed += extra.filter((c) => !c.ok).length;
            workerKill = await tab.evaluate(workerKills, WORKER_KILL_ROUNDS);
            load = [];
            for (const records of [50000, 2000]) {
                const one = JSON.parse(await tab.evaluate((n) => window.prStore.measure_load("pr-store-load", n), records));
                load.push(Object.assign(one, await tab.evaluate(compareReads, ["pr-store-load", records])));
            }
        } finally {
            await browser.close();
        }
        const kill = await killTest(name, type);
        const report = { browser: name, version, suite, load, workerKill, kill };
        writeFileSync(join(outDir, `${name}.json`), JSON.stringify(report, null, 2) + "\n");
        for (const c of suite.cases.filter((c) => !c.ok)) console.log(`${name}: FAILED ${c.name}: ${c.error}`);
        if (!kill.ok) console.log(`${name}: FAILED kill test: ${kill.error}`);
        if (!workerKill.ok) console.log(`${name}: FAILED background kill test: ${workerKill.error}`);
        failed += suite.failed + (kill.ok ? 0 : 1) + (workerKill.ok ? 0 : 1);
        const ms = (list) => list.map((v) => v.toFixed(0)).join(", ");
        const loads = load
            .map(
                (l) =>
                    `load ${l.records} records: write ${l.write_ms.toFixed(0)} ms, open + scan [${ms(l.load_ms)}] ms ` +
                    `(plain JS: getAll [${ms(l.js_getall_ms)}] ms, cursor [${ms(l.js_cursor_ms)}] ms)`,
            )
            .join("; ");
        console.log(
            `${name} ${version}: suite ${suite.passed} passed, ${suite.failed} failed; ${loads}; ` +
                `background kill test ${workerKill.ok ? "passed" : "FAILED"}, reported / found ` +
                `[${workerKill.rounds.map((r) => `${r.acked}/${r.found}`).join(", ")}]; ` +
                `kill test ${kill.ok ? "passed" : "FAILED"}, generations acknowledged / found after each kill ` +
                `[${kill.rounds.map((r) => `${r.acked}/${r.generation}`).join(", ")}]`,
        );
    }
} finally {
    server.close();
}
process.exit(failed === 0 ? 0 : 1);
