// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Runs pr-store's IndexedDB tests in headless browsers (ADR 0643, 0644).
//
// Usage: node browser.mjs <pkg dir> <out dir> <chromium|firefox> [...]
//
// Serves the wasm-bindgen (--target web) output of pr-store-browser on
// 127.0.0.1 (port PR_STORE_PORT, default: any free port) and, per browser:
//   1. runs the shared suite and the transaction-abort tests (run_suite);
//   2. measures loading the 50 000 records (measure_load; reported, the
//      < 1 s acceptance is native);
//   3. the kill test: in a persistent profile the page commits generation
//      after generation, the harness kills the whole browser process tree
//      with SIGKILL at a varying moment, restarts the browser on the same
//      profile and checks that every key holds one generation (kill_check).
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

const page = `<!doctype html><meta charset="utf-8"><title>pr-store</title>
<script type="module">
import init, * as store from "./pr_store_browser.js";
await init();
window.prStore = store;
window.prReady = true;
</script>`;

const files = {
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
    const rows = execFileSync("ps", ["-A", "-o", "pid=,ppid=,command="], { encoding: "utf8" })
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
            const killed = await killTree(profile);
            await context.close().catch(() => {});

            context = await type.launchPersistentContext(profile, launchOptions(name));
            tab = await openPage(context);
            const generation = await tab.evaluate((db) => window.prStore.kill_check(db), db);
            await context.close();
            rounds.push({ round, delay_ms: delay, processes_killed: killed, generation });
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
        try {
            const tab = await openPage(await browser.newContext());
            suite = JSON.parse(await tab.evaluate(() => window.prStore.run_suite("pr-store-suite")));
            load = JSON.parse(await tab.evaluate(() => window.prStore.measure_load("pr-store-load")));
        } finally {
            await browser.close();
        }
        const kill = await killTest(name, type);
        const report = { browser: name, version, suite, load, kill };
        writeFileSync(join(outDir, `${name}.json`), JSON.stringify(report, null, 2) + "\n");
        for (const c of suite.cases.filter((c) => !c.ok)) console.log(`${name}: FAILED ${c.name}: ${c.error}`);
        if (!kill.ok) console.log(`${name}: FAILED kill test: ${kill.error}`);
        failed += suite.failed + (kill.ok ? 0 : 1);
        const loads = load.load_ms.map((ms) => ms.toFixed(0)).join(", ");
        console.log(
            `${name} ${version}: suite ${suite.passed} passed, ${suite.failed} failed; ` +
                `load ${load.records} records: write ${load.write_ms.toFixed(0)} ms, open + scan [${loads}] ms; ` +
                `kill test ${kill.ok ? "passed" : "FAILED"}, generations after each kill ` +
                `[${kill.rounds.map((r) => r.generation).join(", ")}]`,
        );
    }
} finally {
    server.close();
}
process.exit(failed === 0 ? 0 : 1);
