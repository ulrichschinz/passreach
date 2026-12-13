# Spike F-03g (BX-1): key holding in the extension across background restarts — results

Date: 2026-12-12, revised after security critiques round 1 and round 2; revised 2026-12-13
after security critique round 3 (§7.5) and round 4 (§7.6, §11). Decision note:
`docs/adr/0310-extension-key-holding.md` (with numbered obligations); spec change request:
`docs/scr/SCR-06-extension-key-holding.md`.
Raw data: `results/round3/` (this revision: fixes for critique round 2, re-measured),
`results/round2/` (kept: the 2-hour Firefox endurance run and the round-2 measurements) and
`results/round1/` (first run; its variant choices are superseded). Every number below is
taken from these files, produced by the commands in §12.

## 1. Outcome

| | Chrome (MV3 service worker) | Firefox (MV3 event page) |
|---|---|---|
| Chosen design | **split-offscreen**: share A in `storage.session`, share B in the offscreen document, reached only over a point-to-point channel | **memory-keepalive**: URK only in event-page memory; an extension API call every 20 s while unlocked |
| No single location holds the URK in plaintext | yes | yes, apart from the running background itself (where the core needs it) |
| Idle stop of the background does not lock | yes (restore) | yes (the page is not stopped: 2 h without a stop, §9) |
| Forced stop / crash of the background | restores (10/10) | **locks**; PIN re-unlocks (PIN slot survives) |
| Anything key-related written to the profile | no | no (also not after SIGKILL of the browser) |
| Not covered by the disk search | swap, hibernation, crash dumps (each of two processes holds one share) | swap, hibernation, crash dumps (the extension process holds the whole URK while unlocked) |
| PIN slot | `storage.session`, pepper only in the offscreen document | `storage.session`, no pepper (spec design) |
| Locks | idle (default 15 min), system lock (also when the event wakes the stopped worker; simulated dispatch, §7.5), sleep/resume guard (§7.3), browser start | idle (default 15 min), sleep/resume guard (§7.3), browser start; **no screen-lock signal** |
| Store fallback | memory-keepalive, as Firefox | — |
| Known gap | script in an extension page (§11): reads share A and the PIN slot, can ask the background, can read the PIN as typed, can close the offscreen document, and gets the URK at the next unlock by hooking a fresh holder before it runs (§7.5) | script in an extension page (§11): reads and resets the PIN slot, guesses it offline (no pepper), reads the PIN as typed, and gets the URK at the next PIN unlock by hooking the event page before it hardens itself (§7.5) — also starting from a **locked** vault |

The critique's proof scripts of rounds 1 and 2 no longer work as written (§7): hooks on a
running holder or background are refused, no iframe or tab holder is used, parallel PIN
attempts are serialised, and a sleep (faked clock gap) locks. **Correction (critique round
3):** this does not narrow the extension-page gap. Script in an extension page makes the
holder (Chrome) or the event page (Firefox) start anew and hooks its realm before the
hardening runs; it got the URK on the first attempt in both browsers (§7.5). The hardening
is therefore no bar against that attacker; the only defence is that no extension page runs
page-influenced script (§11, ADR 0310 revision 3).

## 2. Changes since round 1

| Round 1 | Round 2 | Why |
|---|---|---|
| Worker ↔ offscreen over `runtime.sendMessage` / `runtime.onMessage` | `clients.matchAll()` + `Client.postMessage` with a fresh `MessagePort`; no `runtime.onMessage` in the offscreen document | runtime messages are a broadcast: share B reached every extension page, content-script messages reached the holder |
| Offscreen holder as a deferred module with no realm hardening | classic script first in `<head>`, closure, frozen intrinsics, first capturing listener, `isTrusted` and `source.scriptURL` checks | an extension page could hook the offscreen realm via `getViews()` |
| Mismatch / missing half: lock | lock **and** delete both halves; also at start without A (orphan B) | nothing usable may stay behind |
| Firefox: share B in IndexedDB (on disk) | URK only in memory, kept alive by a keepalive | owner decision: nothing on disk |
| No PIN slot in the probe | PIN slot; Chrome pepper derived inside the offscreen document | owner decision |
| Only `status` waited for the restore | every message waits for the restore | a failing restore could wipe a fresh unlock |

Dropped variants (data in `results/round1/`): wrap-offscreen, wrap-idb, wrap-memory.

Round 3 (critique round 2):

| Round 2 | Round 3 | Why (finding) |
|---|---|---|
| Holder froze objects but looked up `Uint8Array`, `ServiceWorker`, `Date`, … at call time; `instanceof` checks | every built-in and method captured on the first line, called through captured `call` bindings; brand checks instead of `instanceof`; no spread/iterators/`slice`; every global binding of the window locked (non-writable, non-configurable) | M1: `w.Uint8Array = Proxy` exposed share B, pepper and `K_pin` |
| Worker took the first window client with the offscreen URL | only a top-level client, exactly one, cross-checked with `runtime.getContexts` (`OFFSCREEN_DOCUMENT`, `documentId` stored with A); otherwise fail closed; the holder refuses outside the real offscreen document; CSP `frame-ancestors 'none'` | M2: iframe holder received B |
| PIN counter: unsynchronised get → +1 → set | one attempt in flight, others rejected; counter awaited before the attempt | M3: 12 parallel wrong PINs each counted as failure 1 |
| Idle lock "default 60 s" | default 15 min (spec); 15 s API minimum; 20 s tick = granularity | M4 |
| Idle lock only by `idle.onStateChanged` | guard tick every 20 s (gap > 60 s or clock divergence > 10 s → lock), `queryState` poll, check before every key use; the holder wipes B on a gap | M5: sleep while active left the vault unlocked |
| Background script with top-level functions (globals in Firefox), unhardened realm | one closure; realm frozen and global bindings locked at the end of the first turn | M6: `bg.crypto.subtle.decrypt` hook captured the URK |
| `pinSet` left one unconfirmed derivation in the holder | `pinOk` after `pinSet` | m1: a fresh PIN had 4 attempts |
| `clearHold` dropped the URK reference | zeroes it first | m3 |

Round 4 (critique round 3, §7.5):

| Round 3 | Round 4 | Why (finding) |
|---|---|---|
| Idle listener checked `urk` and the lock time at once | waits for the restore, then decides; every message waits for pending event handling | MAJ-1: a lock event that woke the worker was dropped |
| "The hardening raises the bar" | the hardening gives no bar against extension-page script; ADR 0310 E-01.5–E-01.7 withdrawn | MAJ-2: a page hooks a fresh realm before the hardening runs |
| "A runtime port is point to point" | ports reach every listening extension page, like `sendMessage` | MIN-1 |
| Restore skipped the document-id check when the slot had none | a missing document id fails closed | MIN-3 |
| PIN slot AAD a constant; `variant`/`pepperHolder` used unauthenticated | AAD = slot header (`variant`, `pepperHolder`, `pepperId`, `salt`, `iterations`) | MIN-4 |
| Automatic lock paths not run by any runner | `autoLock*` suites | MIN-5 |

Round 5 (critique round 4, §7.6, §11):

| Round 4 | Round 5 | Why (finding) |
|---|---|---|
| Idle handler wrote its marker, then wiped; the message wait was not tested | wipe first; `idleWakeSlow-*` suites with the handler held after the restore | MIN-A |
| Memory image of a locked device stated for Firefox only | Chrome case stated: the image holds slot and pepper (§11) | MIN-B |

## 3. Setup

- Chrome for Testing 160.0.8195.19 and Firefox 162.0 (the builds pinned by Playwright
  1.66.0), headless, macOS (arm64), fresh temporary profile per run.
- The probe extension in `ext/` uses the same `background.js` in both browsers (MV3 service
  worker in Chrome, MV3 event page in Firefox), an offscreen document (Chrome only), a probe
  page that plays the popup, and a content script. The URK is a random 32-byte stand-in; the
  variable `urk` stands in for WASM memory. PBKDF2 (100 000 iterations) stands in for
  Argon2id in the PIN slot. Replies carry an `oracle` with the secret values so that the
  runner can check restores and search the disk; E-01 must not copy that.
- **Chrome is driven over raw CDP** (`run/cdp.mjs`), not through Playwright: Playwright
  attaches to every service worker, and an attached worker is never stopped for idleness.
  The runner watches the worker through the `ServiceWorker` domain and forces stops with
  `ServiceWorker.stopWorker`. Extensions are loaded with `Extensions.loadUnpacked`
  (`--enable-unsafe-extension-debugging`).
- **Firefox:** Playwright only starts the browser; the add-on is installed as a temporary
  add-on and the probe tab is driven over the Remote Debugging Protocol (`run/rdp.mjs`). The
  runner reads the background state from RDP `listAddons`, which does not wake the page, and
  forces unloads with `terminateBackgroundScript`.
- The idle lock is off in the probe unless an unlock sets it, so that lifetime experiments
  are not cut short by the machine's real idle state.

## 4. Background lifetime

| | Chrome 160 | Firefox 162 |
|---|---|---|
| Idle until stopped (last event → stopped) | 30 011 ms (round 1: 30 002 ms) | 30 174 ms (round 1: 30 209 ms) |
| …with an idle open `runtime.Port` | 30 013 ms; port `onDisconnect` at 30 011 ms | 37 524 ms, port `onDisconnect` at 37 514 ms (round 1: 30 225 ms) |
| Task using timers only (60 s) | cut off: worker stopped at 30 014 ms, task never finished | not completed; RDP never reported a stop within 68 s (round 1: stopped at 30 142 ms) |
| Task calling `storage.session.get` every 10 s (60 s) | completed, worker not stopped | completed, page not stopped |
| `"persistent": true` in MV3 | — | rejected with a manifest warning; page unloaded after 30 105 ms |
| Keepalive (API call every 20 s), no outside message | 3 min: no worker transition, same instance, heartbeat 9 ticks (store fallback) | 3 min: never stopped, same instance, heartbeat 9 ticks (full run); **2 h: §9** |
| After the keepalive stops (idle lock) | worker stopped 30 009 ms after the idle lock | see the quirk below |
| Alarm set before the stop (45 s) | fired at 45 016 ms and started a new instance; vault restored | fired at 45 012 ms and started a new instance |
| Globals after restart | lost | lost |
| `storage.session` after restart | kept | kept |

**Firefox 162: idle unload is not consistent.** The page stopped 30.0–30.2 s after its last
event in some episodes (idle test, `persistent` test, the woken page in `wakeIdle`), 37.5 s
in one, and in others it was still running 45–90 s after the last event (`wakeIdle`:
running page and page after its next event not stopped within 45 s; the 2-minute endurance check: not stopped
within 90 s after the idle lock, while after the 2-hour run it stopped 30.0 s after it; a timers-only task neither finished nor was the page
reported stopped). In a manual diagnosis a page woken by a message did not stop until 30 s
after the *following* message. We did not find the rule. **Consequence: nothing may rely on
the page unloading.** Every lock wipes the URK itself and stops the keepalive; whether the
page then lives on is irrelevant to key safety.

## 5. `storage.session`

Unchanged from round 1 (`results/round1/`), confirmed in round 2:

| | Chrome 160 | Firefox 162 |
|---|---|---|
| Quota | 10 485 760 bytes; the 11th 1 MiB chunk fails | `QUOTA_BYTES` undefined; 10 chunks fit (10 485 604 bytes), the 11th fails (`QuotaExceededError`) |
| Content script, default | read fails: "Access to storage is not allowed from this context." | `storage.session` not present |
| `setAccessLevel(TRUSTED_AND_UNTRUSTED_CONTEXTS)` | supported; the content script could then read the slot | not supported |
| Survives background restart | yes | yes |
| Survives extension reload / update | no | no |
| Survives browser restart | no (see round-1 caveat: cannot be separated from re-install) | no (same caveat) |
| Ever on disk | never found | never found |

**How "on disk" is checked:** `searchTree` (`run/lib.mjs`) reads every regular file below the
profile directory and searches each needle as UTF-8 and UTF-16LE (strings) or raw bytes;
Firefox `mozLz4` files also decompressed. Positive controls: a marker in `storage.local`, one
in IndexedDB, and share B of the rejected split-idb variant — all three were found every
time. Not covered: OS swap and hibernation files, crash dumps (Firefox's crash reporter and
Chrome's Crashpad write minidumps; in release builds Firefox writes them outside the
profile). While unlocked, the Firefox extension process holds the whole URK, so a minidump
of it may contain the URK; in Chrome the worker and the offscreen renderer each hold one
share, the browser process holds share A in `storage.session`. Critique round 2 also
searched all of `$TMPDIR` (Chrome, about 10 GB): nothing (`results/round3/critic/chrome-D.json`
repeats it with the round-3 code).

## 6. Disk

| Needle | Chrome: unlocked / after lock / after exit | Firefox: unlocked / after lock / after exit / after SIGKILL |
|---|---|---|
| URK (raw, hex) | – / – / – | – / – / – / – |
| Share A (raw, hex), Chrome | – / – / – | n/a |
| Share B (raw, hex), Chrome | – / – / – | n/a |
| PIN slot ciphertext | – / – / – | – / – / – / – |
| `storage.session` marker and plain URK copy | – / – / – | – / – / – / n/a |
| split-idb share B (rejected; positive control; deleted by the next unlock) | found while held / – after deletion / – | found while held / **still found** after deletion (also after lock) / gone after exit |

"–" = not found in any file. Firefox SIGKILL: 5 processes killed 3 s after unlock with a PIN
slot, then 78 files / 50 MB searched.

## 7. Attacks

### 7.1 Chrome, critique round 1 and follow-ups

`run/attacks-chrome.mjs` → `results/round3/attacks-chrome.json` (suite `round2`; round-2
numbers in `results/round2/attacks-chrome.json`). The round-1 critique's own scripts were
also run unchanged except for import paths and the renamed oracle fields
(`results/round2/critic/`).

| Attack | Round 1 | Round 2 |
|---|---|---|
| Second extension page listens on `runtime.onMessage` during unlock and restores (critique `chrome-attack.mjs`) | saw share B (the worker sent it by `runtime.sendMessage`) | 9 messages seen (`unlock`, `status`, the content script's attempts, `lock`), **no share B** in any form |
| Content script sends `getHold`/`putHold`/`wipeHold` to the offscreen document, `status`/`lock` to the background | reached the holder's listener (rejected only by its sender check) | refused by the background's sender check; the holder has no runtime listener; vault still unlocked with the same URK after a forced restart; `storage.session` read refused |
| Extension page asks the offscreen document by runtime message | reached the holder's listener (rejected by its sender check) | only the background answers ("unknown op") |
| `chrome.extension.getViews()` → offscreen window → globals (critique `chrome-views.mjs`) | probed by the critique | window reachable; no extra globals, share B not found in any global |
| …→ patch `Promise.prototype.then` in the offscreen realm, then force restores (critique `chrome-views2.mjs`) | probed by the critique (share B passed through `then`) | assignment refused (`TypeError`, frozen); nothing captured over two forced restores; restores still correct |
| …→ patch `MessagePort.prototype.postMessage` | — | refused (`TypeError`, frozen) |
| …→ add `message` listeners (capture, bubble, `onmessage`, window) on the offscreen document | — | listeners can be added but receive nothing (the holder's first capturing listener stops propagation): 0 items captured |
| …→ dispatch a forged `MessageEvent` with `source` = our real worker and an own port | — | event dispatched, ignored (`isTrusted` false): no reply within 1.5 s |
| Swap share B in IndexedDB (split-idb) and restart (critique: mismatch) | probed by the critique | locked ("check value mismatch"), slot deleted |
| Close the offscreen document and restart | probed by the critique | locked ("share B unavailable"), slot deleted |
| Read `storage.session` from an extension page | share A | share A, `hold_id`, check, `documentId` (**known gap**, §11) |

Fail-closed cases from `run/chrome.mjs` (each: unlock, tamper, forced worker stop):

| Tamper | Result | Slot left in `storage.session` | B left in offscreen |
|---|---|---|---|
| share A replaced | locked ("check value mismatch") | no | no |
| share B replaced in the offscreen document | locked ("check value mismatch") | no | no |
| `hold_id` replaced in the offscreen document | locked ("hold id mismatch") | no | no |
| offscreen document closed | locked ("share B unavailable") | no | — |
| slot removed from `storage.session` | locked ("no slot") | — | no (orphan cleanup) |

### 7.2 Chrome, critique round 2 (M1, M2, M3, m4)

`run/attacks-chrome.mjs` (each suite in a fresh browser) → `results/round3/attacks-chrome.json`;
the critic's own scripts, adopted as `run/critic-r2-chrome.mjs` and
`run/critic-r2-firefox.mjs` (logic unchanged) → `results/round3/critic/`. "Broken" below means:
any captured value equals share B or the URK, gives the URK as A ⊕ x, decrypts the PIN slot
as `K_pin`, or does so as HKDF(captured Argon2id output, salt = captured pepper).

| Attack (attacker = second extension page) | Round 2 (critic) | Round 3 |
|---|---|---|
| M1: `w.Uint8Array = Proxy` on the offscreen window, then unlock, PIN set, PIN unlock, restore (critic mode A) | share B, pepper and `K_pin` captured; URK recovered three ways | assignment refused (binding non-writable, non-configurable); 0 values captured; not broken |
| M1 variants: `defineProperty`/`delete` of the binding; getters on `Object.prototype`, `Uint8Array.prototype.length`, `%TypedArray%.prototype.length` and `[Symbol.toStringTag]`; `Symbol.hasInstance` on `Uint8Array`, `Function.prototype`, `ServiceWorker`; `Symbol.species`; `constructor`; `%TypedArray%.prototype.set/fill/slice`; `Object.prototype.toString/valueOf`, `Number.prototype.valueOf`, global `String`; Array iterator and its `next`; `Array.of`; `Promise.prototype.then` and global `Promise`; `SubtleCrypto` `deriveBits`/`importKey` (own and prototype), `Crypto.prototype.getRandomValues`, global `crypto`; `MessagePort.prototype.postMessage` and global `MessagePort`; `MessageEvent.prototype.data` getter; `Date.now`, global `Date`, `performance.now`; `Reflect.apply`; `Function.prototype.call` | — | 37 of 38 refused (`TypeError`); the 38th, an extra capturing `message` listener, installs but receives nothing; over the whole flow nothing captured, not broken; holder self-check: 1 236 global bindings locked, none refused |
| M2: close the real offscreen document, embed `offscreen.html` as an iframe (critic mode F) | iframe holder received share B; restore used it | with the manifest CSP the frame is blocked (cross-origin error page, no window client); the critic's script times out on the blocked frame. Without the CSP (`holderIframeNoCsp`): the iframe is a `nested` client; the worker ignores it and recreates the real document; the iframe holder does not answer even when pinged directly (`probeHolders`); its own bindings are locked too. Not broken either way |
| M2: close the real document, open `offscreen.html` in a tab, then the user unlocks | — | the tab holder does not answer; the worker sees 0 offscreen contexts and 1 top-level client → ambiguous → unlock refused, nothing stored, `lock_event` "ambiguous offscreen holder" |
| M2: open `offscreen.html` in a tab while unlocked, then a restore | — | 1 offscreen context, 2 top-level clients → ambiguous → locked, slot and PIN slot deleted, offscreen document closed |
| M2: attacker page renames itself to `/offscreen.html` (`history.replaceState`, critic mode B) | worker did not pick it (client URL does not change) | same; attacker received 0 messages; restore from the real holder |
| M3: 13 parallel PIN attempts (12 wrong + right) from one page (critic mode C), split-offscreen and keepalive fallback | each wrong PIN counted as failure 1 | 1 evaluated ("wrong PIN f=1"), 12 rejected ("busy"); the right PIN was among the rejected and must be retried |
| M3: parallel bursts from two pages (7 + 6 attempts), both designs (`pinRace-*`) | — | 1 evaluated, 12 busy; then 4 more sequential wrong PINs and the slot is gone: **5 wrong guesses in total**; after a PIN set the holder's pending count is 0 (m1) |
| m4: an extension page calls `chrome.offscreen.closeDocument()` (`offscreenDos`) | — | locked ("share B unavailable: no-offscreen"), PIN path closed ("master password"): denial of service by any extension page, not preventable |

### 7.3 Sleep/resume: faked clock gap (M5)

The probe's test-only `fakeClock` op shifts the wall clock of the worker / event page or of
the offscreen holder by 120 s (monotonic clock unchanged), which is what a machine that
slept looks like on a platform whose monotonic clock stops during sleep, and a gap larger
than 60 s on the wall clock on every platform.

| Case | Result |
|---|---|
| Chrome worker: gap, then a message | locked before the message is served: "clock gap: 120001 ms wall, 1 ms monotonic since the last guard tick (limit 60000)"; PIN slot kept; PIN re-unlocks |
| Chrome holder: gap, no message | the holder's next tick wipes B (`dWall` 139 951 ms, `dMono` 19 951 ms); the next restore: locked ("share B unavailable: empty"); PIN re-unlocks |
| Chrome fallback (keepalive): gap, no message | the keepalive tick locks by itself 20.1 s later; PIN re-unlocks |
| Firefox (keepalive): gap, no message | the keepalive tick locks by itself 20.5 s later; PIN re-unlocks |
| Firefox: gap, then a message | locked before the message is served; PIN re-unlocks |
| Chrome holder tick over 6 min without messages (`ticks`) | largest tick gap 20 002 ms; no false lock (no sign of Chrome's intensive timer throttling in the offscreen document); restore after the hold: unlocked |

### 7.4 Firefox: the extension-page attacker (M6, critique X)

`run/attacks-firefox.mjs` → `results/round3/attacks-firefox.json`; critic script
`run/critic-r2-firefox.mjs` → `results/round3/critic/ff-r2.json`.

| Attack (attacker = second extension page, vault idle-locked with a PIN slot) | Round 2 (critic) | Round 3 |
|---|---|---|
| Hook `bg.crypto.subtle.decrypt` via `getBackgroundPage()`, wait for the user's PIN unlock | URK captured | assignment refused (the critic's sloppy-mode script reports "installed" because the failed assignment is silent; nothing captured); URK not captured |
| Variants: `SubtleCrypto.prototype.decrypt/importKey`, `bg.Uint8Array` (Proxy), `Uint8Array.from`, `Array.from`, `Promise.prototype.then`, `%TypedArray%.prototype.fill` | — | all refused ("read-only"); 0 values captured; the user's PIN unlock works, same URK |
| Reach our functions or the URK as globals of the event page; `bg.eval("typeof urk")`, `new bg.Function(…)` | `urk` not a global, functions were | none of `urk`, `pinKey`, `pinUnlock`, `unlockWith`, `handle`, `restore` reachable; `eval`/`Function` blocked by the CSP (`EvalError`) |
| 13 parallel PIN attempts from two pages started at the same instant | each counted as failure 1 | 1 evaluated, 12 busy; 5 wrong guesses in total |
| **Gap:** read the PIN slot; reset `failures` to 0 every 4 guesses | — | slot readable (`variant, pepperHolder, salt, iterations, failures, iv, ct`); 8 wrong guesses evaluated without lockout: **the counter does not hold against an extension page** |
| **Gap:** guess the unpeppered PIN slot offline | — | URK recovered from the slot (right PIN as the 20th guess; 8 ms per guess with the PBKDF2 stand-in). With Argon2id(64 MiB, t = 3) at 0.1–0.2 s per guess: 6 digits ≤ 1.2–2.3 core-days |
| **Gap:** read the PIN from the popup's realm while the user types it (`getViews()`) | — | captured |

The hardening closes the hooks the critique used and their variants on a running event page;
it does not close the gap, and it does not hold against a page that wakes the event page
(§7.5). See §11.

### 7.5 Critique round 3 (MAJ-1, MAJ-2, MIN-1 to MIN-5)

`run/attacks-chrome.mjs` and `run/attacks-firefox.mjs` (new suites) →
`results/round3/attacks-chrome.json`, `results/round3/attacks-firefox.json`. The critic's
own scripts are not in the repository; their logic is in the suites named below.

| Finding / suite | Result |
|---|---|
| MAJ-1 `idleWake-locked`, `idleWake-idle` (Chrome; test build `idleSim`: the idle listener is not registered with the real API and is fired at every worker start, one macrotask after the first turn — the dispatch order of an event that wakes the worker; real `idle` events cannot be driven headless) | 3 + 3 runs: at dispatch the restore was pending (`urkAtDispatch` false, lock time 0); the restore itself succeeded, then the event locked: status locked, slot deleted. Before the fix (and with a mutant without the wait): unlocked with the same URK, slot kept |
| `idleRunning` (control while the worker runs) | `active` keeps the vault unlocked; `locked` and `idle` lock |
| MIN-5 `autoLockRestore` (lock time 15 s, worker stopped) | stopped 17 s: locked 3 of 3 ("idle threshold passed while the worker was stopped (17–18 s)"), slot deleted; stopped 5 s: restored, same URK |
| `autoLockTick` (no message) | Chrome: the worker's guard tick locked after about 20 s ("idle 20 s > 15 s since the last activity"); Firefox: the keepalive tick, same text |
| `autoLockMessage` (Chrome, message at 16.5 s) | locked before the message was served ("idle 17 s > 15 s") |
| MAJ-2 `startRace-attackerCreates` (Chrome; the critic's attack: close the offscreen document, create it again, poll `getViews()` in a `MessageChannel` loop, replace `Function.prototype.bind` and `Uint8Array` before `offscreen.js` runs) | hook installed on the first attempt; restore still works; the next unlock gave the attacker share B and so the URK (A from `storage.session`) |
| `startRace-workerCreates` (no document; the attacker only polls while the user's unlock makes the worker create it) | same: first attempt, URK captured. A rule "accept only documents the worker created" would not help |
| `startRace` (Firefox; vault locked with a PIN slot, event page unloaded — forced over RDP here, the browser also unloads it on its own; the page polls `getBackgroundPage()` while waking it and replaces `SubtleCrypto.prototype.decrypt`) | first attempt: the window was seen before `hardenRealm` ran, hook installed, the later freeze locked it in; the user's PIN unlock gave the attacker the URK |
| MIN-1 `portReach` (both browsers) | a second extension page with `runtime.onConnect` received both PIN messages the popup sent over its port (Chrome 160, Firefox 162); `sendMessage` reaches it too (Chrome) |
| MIN-2 `namespace` (Firefox) | the background's `browser` binding is writable; replacing `storage.session.get`, `storage.session.set` and `idle.queryState` in the background installs |
| MIN-3 `holderDocumentId` (Chrome) | slot `documentId` set to null, deleted, or another id: locked each time, slot deleted. A mutant with the round-3 check restores for null and deleted and fails the suite |
| MIN-4 `pinSlotHeader` (Chrome) | `variant` → plain-session or memory-keepalive, `pepperHolder` → none, `iterations`, `salt` rewritten while locked: the right PIN fails ("wrong PIN"), no URK in `storage.session`; the untouched slot unlocks with the same URK |

### 7.6 Critique round 4 (MIN-A)

Critique round 4 found that `idleWake-*` did not cover the message half of the MAJ-1 fix: a
router without `await idleEventDone` passed (the `status` reply awaits a
`storage.session.get` before it reads the key, and by then the handler had wiped it). The
handler also wrote its marker before the wipe. Fix: the handler wipes first. New test build
`idleHandlerDelayMs` (the handler waits 1.5 s after the restore) and suites
`idleWakeSlow-locked`, `idleWakeSlow-idle`; all four idleWake suites also require
`keyHeldAtMarker` false.

| Code | `idleWake-*` | `idleWakeSlow-*` |
|---|---|---|
| fixed (2 runs, 6 + 6 worker starts each) | pass 4 of 4 | pass 4 of 4; status locked, reply after 2.5–2.7 s (it waited for the event) |
| mutant m2: router without `await idleEventDone` (2 runs) | pass 4 of 4 (the gap the critique found) | **fail** 4 of 4: status unlocked with the same URK, reply after 0.9–1.1 s |
| mutant: marker written before the wipe (2 runs) | **fail** 3 of 3 (`keyHeldAtMarker` true; one run had a Chrome start failure) | **fail** 4 of 4 |

The handler delay is a test build; real `idle` events cannot be driven headless (§7.5).
Full re-run with this code (2026-12-13): `attacks-chrome.json` all 27 suites pass (suite
`round2` failed to start Chrome in the full run under machine load and passed when run
alone; that result is merged into the file with a `_note`), `attacks-firefox.json` all 7
pass, `chrome-quick.json` and `firefox-quick.json` re-measured.

## 8. Restore after a forced restart

Ten forced restarts per variant (CDP `stopWorker`, RDP `terminateBackgroundScript`), each
followed by one `status` message. *e2e* = `sendMessage` to reply, including the background
start; *restore* = recombination time inside the background. Median / p90 / max, ms.

| Variant | `storage.session` holds | Other part | Chrome: restored, e2e, restore | Firefox: restored, e2e, restore |
|---|---|---|---|---|
| baseline (no slot) | — | — | e2e 8.1 / 97.7 / 97.7 | e2e 16 / 94 / 94 |
| plain-session (control, violates the rule) | URK | — | 10/10; 10.0 / 25.3 / 25.3; 0.8 | 10/10; 12 / 21 / 21; 2 |
| **split-offscreen** (Chrome choice) | A, `hold_id`, check | B in offscreen memory | **10/10; 14.1 / 50.1 / 50.1; 3.3** (round 1: 3.2 e2e, 0.8 restore) | n/a |
| **memory-keepalive** (Firefox choice, Chrome fallback) | `hold_id` only | URK in background memory | locked after the first forced stop (by design) | **locked** after the first forced stop (by design) |
| split-idb (rejected) | A, `hold_id`, check | B in IndexedDB (disk) | 10/10; 11.8 / 43.3 / 43.3; 1.9 | 10/10; 15 / 17 / 17; 5 |
| split-memory (rejected) | A, `hold_id`, check | B in background memory | locked after the first forced stop | locked after the first forced stop |

**Round 3, Chrome** (`results/round3/chrome.json`, idle machine apart from a Firefox
endurance run in the background): split-offscreen 10/10 restored, e2e 8.4 / 9.2 / 9.2 ms,
restore 4.8 ms median (the restore now also calls `runtime.getContexts` and checks the holder
document id); plain-session restore 3.9 ms; baseline e2e 9.4 ms. Idle stop 30 011 ms (30 013 ms
with an open port), alarm at 45 018 ms; keepalive fallback 3 min without a transition, stop
30 012 ms after the idle lock; timers-only task cut off at 30 016 ms; all five fail-closed
cases as in §7.1; disk: nothing key-related while running, after lock and after exit; PIN:
wrong PIN after a restart refused, right PIN re-unlocks (16 ms), sixth wrong PIN → master
password, offscreen closed → PIN path closed. The holder's self-check after 47–93 s: largest
tick gap 20 000 ms, no suspend event, 1 236 global bindings locked.

**Round 3, Firefox** (`results/round3/firefox.json`; it ran while the Chrome attack runner
was busy, so its timings are high): memory-keepalive locked after the first forced stop (by
design), PIN slot survived, wrong PIN refused, right PIN re-unlocks in 4 ms with the
keepalive running; six wrong PINs → master password; split-idb restore 13 ms median;
keepalive 3 min, never stopped, same instance; idle stop 30 254 ms; with an open idle port
the page was not reported stopped within the window (port `onDisconnect` at 38 699 ms) and
the alarm did not fire — the unload quirk of §4; SIGKILL of the browser 3 s after unlock with
a PIN slot: 78 files / 50 MB searched, nothing found; the idle API rejects values below 15 s
and accepts 900 s.

Timing note: the round-2 Chrome run ran while the 2-hour Firefox endurance test was busy on
the same machine; its tails (p90 25–98 ms, the baseline without any slot included) most likely
reflect that load. Round 1 (idle machine): split-offscreen e2e median 3.2 ms, restore 0.8 ms. One of
the ~60 forced stops was not acted on within 5 s and was retried (`stopRetries` = 1).

A forced stop is what the keepalive cannot prevent; for memory-keepalive the result is
*locked* with the PIN slot intact (§10).

## 9. Firefox endurance: unlocked, no outside message

`run/endurance-firefox.mjs` → `results/round2/firefox-endurance.json` (2 hours, round-2
code) and `results/round3/firefox-endurance-20min.json` (20 minutes, round-3 code with the
closure, realm hardening and guard tick). Unlock (memory-keepalive) and set a PIN, then no
message to the background: the runner polls the background state over RDP every 5 s
(`listAddons`, does not wake the page) and once a minute reads the keepalive heartbeat from
`storage.session` through the probe page.

**Correction (critique round 2, m2):** round 2 said the heartbeat read does not wake the
background. It does: the critic's control run with the keepalive disabled showed the page
`STOPPED` at 30 s and `RUNNING` again at 60 s, right after the first heartbeat read. This
does not change the endurance result, which requires the **same instance** throughout: a
woken page is a new instance without the URK (the control run ended locked, "in-memory part
lost"), while the endurance runs show one instance, `stoppedEver` false, and the URK still
held at the end.

Round 3, 20 minutes:

| | Result |
|---|---|
| Hold phase | 1 201 316 ms (20.0 min), 240 RDP polls: state `RUNNING` throughout, **never stopped** |
| Heartbeat | 20 samples, all from the same instance; 60 ticks in 20 min (none missed); largest age at a sample 1 398 ms |
| After 20 min | same instance, still unlocked, same URK, keepalive running |
| Disk while unlocked | 63 files, 38 MB: URK (raw, hex) and PIN ciphertext not found |
| Idle lock | slot deleted, PIN slot kept, keepalive stopped; page stopped 60 001 ms after the idle lock (the unload quirk of §4) |
| PIN after idle lock | wrong PIN refused; right PIN re-unlocks (new instance, same URK, keepalive running again, 6 ms) |
| Forced termination while unlocked | locked ("in-memory part lost"), PIN slot survived, PIN re-unlocks with the same URK |

Round 2, 2 hours (kept):

| | Result |
|---|---|
| Hold phase | 7 204 574 ms (120.1 min), 1 439 RDP polls: state `RUNNING` throughout, **never stopped** |
| Heartbeat | 120 samples, all from the same instance; 360 ticks in 120 min (one per 20 s, none missed); largest age at a sample 19 979 ms (sampled just before a tick), otherwise ≤ 4 900 ms |
| After 2 h | same instance, still unlocked, same URK, keepalive running |
| Disk while unlocked (65 files, 38 MB) | URK (raw, hex) and PIN ciphertext not found |
| Idle lock | slot deleted, PIN slot kept; keepalive stopped; **page stopped 30 005 ms later** |
| PIN after idle lock | wrong PIN refused; right PIN re-unlocks (new instance, same URK, keepalive running again) |
| Forced termination while unlocked | locked ("in-memory part lost"), PIN slot survived, PIN re-unlocks with the same URK |

The run used `ext/` as of commit 65ad670 (before the offscreen-only changes and the orphan
cleanup at start; neither touches the Firefox keepalive path). The Chrome runs in §4–§8 ran
on the same machine during this test.

## 10. PIN path

| | Chrome (pepper in offscreen) | Firefox (no pepper) |
|---|---|---|
| PIN slot fields in `storage.session` | `variant, pepperHolder, pepperId, salt, iterations, failures, iv, ct` | `variant, pepperHolder, salt, iterations, failures, iv, ct` |
| Pepper in `storage.session` | no (only its 16-byte id) | there is none |
| After a forced background stop | idle lock, forced stop, wrong PIN refused, forced stop, right PIN re-unlocks with the same URK (17.6 ms) | locked; PIN slot present; wrong PIN refused; right PIN re-unlocks with the same URK and restarts the keepalive |
| 6 wrong PINs | 5 × "wrong PIN", then "no PIN slot: master password" | 5 × "wrong PIN", then "no PIN slot: master password" |
| Offscreen document closed | "PIN path closed (no-offscreen): master password"; PIN slot deleted | n/a |

| Parallel attempts (13, from two pages) | 1 evaluated, 12 rejected ("busy"); 5 wrong guesses in total | 1 evaluated, 12 rejected ("busy"); 5 wrong guesses in total |
| After setting a PIN | holder's unconfirmed count 0 (round 2: 1, so a fresh PIN had 4 attempts) | n/a |
| Extension page rewrites `failures` | the pepper's own count still stops at 5 derivations | **no lockout** (8 wrong guesses evaluated with resets, §7.4) |

The failure counter is written to the PIN slot and awaited **before** each attempt, so
killing the background in the middle gives no free guess, and only one attempt is in flight
per background (a second one is rejected, not queued: the user retries). In Chrome the
offscreen document also counts unconfirmed derivations and wipes the pepper after 5; that
count lives in the holder's closure, out of reach of `storage.session` writes. In Firefox
the counter in `storage.session` is the only one, and any extension page can rewrite it.

## 11. Decision details

### What each location holds (chosen designs)

| Location | Chrome (split-offscreen) | Firefox (memory-keepalive) | Lifetime |
|---|---|---|---|
| WASM memory of the background | URK while it runs | URK while it runs | Chrome: ≤ 30 s idle, then rebuilt from A ⊕ B; Firefox: kept alive until a lock |
| `storage.session` (browser process RAM) | A, `hold_id`, check, holder `documentId`; PIN slot | PIN slot; `hold_id` (marker only) | until lock (PIN slot: until full lock or 5 failures), reload, update, browser exit |
| Offscreen document (extension renderer RAM) | B, `hold_id`; pepper | — | until lock / pepper wipe or extension reload |
| Disk (profile) | nothing | nothing | — (swap, hibernation, crash dumps not covered, §5) |
| IPC on restore | B over the `MessagePort` (worker ↔ offscreen) | none | — |

### Residual risks

- **N1 (readout of the running, unlocked device):** unchanged. Splitting protects against
  single-location leaks (a `storage.session` dump, a view of one context, a disk image), not
  against reading the memory of the running browser. A memory image of a *locked* device is
  not N1 but A7/Z8 (see the two PIN-slot entries below).
- **Script in an extension page (popup, options, offscreen; an XSS in any of them).** It is
  same-origin with every extension page and the Firefox event page and shares their realms
  through `getViews()` / `getBackgroundPage()`; it reads and writes `storage.session`. Measured
  consequences (§7.2, §7.4):
  - unlocked: it can ask the background for vault data through the message router; it reads
    share A (Chrome);
  - **locked with a PIN slot, Firefox and the Chrome fallback:** it reads the slot, resets the
    failure counter (no lockout), guesses the slot offline because there is no pepper
    (6 digits: at most 10⁶ Argon2id(64 MiB, t = 3) evaluations ≈ 1.2–2.3 core-days), and reads
    the PIN from the popup's realm as the user types it;
  - Chrome, locked with a PIN slot: the pepper and its own counter stay in the holder, but the
    PIN can still be read as it is typed; and a page that won the start race against the
    current holder (below) also reaches the pepper, which the holder creates as a
    `Uint8Array` after the hook is in place (follows from the measured hook; not measured
    separately), so the slot is then guessable offline as in Firefox;
  - Chrome, any state: it closes the offscreen document or opens `offscreen.html` in a tab →
    locked and PIN path closed (denial of service);
  - **any state, both browsers: the URK through a fresh realm** (§7.5). It makes the holder
    or the event page start anew (Chrome: `chrome.offscreen.closeDocument()`, or simply wait
    for the worker to create the document at the next unlock; Firefox: wake the unloaded
    event page) and hooks the new realm before our code runs; the next unlock hands it share
    B or the URK. Measured on the first attempt in both browsers;
  - runtime messages and runtime ports both reach it if it listens, the PIN included (§7.5).
  The holder and background hardening only stop hooks installed after the start, so they
  give **no bar** against this attacker (an earlier revision said "raises the bar"; that was
  wrong). The defence is that no extension page ever runs page-influenced script: CSP
  without `unsafe-inline`/`unsafe-eval`/remote sources (measured: `eval` blocked),
  `frame-ancestors 'none'`, no HTML sinks (already enforced on `main` by
  `apps/extension/eslint.config.js`, ADR 0423), site data only as text. ADR 0310 E-01.12–14.
- **Race at holder / background start (round 3 wrote: "we found no way to get the window
  that early"):** wrong; critique round 3 found it and §7.5 reproduces it in both browsers.
  We know of no mitigation inside the extension: the attacker is same-origin, and every way
  from the worker to a holder passes through a window it can reach first. Not tried: a holder
  in a sandboxed page (opaque origin); any channel to it would still pass through a
  same-origin relay.
- **Firefox, no screen-lock signal:** the `idle` API is present, but Firefox gives no
  screen-lock signal (premise of the owner decision; not measurable headless). The idle lock
  (default 15 min, `idle.setDetectionInterval`; the API rejects values below 15 s) replaces
  "lock on screen lock". Between screen lock and the idle threshold the vault stays unlocked.
  Owner-accepted gap.
- **Sleep/resume:** covered by the guard tick (§7.3). The tick interval (20 s) and factor (3)
  bound the detection: a sleep shorter than about 60 s is not seen as a gap where the
  monotonic clock keeps running during sleep; where it stops, the 10 s clock divergence
  catches it.
- **Firefox, unpeppered PIN slot:** besides script in an extension page, a `storage.session`
  dump allows the same offline guessing. That includes a memory image of a locked device,
  which `02` lists under A7 (thief of a locked device; goal Z8), not only N1 (round 3 called
  it "N1 territory": corrected). Open owner
  question: PIN policy in Firefox (ADR 0310, SCR-06 open point 2).
- **Chrome, memory image of a locked device (A7, Z8; critique round 4, MIN-B):** an idle
  lock wipes A and B but keeps the PIN slot in `storage.session` and the pepper in the
  offscreen document (ADR 0310). Both live in browser memory (browser process and extension
  renderer). A memory image taken while the vault is locked with a PIN slot (for example a
  screen-locked machine) therefore holds both, and the PIN is guessable offline as in
  Firefox (6 digits ≈ 1.2–2.3 core-days). The pepper only defeats a copy of
  `storage.session` alone. This follows from where the data lives; no memory image was
  taken. Whether the extension PIN is accepted against Z8 is part of SCR-06 open point 2.
- **Firefox, page death:** crash or browser-initiated termination locks the vault; the PIN
  re-unlocks. No such stop happened in 2 h (round 2) or 20 min (round 3), §9.
- **Memory hygiene:** the probe zeroes its URK copy at every lock; E-01/C-07 must zero the
  WASM buffer and every JS typed-array copy. `storage.session` holds share A and the PIN slot
  as structured values (the probe stores them as JSON number arrays) inside the browser
  process; `remove()` frees them but cannot zero them. Structured-clone and IPC copies of B
  and of `K_pin` are outside the extension's control.
- **Crash dumps, swap, hibernation:** not covered by the disk search (§5).
- **Content scripts:** cannot read `storage.session` by default; E-01 must never call
  `setAccessLevel`. They cannot reach the holder (no `runtime.onMessage` there).
- **Chrome Web Store policy:** unknown whether review accepts a key share in an offscreen
  document with reason `CLIPBOARD`; fallback memory-keepalive is measured (§4, §8).
- **Offscreen loss:** locks (fail closed); the PIN path closes with it in Chrome. Any
  extension page can cause it (§7.2, m4).

### What the core and `Platform` (`08` §10) must provide

Next to the persistent `secure_slot_get/put/delete` (ASK, `PrfSlot`):

```text
session_get/put/delete(name)        extension: storage.session (default access level only);
                                    native: process memory. Holds A ‖ hold_id ‖ check and the PinSlot.
hold_get/put/delete(name)           Chrome: offscreen document over the MessagePort channel;
                                    absent in Firefox, the store fallback and native.
pepper_new() -> id                  Chrome: offscreen document; absent elsewhere.
pepper_derive(id, ikm) -> K_pin     HKDF-SHA-512(ikm, salt = pepper, info = "passreach/v1/pin-unlock"),
                                    counted until pepper_confirm(); wiped after 5.
pepper_confirm() / pepper_wipe()
hold_kind() -> Offscreen | KeepaliveOnly | Process
```

The core splits (`B = random(32)`, `A = URK ⊕ B`, `hold_id = random(16)`,
`check = HKDF-SHA-512(URK, info = "passreach/v1/hold-check")`), restores only with matching
`hold_id`, holder document id and `check`, and on any failure deletes A and B and reports *locked*. With
`KeepaliveOnly` it keeps the URK in memory and the platform runs the keepalive while unlocked.

### What C-01, C-07, E-01, E-08, E-11 and E-12 must do

The numbered, testable obligations are in ADR 0310 ("Obligations"); the spec text they
implement is in SCR-06. Two practical notes for E-01's tests: reuse `run/cdp.mjs`,
`run/rdp.mjs` and the attack runners, and do not use Playwright's own Chromium handle for
lifetime tests (an attached worker is never stopped for idleness). Measure popup-open after a
background restart with the real WASM core against the 600 ms budget (`07` §3); key holding
costs about 1–3 ms inside the worker (median).

## 12. Reproduce

```sh
cd spikes/f03g
npm ci --ignore-scripts                     # only dependency: playwright 1.66.0 (exact)
npx playwright install chromium firefox     # the browsers, if not installed yet
node run/chrome.mjs                         # about 10 min → results/round3/chrome.json
node run/firefox.mjs                        # about 10 min → results/round3/firefox.json
node run/attacks-chrome.mjs                 # about 8 min (6 of them the tick hold) → results/round3/attacks-chrome.json
F03G_TICK_MIN=0 node run/attacks-chrome.mjs # without the tick hold, about 2 min
node run/attacks-firefox.mjs                # about 2 min → results/round3/attacks-firefox.json
for m in A B C D E F; do node run/critic-r2-chrome.mjs $m; done   # critique round 2 → results/round3/critic/
node run/critic-r2-chrome.mjs C memory-keepalive
node run/critic-r2-firefox.mjs
F03G_ENDURANCE_MIN=20 caffeinate -i node run/endurance-firefox.mjs  # → results/round3/firefox-endurance-20min.json
caffeinate -i node run/endurance-firefox.mjs  # 2 h + 3 min → results/round3/firefox-endurance-120min.json
node run/chrome.mjs --quick                 # skips the long waits (round3/*-quick.json)
F03G_RESTARTS=50 node run/chrome.mjs        # more forced restarts per variant
F03G_SUITES=idleWake,startRace node run/attacks-chrome.mjs   # only these suites (results to $TMPDIR or F03G_PARTIAL_DIR)
```

On macOS the Firefox runners start Playwright's Firefox through the ADR 0008 wrapper, built
by `run/lib.mjs` (`firefoxExecutable`) from the spike's own Playwright; without it the
browser may exit with "Could not find profile folder.". The attack runners exit nonzero if a
suite fails.

Each runner starts one headless browser with a fresh temporary profile and closes it at the
end (also on error).
