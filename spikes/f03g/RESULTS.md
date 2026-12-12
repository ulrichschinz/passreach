# Spike F-03g (BX-1): key holding in the extension across background restarts — results

Date: 2026-12-12, revised after security critique round 1. Decision note:
`docs/adr/0310-extension-key-holding.md`.
Raw data: `results/round2/` (this revision) and `results/round1/` (first run, kept for
comparison; its variant choices are superseded). Every number below is taken from these
files, produced by the commands in §12.

## 1. Outcome

| | Chrome (MV3 service worker) | Firefox (MV3 event page) |
|---|---|---|
| Chosen design | **split-offscreen**: share A in `storage.session`, share B in the offscreen document, reached only over a point-to-point channel | **memory-keepalive**: URK only in event-page memory; an extension API call every 20 s while unlocked |
| No single location holds the URK in plaintext | yes | yes, apart from the running background itself (where the core needs it) |
| Idle stop of the background does not lock | yes (restore) | yes (the page is not stopped: 2 h without a stop, §9) |
| Forced stop / crash of the background | restores (10/10) | **locks**; PIN re-unlocks (PIN slot survives) |
| Anything key-related on disk | no | no (also not after SIGKILL of the browser) |
| PIN slot | `storage.session`, pepper only in the offscreen document | `storage.session`, no pepper (spec design) |
| Store fallback | memory-keepalive, as Firefox | — |
| Known gap | script in an extension page reads share A (and can ask the background anyway) | no screen-lock signal: idle lock instead; script in an extension page reaches the event page |

The critique's proof scripts no longer break the Chrome design (§7). Firefox has no
screen-lock signal; the idle lock replaces it (accepted, §10).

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
time. Not covered: OS swap and hibernation files, crash dumps.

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

## 7. Attacks (Chrome; critique round 1 and follow-ups)

`run/attacks-chrome.mjs` → `results/round2/attacks-chrome.json`. The critique's own scripts
were also run unchanged except for import paths and the renamed oracle fields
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
| Read `storage.session` from an extension page | share A | share A, `hold_id`, check (**known gap**) |

Fail-closed cases from `run/chrome.mjs` (each: unlock, tamper, forced worker stop):

| Tamper | Result | Slot left in `storage.session` | B left in offscreen |
|---|---|---|---|
| share A replaced | locked ("check value mismatch") | no | no |
| share B replaced in the offscreen document | locked ("check value mismatch") | no | no |
| `hold_id` replaced in the offscreen document | locked ("hold id mismatch") | no | no |
| offscreen document closed | locked ("share B unavailable") | no | — |
| slot removed from `storage.session` | locked ("no slot") | — | no (orphan cleanup) |

## 8. Variants: restore after a forced restart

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

Timing note: the round-2 Chrome run ran while the 2-hour Firefox endurance test was busy on
the same machine; its tails (p90 25–98 ms, the baseline without any slot included) most likely
reflect that load. Round 1 (idle machine): split-offscreen e2e median 3.2 ms, restore 0.8 ms. One of
the ~60 forced stops was not acted on within 5 s and was retried (`stopRetries` = 1).

A forced stop is what the keepalive cannot prevent; for memory-keepalive the result is
*locked* with the PIN slot intact (§10).

## 9. Firefox endurance: 2 hours unlocked, no outside message

`run/endurance-firefox.mjs` → `results/round2/firefox-endurance.json`. Unlock
(memory-keepalive) and set a PIN, then for 120 minutes no message to the background: the
runner polls the background state over RDP every 5 s and reads the keepalive heartbeat from
`storage.session` every minute through the probe page (neither wakes the background).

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

The failure counter is written to the PIN slot **before** each attempt, so killing the
background in the middle gives no free guess. In Chrome the offscreen document also counts
unconfirmed derivations and wipes the pepper after 5.

## 11. Decision details

### What each location holds (chosen designs)

| Location | Chrome (split-offscreen) | Firefox (memory-keepalive) | Lifetime |
|---|---|---|---|
| WASM memory of the background | URK while it runs | URK while it runs | Chrome: ≤ 30 s idle, then rebuilt from A ⊕ B; Firefox: kept alive until a lock |
| `storage.session` (browser process RAM) | A, `hold_id`, check; PIN slot | PIN slot; `hold_id` (marker only) | until lock (PIN slot: until full lock or 5 failures), reload, update, browser exit |
| Offscreen document (extension renderer RAM) | B, `hold_id`; pepper | — | until lock / pepper wipe or extension reload |
| Disk | nothing | nothing | — |
| IPC on restore | B over the `MessagePort` (worker ↔ offscreen) | none | — |

### Residual risks

- **N1 (readout of the running, unlocked device):** unchanged. Splitting protects against
  single-location leaks (a `storage.session` dump, a view of one context, a disk image), not
  against reading the memory of the running browser.
- **Firefox, no screen-lock signal:** the `idle` API is present (`queryState` returned
  `active`, `setDetectionInterval` exists), but Firefox gives no screen-lock signal (premise of
  the owner decision; a real screen lock cannot be produced in a headless run, so this is not
  measured here). The idle lock (`idle.setDetectionInterval`, E-01 default 60 s) replaces
  "lock on screen lock". Between screen lock and the idle threshold the vault stays unlocked.
  Owner-accepted gap.
- **Firefox, unpeppered PIN slot:** a `storage.session` dump (browser-process RAM, so N1
  territory) allows offline guessing of the PIN against Argon2id. Same as the spec design;
  Chrome adds the pepper.
- **Firefox, page death:** crash or browser-initiated termination locks the vault; the PIN
  re-unlocks. No such stop happened in 2 h (§9).
- **Script in an extension page (XSS):** reads share A; in Firefox reaches the event page's
  window (`getBackgroundPage()`; the URK itself is not a global); in both can ask the
  background for vault data. The Chrome hardening keeps share B out of its reach, but the
  boundary is the extension CSP and the message router (E-01).
- **Race at offscreen creation:** the holder runs as the first classic script during parsing.
  A page that obtains the window before that script runs could still hook the realm; we found
  no way to get the window that early, but did not prove it impossible. E-01 creates the
  document before the first unlock and keeps it.
- **Content scripts:** cannot read `storage.session` by default; E-01 must never call
  `setAccessLevel`. They cannot reach the holder any more (no `runtime.onMessage` there).
- **Chrome Web Store policy:** unknown whether review accepts a key share in an offscreen
  document with reason `CLIPBOARD`; fallback memory-keepalive is measured (§4, §8).
- **Offscreen loss:** locks (fail closed); the PIN path closes with it in Chrome.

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
`hold_id` and `check`, and on any failure deletes A and B and reports *locked*. With
`KeepaliveOnly` it keeps the URK in memory and the platform runs the keepalive while unlocked.

### What E-01 / E-08 must implement

1. Unlock: fresh split at every unlock (Chrome); create the offscreen document (reason
   `CLIPBOARD`, honest justification) before writing B. Firefox and the store fallback: start
   the keepalive (an extension API call every 20 s; 25 s is the limit).
2. Background start: restore before handling any message (one promise awaited in the
   router). Anything missing or mismatched: delete A, B, report *locked*. No A: wipe any B.
3. Channel: worker → offscreen only via `clients.matchAll({ includeUncontrolled: true })` +
   `Client.postMessage` with a `MessagePort`; secrets as `Uint8Array`, transferred, wiped
   after use. No `runtime.onMessage` in the offscreen document.
4. Offscreen holder: classic script, first element in `<head>`, inside a closure; freeze the
   realm's intrinsics before installing the listener; first capturing listener with
   `stopImmediatePropagation`; accept only `isTrusted` events from our origin whose `source`
   is a `ServiceWorker` with our worker's `scriptURL`.
5. Lock (idle, system lock in Chrome, browser start, manual): delete A and B, stop the
   keepalive, wipe WASM memory. Idle lock keeps the PIN slot; full lock removes it and wipes
   the pepper. Idle detection via the `idle` API and stored timestamps (timers die with the
   background). Never rely on the background unloading.
6. PIN (E-08): slot in `storage.session`; pepper only in the offscreen document (Chrome),
   none otherwise; count the failure before each attempt; 5 failures delete the slot. Send
   the PIN over a `runtime.Port`, never `runtime.sendMessage` (a broadcast).
7. Never call `storage.session.setAccessLevel`.
8. Long work (sync, Argon2id) must call an extension API at least every ~25 s or be split.
9. Tests (reuse `run/cdp.mjs`, `run/rdp.mjs`, `run/attacks-chrome.mjs`): forced worker stop
   keeps Chrome unlocked; forced event-page stop locks Firefox and the PIN re-unlocks; every
   tamper case gives *locked* with nothing left; the attack runner finds no share B; the disk
   search with the real core finds nothing; the 2-hour Firefox keepalive run before release.
   Do not use Playwright's own Chromium handle for lifetime tests.
10. Measure popup-open after a background restart with the real WASM core against the 600 ms
    budget (`07` §3); key holding costs about 1–3 ms inside the worker (median), 3–14 ms end to end of it.
11. Firefox settings text (E-11): name the missing screen-lock signal and the idle threshold.

## 12. Reproduce

```sh
cd spikes/f03g
npm ci --ignore-scripts                     # only dependency: playwright 1.66.0 (exact)
npx playwright install chromium firefox     # the browsers, if not installed yet
node run/chrome.mjs                         # about 10 min → results/round2/chrome.json
node run/firefox.mjs                        # about 10 min → results/round2/firefox.json
node run/attacks-chrome.mjs                 # about 10 s   → results/round2/attacks-chrome.json
caffeinate -i node run/endurance-firefox.mjs  # 2 h + 3 min → results/round2/firefox-endurance.json
F03G_ENDURANCE_MIN=3 node run/endurance-firefox.mjs   # short check
node run/chrome.mjs --quick                 # skips the long waits (round2/*-quick.json)
F03G_RESTARTS=50 node run/chrome.mjs        # more forced restarts per variant
```

Each runner starts one headless browser with a fresh temporary profile and closes it at the
end (also on error).
