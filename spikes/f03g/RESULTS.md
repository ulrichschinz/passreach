# Spike F-03g (BX-1): key holding in the extension across background restarts — results

Date: 2026-12-12. Decision note: `docs/adr/0310-extension-key-holding.md`.
Raw data: `results/chrome.json`, `results/firefox.json` (one full run each, produced by the
commands in §8; every number below is taken from these files).

## 1. Outcome

| | Chrome (MV3 service worker) | Firefox (MV3 event page) |
|---|---|---|
| Chosen variant | **split-offscreen**: share A in `storage.session`, share B in the offscreen document | **split-idb**: share A in `storage.session`, share B in IndexedDB |
| No single location holds the URK in plaintext | yes | yes |
| A background restart does not lock | yes (10/10 forced restarts, idle stop, alarm wake-up) | yes (10/10 forced restarts, idle stop, alarm wake-up) |
| Anything key-related on disk | no | **share B, while unlocked** |

Both browsers meet the rule. Firefox meets it only with one half on disk: no memory-only
place in Firefox outlives the event page except `storage.session` itself (§5). A
Firefox design that keeps everything off disk *and* survives a restart is not reachable;
the coordinator should decide whether the owner must see this (`05` §2.4).

## 2. Setup

- Chrome for Testing 160.0.8195.19 and Firefox 162.0 (the builds pinned by Playwright
  1.66.0), headless, macOS (arm64), fresh temporary profile per run.
- The probe extension in `ext/` uses the same `background.js` in both browsers. It runs as an MV3
  service worker in Chrome and as an MV3 event page in Firefox. The other parts are an
  offscreen document (Chrome only), a probe page that plays the popup, and a content script.
  The URK is a random 32-byte stand-in; the background variable `urk` stands in for WASM
  memory.
- **Chrome is driven over raw CDP** (`run/cdp.mjs`), not through Playwright. Playwright
  auto-attaches to every service-worker target, and a worker with an attached DevTools session
  is never stopped for idleness: measured, it was still running after 45 s under Playwright.
  The runner attaches only to the probe tab. It watches the worker through the
  `ServiceWorker` domain and target discovery, which do not attach to the worker, and
  forces stops with `ServiceWorker.stopWorker`. It installs the extension with
  `Extensions.loadUnpacked`, which needs `--enable-unsafe-extension-debugging`. With
  `--load-extension`, `runtime.reload()` removed the extension from this build.
- **Firefox:** Playwright only starts the browser. The add-on is installed as a temporary
  add-on over the Remote Debugging Protocol (`run/rdp.mjs`, as `web-ext` does), because
  Playwright's Firefox ignored add-ons placed in the profile's `extensions/` directory (as XPI
  and as proxy file). The probe tab is driven over RDP too, because Playwright cannot open
  `moz-extension://` pages: `NS_ERROR_NOT_AVAILABLE`, and from page script "Access … denied".
  The runner reads the background status from RDP `listAddons`, which does not wake the
  page. It forces unloads with `terminateBackgroundScript`, the action behind
  about:debugging's "Terminate background script" button. The idle unload is measured with
  the default `extensions.background.idle.timeout` (30 s).

## 3. Background lifetime: what survives

| | Chrome 160 | Firefox 162 |
|---|---|---|
| Idle until stopped (last event → stopped) | **30 002 ms** | **30 209 ms** (polled every 250 ms) |
| …with an idle open `runtime.Port` from an extension page | 30 008 ms; port `onDisconnect` at 30 006 ms | 30 225 ms; port `onDisconnect` at 29 986 ms |
| Task using timers only (60 s, no API calls) | cut off: worker stopped at 30 016 ms, task never finished | cut off: stopped at 30 142 ms, never finished |
| Task calling `storage.session.get` every 10 s (60 s) | completed, worker not stopped | completed, page not stopped |
| `"persistent": true` in MV3 | — | rejected ("Property "persistent" is unsupported in Manifest Version 3"); page unloaded after 30 131 ms |
| Globals after restart | lost (counter 1 → 0) | lost (counter 1 → 0) |
| `storage.session` after restart | kept | kept |
| Alarm set before the stop (45 s) | fired at 45 007 ms and started a new worker instance | fired at 45 002 ms, new instance |
| `runtime.onSuspend` | not checked | fired before unload (record written) |
| `runtime.getContexts` reflects the stop | yes (`BACKGROUND` disappears) | yes |
| Offscreen document across worker stops | stays (same instance, 92 s uptime over two idle stops) | — (does not exist) |

Not measured: the 5-minute limit for a single event in Chrome (documented, not run).

## 4. `storage.session`

| | Chrome 160 | Firefox 162 |
|---|---|---|
| Quota | `QUOTA_BYTES` = 10 485 760; 10 chunks of about 1 MiB fit, the 11th failed ("Session storage quota bytes exceeded") | `QUOTA_BYTES` undefined; 10 chunks of about 1 MiB fit (10 485 575 bytes in use), the 11th failed (`QuotaExceededError`) |
| Content script, default | API present, read fails: "Access to storage is not allowed from this context." | `storage.session` **not present** in content scripts |
| `setAccessLevel(TRUSTED_AND_UNTRUSTED_CONTEXTS)` | supported; the content script could then read all keys, including the slot | not supported (function absent) |
| Back to `TRUSTED_CONTEXTS` | read denied again | — |
| Survives background restart | yes | yes |
| Survives extension reload (same version) | no (cleared; `onInstalled` reason `update`) | no (cleared; reason `update`) |
| Survives extension update (1.0.0 → 1.0.1) | no (cleared; reason `update`) | no (cleared; reason `update`) |
| Survives browser restart | no (see caveat) | no (see caveat) |
| Ever on disk | **never found** | **never found** |

Caveat on browser restart: neither installation method survives a restart. A CDP-loaded
unpacked extension in Chrome and a temporary add-on in Firefox are both gone afterwards.
Each was installed again from the same path, with the same ID, UUID and storage directories.
`storage.local` and IndexedDB data were still there, but this step cannot tell "browser
restarted" apart from "extension installed again". The documentation says both clear
`storage.session`.

**How "on disk" was checked:** `searchTree` in `run/lib.mjs` reads every regular file below
the profile directory: 177 files / 6.9 MB in Chrome, 66–70 files / 34–38 MB in Firefox.
It searches each file for each needle:
- strings as UTF-8 and as UTF-16LE;
- binary values as raw bytes;
- Firefox `mozLz4` files also in decompressed form.

The searches ran at four points: after the wrap-idb unlock, while running (5 s after the
writes), 5 s after lock, and after the browser had exited.

The needles were:
- a random marker in `storage.session`;
- the plain URK (hex) of the `plain-session` control, kept in `storage.session`;
- share A (hex);
- the URK of each IDB variant as raw bytes and hex;
- the wrap-idb ciphertext;
- positive controls: a marker in `storage.local` and one in IndexedDB.

Both positive controls were found in every search: Chrome `Local Extension Settings/<id>/000003.log`
and `IndexedDB/chrome-extension_<id>_0/…`; Firefox `storage/default/moz-extension+++<uuid>…/idb/*.sqlite`.
**No `storage.session` value was ever found, and no URK in any form.** Not covered: OS swap and
hibernation files, crash dumps, and a browser crash (the browsers were only closed normally).

What *is* on disk:

| Needle | Chrome 160 | Firefox 162 |
|---|---|---|
| Raw bytes of the non-extractable `CryptoKey` (wrap-idb), while it exists | **found** in the IndexedDB file | **found** in the IndexedDB sqlite file |
| Share B (split-idb) while unlocked | found | found |
| Share B 5 s after lock (deleted) | not found | **still found** |
| Share B after browser exit | not found | not found |
| The wrap-idb key 5 s after it was deleted | not found | not found |

So "non-extractable" protects only against export through the API, not at rest. In
Firefox, a deleted IndexedDB value can remain in the sqlite file for a while; in this run
it was gone after exit. That is one observation, not a guarantee.

## 5. Offscreen document (Chrome)

| | Result |
|---|---|
| Reason `AUDIO_PLAYBACK` | present at 25 s, **gone at 30 s** (polled every 5 s) |
| Reason `WORKERS` | present through 40 s |
| Reason `CLIPBOARD` | present through 40 s; with `CLIPBOARD`, the same instance stayed open through 92 s and two idle worker stops |
| Across forced worker stops (CDP) | stays: `OFFSCREEN_DOCUMENT` listed while the worker was stopped, in all 52 forced stops of the variant runs (the 10 baseline stops did not record contexts) |
| Across extension reload / update | gone |
| Process | runs in the extension's existing renderer process (1 extension process with and without it) |
| Answers only the worker | checks `sender.id` and `sender.url === chrome-extension://<id>/background.js` |

Not measured: whether the offscreen document survives a crash of the extension process,
and whether Chrome closes it under memory pressure. Either would kill the worker too;
the vault would then lock, which is fail-closed.

## 6. Variants: restore after a forced restart

Ten forced restarts per variant: CDP `stopWorker` in Chrome, RDP `terminateBackgroundScript`
in Firefox. Every restart is followed by one `status` message from the probe page.
- *e2e* is the time from `sendMessage` to the reply. It includes starting the background,
  which the message triggers.
- *restore* is the key-recombination time measured inside the background.
- "Baseline" is the same message with no slot at all.

Times are in ms, given as median / p90 / max.

| Variant | What `storage.session` holds | Where the other part lives | Chrome: restored, e2e, restore | Firefox: restored, e2e, restore |
|---|---|---|---|---|
| baseline (no slot) | — | — | e2e 2.8 / 3.7 / 3.7 | e2e 4 / 6 / 6 |
| plain-session (control, **violates the rule**) | the URK | — | 10/10; 3.5 / 5.0 / 5.0; 0.4 | 10/10; 6 / 7 / 7; 1 |
| **split-offscreen** (a), Chrome choice | share A | share B in offscreen memory | **10/10; 3.2 / 3.5 / 3.5; 0.8** | n/a |
| wrap-offscreen (b) | AES-GCM(URK) | non-extractable key in offscreen memory | 10/10; 5.5 / 6.9 / 6.9; 1.2 | n/a |
| wrap-idb (b') | AES-GCM(URK) | non-extractable key in IndexedDB (**its raw bytes on disk**) | 10/10; 7.0 / 8.5 / 8.5; 1.7 | 10/10; 10 / 12 / 12; 3 |
| **split-idb**, Firefox choice | share A | share B in IndexedDB (on disk) | 10/10; 4.9 / 6.2 / 6.2; 1.4 | **10/10; 13 / 18 / 18; 5** |
| wrap-memory (c) | AES-GCM(URK) | key in background memory only | **locked** after the first restart | **locked** after the first restart |
| split-memory (a)-Firefox | share A | share B in background memory only | **locked** after the first restart | **locked** after the first restart |

The idle stops in §3, the stop at 30 s and the alarm wake-up, also restored the vault, with
split-offscreen in Chrome and split-idb in Firefox. The resulting URK equalled the original
every time.

**Restore time against the 600 ms budget (`07` §3):** key holding costs about 1–5 ms inside the
background, and 3–18 ms end to end including the background start. **Not measured:** WASM
instantiation of the real core, rebuilding of the search index, and popup rendering. These
do not exist yet, and they will dominate the budget. E-01 must measure them with this
harness.

**Memory footprint:**
- **Chrome:** with the offscreen document and its share, the extension process went from
  116 400 KiB to 116 912 KiB RSS (+0.5 MiB), still one process. The offscreen document's JS
  heap was 2.0 MB used / 3.2 MB total right after creation and 0.85 MB / 1.6 MB after
  50 s. The browser's whole process tree went from 909 296 to 925 680 KiB (+16 MiB). That
  figure includes unrelated processes (GPU, network) and is not attributable.
- **Firefox:** nothing is added in memory (share B lives in IndexedDB). The whole tree was
  1 195 840 KiB RSS. The extension's content process could not be told apart from the tab
  process by its command line, so no per-process figure exists.

## 7. Decision details

### What each location holds (chosen variants)

| Location | Chrome | Firefox | Lifetime |
|---|---|---|---|
| WASM memory of the background | URK (while it runs) | URK (while it runs) | ≤ 30 s after the last event; then rebuilt from A ⊕ B |
| `storage.session` (browser process RAM) | share A, `hold_id`, check value | same | until lock, reload, update, browser exit |
| Offscreen document JS heap (extension renderer RAM) | share B, `hold_id` | — | until lock or extension reload |
| IndexedDB (disk) | nothing | share B, `hold_id` | until lock, which deletes it (may linger in sqlite, §4), or until the orphan cleanup at start |
| IPC on restore | share B (offscreen → worker) | none (same context) | — |

Neither half alone says anything about the URK: each share is uniformly random. Why the
split and not the AES wrap in the offscreen document (b): with (b), every restore sends the
plaintext URK from the offscreen document to the worker. Runtime messages are JSON, so the
URK becomes an immutable string in two JS heaps and passes through the browser process.
With the split, only B travels, and the URK exists only in the worker. The split also needs
no WebCrypto, and it is the same code in both browsers; only the holder of B differs.

### Residual risks

- **N1 (readout of the running, unlocked device):** unchanged. RAM holds the URK in the
  background, A in the browser process and B in the offscreen document or on disk. Splitting
  does not protect against someone who can read the memory of the running browser.
  It protects only against single-location leaks: a `storage.session` dump through
  a widened access level or an extension-page bug, a debugger view of one context, a disk
  image.
- **A7 / disk image (Firefox only):** share B lies in IndexedDB while unlocked, and after lock
  it may linger in the sqlite file. Alone it is useless; it yields the URK only together with
  share A, which is RAM-only. OS swap or a hibernation image from the same session could
  contain A, so that combination falls back to N1 and OS disk encryption (FileVault, LUKS).
  On a locked screen the vault must already be locked (`08` §10.1, auto-lock on system lock),
  so A is gone.
- **N4 (ASK on a stolen locked device):** unaffected by this design. The ASK must survive
  browser restarts, so it sits in `storage.local` in plaintext. There is no OS keychain in an
  extension, and no key exists before unlock. A thief with the disk has the ASK, and the
  master password is then protected only by Argon2id. This is the accepted non-goal N4; the
  `PrfSlot` does not change it. Share B in IndexedDB does not help such an attacker: it
  belongs to an unlock whose share A died with the session.
- **XSS in an extension page:**
  - Firefox: an attacker running script in an extension page can read A
    (`storage.session`) and B (IndexedDB), so the URK.
  - Chrome: the attacker can read A but not B; the offscreen document answers only the
    worker's URL.

  MV3's CSP is the main defence in both browsers.
- **Content scripts:** cannot read `storage.session` in either browser by default; E-01 must
  never call `setAccessLevel` (measured: after widening, a content script read the slot).
  Content-script messages sent with `runtime.sendMessage` also reach the offscreen
  document, so its sender check is load-bearing.
- **Chrome Web Store policy:** no policy text says whether review accepts a key share in an
  offscreen document whose reason is `CLIPBOARD`. Fallback: the Firefox holder (IndexedDB) in
  Chrome too, measured to work there (split-idb, 10/10). That would bring the Firefox residual
  to Chrome.
- **Offscreen loss:** if Chrome closes the document, the vault locks. This is fail-closed;
  not observed in this spike.

### What `Platform` (`08` §10) must provide

`secure_slot_get/put/delete` stays the **persistent** per-account slot (ASK, `PrfSlot`):
`storage.local` in the extension, OS keychain natively. Key holding across background
restarts needs **two more, separate** primitives, so that the core does the splitting
itself and every platform only stores bytes:

```text
session_get(name) / session_put(name, bytes) / session_delete(name)
    extension: storage.session, default access level only; native: process memory
    holds share A and the PinSlot (08 §10.1)
hold_get(name) / hold_put(name, bytes) / hold_delete(name)
    Chrome: offscreen document memory; Firefox: IndexedDB; native: process memory
hold_is_volatile() -> bool
    false in Firefox; lets the core and the UI say where B lives
```

The core does the splitting: `B = random(32)`, `A = URK ⊕ B`, `hold_id = random(16)`, and
`check = HMAC(URK, "passreach/v1/hold-check")`. It stores `A ‖ hold_id ‖ check` in the session
slot and `B ‖ hold_id` in the hold slot. On restore it recombines and accepts only if both
`hold_id` values match and `check` verifies. In every other case it deletes both halves and
reports *locked*. Native platforms do not need any of this (one process).

### What E-01 must implement

1. Unlock: split as above, with fresh shares at every unlock.
   - Chrome: create the offscreen document (reason `CLIPBOARD`, shared with the clipboard
     timer, honest justification) before writing B.
   - Firefox: write B to IndexedDB as raw bytes; a "non-extractable" `CryptoKey` gives no
     protection at rest.
2. Background start: restore before handling any message (await one promise in the router).
   If anything is missing or does not match, delete A, B and the offscreen share, and report
   *locked*.
3. Orphan cleanup: at every background start without a valid A, delete B from IndexedDB.
   Measured: B survived extension reload, update and browser restart while A did not.
   Also clean up on `runtime.onStartup` and `runtime.onInstalled`.
4. Lock (idle, system lock via `idle`, browser start, manual): delete A, B and the offscreen
   share, then wipe WASM memory. Idle detection must use `alarms` or stored timestamps,
   because timers die with the background (measured: a timers-only task was cut off at 30 s).
5. Offscreen document (Chrome): accept messages only when `sender.id` is ours and
   `sender.url` is the worker script, because content-script messages reach it too. Hand
   out B only to the worker. Keep B as bytes, not as a hex string.
6. Never call `storage.session.setAccessLevel`.
7. Long work (sync, Argon2id) must make an extension API call at least every ~25 s, or be
   split into steps; otherwise the background is stopped at 30 s (measured for both
   browsers).
8. Tests, reusing `run/cdp.mjs` and `run/rdp.mjs`:
   - force-stop the background (CDP `ServiceWorker.stopWorker`; RDP
     `terminateBackgroundScript`) and check that the popup stays unlocked;
   - check that a missing offscreen document or IndexedDB share gives *locked*, never an
     error state;
   - repeat the disk search of §4 with the real core.

   Do not use Playwright's own Chromium handle for lifetime tests: its attachment keeps the
   worker alive.
9. Measure popup-open after a background restart with the real WASM core against
   the 600 ms budget.

## 8. Reproduce

```sh
cd spikes/f03g
npm ci --ignore-scripts                 # only dependency: playwright 1.66.0 (exact)
npx playwright install chromium firefox # the browsers, if not installed yet
node run/chrome.mjs                     # about 6 min, writes results/chrome.json
node run/firefox.mjs                    # about 6 min, writes results/firefox.json
node run/chrome.mjs --quick             # skips the 30-75 s waits (results/*-quick.json)
F03G_RESTARTS=50 node run/chrome.mjs    # more forced restarts per variant
```

Each runner starts one headless browser with a fresh temporary profile, closes it at the end
(also on error) and prints a line per step.
