# ADR 0310: Key holding in the extension across background restarts (spike F-03g, BX-1)

- Status: proposed, revised after security critique round 1 (decisions of coordinator and
  owner of 2026-12-12 applied; see "Revision 1")
- Date: 2026-12-12
- Work package: F-03g; binds E-01, E-08, C-07; informs C-01, E-11, E-12
- Evidence: `spikes/f03g/` (probe extension, runners, `results/round1/`, `results/round2/`,
  `RESULTS.md`), measured in Chrome for Testing 160.0.8195.19 and Firefox 162.0 (Playwright
  1.66.0 builds), macOS, headless

## Context

The URK (account root key) lives in the WASM memory of the extension background. Both
backgrounds die when idle: measured 30.0 s after the last event in Chrome (MV3 service
worker) and 30.1–30.2 s in Firefox (MV3 event page). An open idle `runtime.Port` does not
change that in either browser, timers alone do not keep the background alive, and Firefox
rejects `"persistent": true` in MV3. An extension API call resets the idle timer in both
browsers.

Decision rule of the spike (`05` §4): **no single storage location holds the URK in
plaintext**, and **a worker restart does not lock the vault**.

`storage.session` is in memory in both browsers (never found on disk), survives background
restarts, is cleared by extension reload, update and browser exit, and is not readable by
content scripts at the default access level. Any extension page can read it.

The only memory-only place outside the background that survives its restarts is the
**Chrome offscreen document** (reason `CLIPBOARD` or `WORKERS`; no lifetime limit seen).
Firefox has no such place: its only candidates outside memory are on disk (IndexedDB; a
"non-extractable" `CryptoKey` stored there is written with its raw key bytes).

## Decision

### Chrome: split, share B in the offscreen document (split-offscreen)

- At every unlock the core draws `B = random(32)`, `hold_id = random(16)`, and stores
  `A = URK ⊕ B`, `hold_id` and `check = HKDF-SHA-512(URK, info = "passreach/v1/hold-check")`
  in `storage.session`, and `B ‖ hold_id` in the offscreen document's memory.
- **Point-to-point channel.** The worker reaches the offscreen document only through
  `clients.matchAll()` + `Client.postMessage` with a fresh `MessagePort`; the reply goes back
  on that port. The offscreen document has **no `runtime.onMessage` listener**: runtime
  messages are a broadcast to every extension page and also arrive from content scripts
  (critique round 1). It accepts a message only if it `isTrusted`, comes from our origin, its
  `source` is a `ServiceWorker` whose `scriptURL` is our worker, and it carries one port.
- **Hardened holder.** The holder script is a classic script, first in `<head>`, wrapped in a
  closure (nothing is a global). Before installing its listener it freezes the realm's
  intrinsics (`Promise`, `MessagePort`, `EventTarget`, typed arrays, `ServiceWorkerContainer`,
  …), installs the first capturing listener and stops all later listeners. This defeats the
  critique's `getViews()` + `Promise.prototype.then` hook and the follow-ups (port hook,
  extra listeners, forged `MessageEvent`), measured.
- **Fail-closed restore.** After a worker restart the worker reads A, asks for B over the
  channel, and accepts only if both `hold_id`s match (constant time) and `check` verifies.
  In every other case (A or B missing, mismatch, offscreen gone, error) it deletes A **and** B
  and reports *locked*. A start without A also wipes any orphaned B.
- **PIN pepper only in offscreen memory.** The PIN slot (`08` §10.1) lies in
  `storage.session`: `AES-GCM(K_pin, URK)` with
  `K_pin = HKDF-SHA-512(ikm = Argon2id(PIN, salt), salt = pepper, info = "passreach/v1/pin-unlock")`.
  The 32-byte pepper is generated in, and never leaves, the offscreen document: the worker
  sends the Argon2id output, the document returns `K_pin`. The document counts unconfirmed
  derivations and wipes the pepper after 5; the failure counter in the PIN slot does the
  same. So a `storage.session` dump (A, check, PIN slot) cannot be brute-forced offline.
- **Store fallback: keepalive.** If Chrome Web Store review rejects holding key material in
  an offscreen document, Chrome uses the Firefox design below (memory-keepalive, unpeppered
  PIN slot). It was measured in Chrome too. The previous fallback (share B in IndexedDB) is
  dropped: it puts a share on disk.

### Firefox: URK only in event-page memory, kept alive while unlocked (memory-keepalive)

- The URK exists only in the event page's memory. `storage.session` holds no key material
  for it, only the PIN slot.
- **Keepalive:** while the vault is unlocked, the background makes one extension API call
  every 20 s (`storage.session.set` of a heartbeat). The idle lock (and every other lock)
  stops it; the page then unloads on its own.
- **Page death = lock + PIN re-unlock.** If the event page dies anyway (crash, browser
  decision, forced termination), the URK is gone and the vault is locked. The PIN slot in
  `storage.session` survives, so the user re-unlocks with the PIN, not the master password.
  There is no pepper in Firefox (no memory place outlives the page): the PIN slot is the plain
  `08` §10.1 design, protected by Argon2id and the 5-failure counter only.
- Nothing key-related is ever on disk, also not after a SIGKILL of the browser (measured).

### Rejected

- **URK in `storage.session` as is** (Bitwarden): violates the rule.
- **Share B in IndexedDB** (round-1 choice for Firefox): a share on disk while unlocked and
  lingering in the sqlite file after deletion (measured); owner decision: memory only.
- **Second half only in background memory without keepalive**: locks after every idle stop.
- **AES-GCM wrap with the key in the offscreen document**: every restore sends the plaintext
  URK through IPC. **Non-extractable `CryptoKey` in IndexedDB**: raw key bytes on disk.
- **Whole core in the offscreen document**: the URK as a whole in one long-lived place, and
  Firefox would still need a second design.
- **Offscreen messaging over `runtime.sendMessage`** (round 1): a broadcast; share B reached
  every extension page and content-script messages reached the holder.

## Consequences

- **Chrome** meets the rule fully: neither half is ever on disk; `storage.session` alone and
  the offscreen document alone each hold a uniformly random value; a restart restores.
- **Firefox** meets "nothing on disk" and "no single place holds the URK besides the running
  background" (the URK is only where the core needs it anyway). It meets "a restart does not
  lock" through the keepalive, held for 2 hours without a stop (endurance test, `RESULTS.md`
  §9). It does not meet it against restarts the extension cannot prevent (crash, forced
  termination): those lock, and the PIN re-unlocks.
- **Known gap, Firefox: no screen-lock signal.** Firefox's `idle` API reports `idle`, not
  `locked`, so "lock when the screen locks" (`08` §10.1) is replaced by the idle lock
  (`idle.setDetectionInterval`, default 60 s or the user's setting). Between screen lock and
  the idle threshold the vault stays unlocked in Firefox. Accepted by the owner; E-01 and
  E-11 must state it in the settings text.
- **Known gap, both: script in an extension page.** Such script reads share A from
  `storage.session` and, in Firefox, reaches the event page's window. It can also simply ask
  the background for vault data. The hardening above keeps share B out of its reach in
  Chrome, but the boundary is the extension pages' CSP and the message router, not the key
  holding.
- **Firefox quirk (measured):** idle unload of the event page is not consistent in Firefox 162:
  in some episodes it stopped 30.0–30.2 s after the last event, in others it was still
  running 45–90 s later. Nothing relies on the unload: every lock wipes the URK and stops the
  keepalive itself.
- Restore costs about 1–3 ms inside the worker in Chrome (median 0.8 ms on an idle machine
  in round 1, 3.3 ms in round 2 under load); the 600 ms popup budget (`07` §3) is
  dominated by WASM instantiation and core unlock, which E-01 must measure.
- Store risk: no Chrome Web Store policy text says whether a key share in an offscreen
  document with reason `CLIPBOARD` is acceptable; the keepalive fallback is ready.

### What the work packages must do

- **C-01:** register the labels `passreach/v1/hold-check` and `passreach/v1/pin-unlock` (the
  latter now with the pepper as HKDF salt, empty salt when there is no pepper).
- **C-07 (`pr-client`):** the core does the splitting and the checks itself, so that every
  platform only stores bytes. `Platform` (`08` §10) gets, next to the persistent
  `secure_slot_*`:
  `session_get/put/delete(name)` (extension: `storage.session`, default access level only;
  native: process memory), `hold_get/put/delete(name)` (Chrome: offscreen document; absent in
  Firefox and native), `pepper_new/derive/confirm/wipe` (Chrome: offscreen document; absent
  elsewhere), and `hold_kind() -> Offscreen | KeepaliveOnly | Process`. Restore: accept only
  with matching `hold_id` and `check`; on any failure delete A and B and report *locked*
  (never an error state).
- **E-01:** implement both designs as above, including: restore before handling any message;
  orphan cleanup at every background start; worker ↔ offscreen only over the
  `Client.postMessage`/`MessagePort` channel; the offscreen holder as a closed classic script
  that freezes its realm first; no `runtime.onMessage` in the offscreen document; never call
  `storage.session.setAccessLevel`; keepalive only while unlocked, stopped by every lock;
  idle lock via the `idle` API and stored timestamps (timers die with the background); long
  work (sync, Argon2id) must call an extension API at least every ~25 s or be split. Tests
  (reuse `run/cdp.mjs`, `run/rdp.mjs`, `run/attacks-chrome.mjs`): forced worker stop keeps
  Chrome unlocked; forced event-page stop locks Firefox and the PIN re-unlocks; every
  tamper case gives *locked* with nothing left behind; the attack runner finds no share B;
  the disk search finds nothing key-related; a 2-hour Firefox keepalive run as a release
  check.
- **E-08:** PIN path as above: pepper in the offscreen document in Chrome, none in Firefox and
  the store fallback; failure counter in the PIN slot, counted before each attempt; 5
  failures delete the slot. PIN and other secrets go over a `runtime.Port`, never
  `runtime.sendMessage` (a broadcast).
- **E-11:** the Firefox settings text names the screen-lock gap and the idle threshold.
- **E-12:** the offscreen justification states the clipboard timer and key holding honestly;
  if review rejects it, ship the keepalive fallback for Chrome.
- `08` §10 and the PROVISIONAL text in `spec/protocol.md` §4.5/§11 need a spec change to name
  the design. This ADR alone does not change the spec.

## Revision 1 (security critique round 1)

| Critique proof / decision | Fix | Evidence (round 2) |
|---|---|---|
| Share B travelled over `runtime.sendMessage` and reached every extension page | point-to-point `Client.postMessage` + `MessagePort` | eavesdropping page saw no share (`results/round2/attacks-chrome.json`) |
| Content scripts could message the offscreen document (get/put/wipe) | no `runtime.onMessage` in the offscreen document | content-script messages never reach the holder; vault still unlocked after a restart |
| An extension page could hook the offscreen realm (`getViews()` + `Promise.prototype.then`) and loot B | frozen intrinsics, closed classic script first in `<head>`, first capturing listener, `isTrusted` check | hooks refused, extra listeners caught nothing, forged event got no reply |
| Offscreen loss and a swapped share must leave nothing usable behind | fail closed deletes both halves; orphan cleanup | every tamper case: locked, slot gone, offscreen empty |
| Firefox share B on disk while unlocked, lingering after deletion | owner decision: memory-keepalive | disk search while unlocked, after lock and after SIGKILL: nothing |
| Owner decision: PIN pepper only in offscreen memory | the offscreen document derives `K_pin` itself | pepper absent from `storage.session`; offscreen loss closes the PIN path |
