# ADR 0310: Key holding in the extension across background restarts (spike F-03g, BX-1)

- Status: accepted by the owner 2026-12-28; revised after security critique rounds 1 to 4 (decisions of
  coordinator and owner of 2026-12-12 applied; see "Revision 1" to "Revision 4")
- Date: 2026-12-12, revisions 3 and 4 on 2026-12-13
- Work package: F-03g; binds E-01, E-08, C-07; informs C-01, E-11, E-12
- Spec change: `docs/scr/SCR-06-extension-key-holding.md` (this ADR alone does not change the spec); applied to `spec/` by SCR-08 (2026-12-14)
- Evidence: `spikes/f03g/` (probe extension, runners, `results/round1/`, `results/round2/`,
  `results/round3/`, `RESULTS.md`), measured in Chrome for Testing 160.0.8195.19 and Firefox
  162.0 (Playwright 1.66.0 builds), macOS, headless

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
content scripts at the default access level. Any extension page can read **and write** it.

The only memory-only place outside the background that survives its restarts is the
**Chrome offscreen document** (reason `CLIPBOARD` or `WORKERS`; no lifetime limit seen).
Firefox has no such place: its only candidates outside memory are on disk (IndexedDB; a
"non-extractable" `CryptoKey` stored there is written with its raw key bytes).

## Decision

### Chrome: split, share B in the offscreen document (split-offscreen)

- At every unlock the core draws `B = random(32)`, `hold_id = random(16)`, and stores
  `A = URK ⊕ B`, `hold_id`, the offscreen document's `documentId` and
  `check = HKDF-SHA-512(URK, info = "passreach/v1/hold-check")` in `storage.session`, and
  `B ‖ hold_id` in the offscreen document's memory.
- **Point-to-point channel.** The worker reaches the offscreen document only through
  `clients.matchAll()` + `Client.postMessage` with a fresh `MessagePort`; the reply goes back
  on that port. The offscreen document has **no `runtime.onMessage` listener** (runtime
  messages are a broadcast to every extension page and also arrive from content scripts).
  It accepts a message only if it `isTrusted`, comes from our origin, its `source` passes
  the brand-checking `ServiceWorker.prototype.scriptURL` getter with our worker's URL, and
  it carries one port.
- **Only the real holder (round 3).** An extension page can close the offscreen document
  and embed `offscreen.html` as an iframe or open it in a tab; both appear in
  `clients.matchAll` with the exact URL. The worker therefore accepts a holder only if it is
  a `top-level` client, the **only** top-level client with that URL, and
  `runtime.getContexts({contextTypes: ["OFFSCREEN_DOCUMENT"]})` lists exactly one document
  with that URL; the `documentId` is recorded with share A and must match at restore. More
  than one candidate (or a candidate without an offscreen context) → fail closed: wipe the
  URK, delete A and the PIN slot, close the offscreen document. The holder itself refuses
  to install its listener unless `window.top === window`, `window.opener === null` and the
  APIs every other extension page has (`chrome.storage`, `chrome.tabs`) are absent. The
  manifest CSP adds `frame-ancestors 'none'` for extension pages: Chrome then does not load
  our page in any frame (measured: the frame shows a blocked cross-origin error page, no
  client appears). It does not prevent opening `offscreen.html` in a tab or window (the
  worker-side and holder-side checks catch that), and it does not stop `getViews()` access.
- **Holder hardening: no bar against extension-page script (revision 3).** Round 3 made the
  holder a classic script, first in `<head>`, inside a closure, that captures every built-in
  it uses on its first line, avoids `instanceof`, spread and iterators, then freezes the
  realm's intrinsics and locks every global binding of the window. Against hooks installed
  **after** the holder started this works (37 of 38 hook attempts refused; the 38th, an extra
  capturing listener, receives nothing). But an extension page does not have to hook a
  running holder. It can close the offscreen document (any page may call
  `chrome.offscreen.closeDocument()`) or wait until none exists, and poll
  `chrome.extension.getViews()` in a `MessageChannel` loop while a new document is created —
  by the page itself, or by the worker at the user's next unlock. It sees the new window
  before `offscreen.js` has run and replaces `Function.prototype.bind` and `Uint8Array`;
  the holder's first line then captures the attacker's functions. Measured (critique round 3
  and `attacks-chrome.mjs` `startRace-*`): hook installed on the first attempt and the URK
  computed as A ⊕ B at the next unlock, both when the attacker created the document and when
  the worker did; restores keep working, so nothing looks wrong. A rule "accept only a
  document the worker created itself" would therefore not help. The hardening costs such
  an attacker one lock of the vault, nothing more. It stays in the spike as evidence; E-01
  is **not** required to port it (E-01.5 to E-01.7 withdrawn, see Obligations). The defence
  against extension-page script is that no extension page runs page-influenced script
  (E-01.12 to E-01.14).
- **Fail-closed restore.** After a worker restart the worker reads A, asks for B over the
  channel, and accepts only if both `hold_id`s match (constant time), the `documentId`
  matches (a missing `documentId` in A's record counts as a mismatch; revision 3) and `check`
  verifies. In every other case (A or B missing, mismatch, offscreen gone
  or replaced, ambiguous holder, error, idle threshold passed while stopped) it deletes A
  **and** B and reports *locked*. A start without A also wipes any orphaned B.
- **PIN pepper only in offscreen memory.** The PIN slot lies in `storage.session`:
  `AES-GCM(K_pin, URK)` with
  `K_pin = HKDF-SHA-512(ikm = Argon2id(PIN, salt), salt = pepper, info = "passreach/v1/pin-unlock")`.
  The 32-byte pepper is generated in, and never leaves, the offscreen document: the worker
  sends the Argon2id output, the document returns `K_pin`. The document counts unconfirmed
  derivations and wipes the pepper after 5; setting a PIN confirms its own derivation
  (round 3: a fresh PIN had only 4 attempts). A copy of `storage.session` alone (A, check,
  PIN slot) therefore cannot be brute-forced offline. A memory image of the whole browser
  can: after an idle lock the PIN slot and the pepper both stay in memory, so an image of a
  screen-locked device (attacker A7, goal Z8 in `02`) holds both, and a 6-digit PIN falls in
  ≈ 1.2–2.3 core-days, as in Firefox (revision 4; follows from the design, no image taken;
  owner question 1).
- **Store fallback: keepalive.** If Chrome Web Store review rejects holding key material in
  an offscreen document, Chrome uses the Firefox design below (memory-keepalive, unpeppered
  PIN slot). Measured in Chrome too.

### Firefox: URK only in event-page memory, kept alive while unlocked (memory-keepalive)

- The URK exists only in the event page's memory. `storage.session` holds no key material
  for it, only the PIN slot.
- **Keepalive:** while the vault is unlocked, the background makes one extension API call
  every 20 s (`storage.session.set` of a heartbeat). Every lock stops it; the page then
  unloads on its own (or not — nothing relies on it).
- **Page death = lock + PIN re-unlock.** If the event page dies anyway (crash, browser
  decision, forced termination), the URK is gone and the vault is locked. The PIN slot in
  `storage.session` survives, so the user re-unlocks with the PIN, not the master password.
  There is no pepper in Firefox (no memory place outlives the page): the PIN slot is the plain
  `08` §10.1 design, protected by Argon2id and the 5-failure counter only — and the counter
  does not hold against script in an extension page (see the gap below).
- **Background realm (round 3; no bar, revision 3).** Every extension page reaches the event
  page's window through `runtime.getBackgroundPage()`. The background script is one closure
  (none of `urk`, `pinKey`, `pinUnlock`, `unlockWith`, `handle` is a global), and at the end of
  its first turn it freezes the realm's intrinsics and locks every global binding (1 015
  bindings); hooks installed after that are refused, and `eval`/`Function` are blocked by the
  CSP. But the `browser` namespace is not hardened (a page replaces
  `storage.session.get/set` and `idle.queryState` in the background), and the event page
  unloads while the vault is locked: a page that wakes it while polling
  `getBackgroundPage()` sees the window before `hardenRealm` runs and replaces
  `SubtleCrypto.prototype.decrypt`; the later freeze locks the hook in, and the user's next
  PIN unlock hands it the URK (measured, `attacks-firefox.mjs` `startRace` and `namespace`).
  Not required for E-01 (E-01.7 withdrawn).
- **Disk.** The design writes nothing key-related to the profile, also not after a SIGKILL
  of the browser (measured). Not covered by the measurement: OS swap and hibernation files
  and crash dumps. While unlocked the Firefox extension process holds the **whole** URK, so a
  crash minidump of that process (written outside the profile by the crash reporter in
  release builds) may contain it; in Chrome each of two processes (worker, offscreen
  renderer) holds one share, and the browser process holds share A in `storage.session`.

### Locks (both browsers; round 3)

- **Default lock time: 15 minutes** (the spec's value, `08` §10.1 and protocol §11.4), or
  the user's setting. It is passed to `idle.setDetectionInterval`. The idle API accepts
  15 s at minimum (Firefox rejects smaller values: "must be at least 15"); 900 s is
  accepted. The 20 s guard tick below is only the detection granularity, not the lock time.
- **Idle events can be missed** (sleep, a restarted background). The guard tick therefore
  also polls `idle.queryState(lock time)` where it may call an API (Firefox, Chrome
  fallback), and every message that uses the key first checks `now − last_activity > lock
  time` (last activity = last message from an extension page, or a poll that saw `active`);
  a Chrome restore checks the same against `last_activity` in `storage.session`.
- **Sleep and resume.** While unlocked a guard tick runs every 20 s: in Firefox (and the
  Chrome fallback) inside the keepalive; in Chrome in the worker (a timer without API calls,
  so it does not keep the worker alive) and separately in the offscreen holder. The vault
  locks if the time since the previous tick exceeds **3 × 20 s = 60 s** on either clock, or if
  wall clock (`Date.now`) and monotonic clock (`performance.now`) diverged by more than
  **10 s** (the monotonic clock stops during sleep on some platforms; a wall-clock jump also
  locks, the safe direction). The same check runs before every message that uses the key.
  In Chrome the holder wipes share B on such a gap, so the next restore fails closed even
  if the worker was dead during the sleep. Measured with a faked 120 s clock gap: the
  Firefox keepalive tick locked by itself after 20.5 s; the next message locked at once
  (Firefox, Chrome); the Chrome holder wiped B on its next tick and the restore reported
  *locked*; the PIN re-unlocked in every case. Over a 6-minute hold without messages the holder's
  tick caused no false lock (largest gap: `RESULTS.md` §7.3).
- **System lock (Chrome).** `idle.onStateChanged` reports `locked`; the vault locks at once.
- **Lock events that start the background (revision 3).** A system-lock or idle event is
  often the event that wakes a stopped worker (Chrome stops it 30 s after the last event). At
  that moment the restore has not finished, so the key and the lock time are still empty;
  round 3 checked them at once and dropped the event, and the vault stayed unlocked
  (critique round 3, MAJ-1). The handler now waits for the restore and decides afterwards,
  and every message waits for pending event handling. Real `idle` events cannot be driven in
  headless Chrome; a test build fires the handler at every worker start, one macrotask after
  the first turn (the dispatch order of a waking event): 6 of 6 locked with the restore
  pending at dispatch; a mutant without the wait stays unlocked (`idleWake-*`).
- **Firefox: no screen-lock signal.** Firefox's `idle` API never reports `locked`; between
  screen lock and the idle threshold the vault stays unlocked. Accepted by the owner.
- Idle, sleep and system locks keep the PIN slot; browser start, update, "forget PIN", 5 PIN
  failures and an ambiguous offscreen holder remove it.

### Rejected

- **URK in `storage.session` as is** (Bitwarden): violates the rule.
- **Share B in IndexedDB** (round-1 choice for Firefox): a share on disk while unlocked and
  lingering in the sqlite file after deletion (measured); owner decision: memory only.
- **Second half only in background memory without keepalive**: locks after every idle stop.
- **AES-GCM wrap with the key in the offscreen document**: every restore sends the plaintext
  URK through IPC. **Non-extractable `CryptoKey` in IndexedDB**: raw key bytes on disk.
- **Whole core in the offscreen document**: the URK as a whole in one long-lived place, and
  Firefox would still need a second design.
- **Offscreen messaging over `runtime.sendMessage`** (round 1): a broadcast.
- **First URL match among window clients** (round 2): an iframe or tab with the same URL
  could be picked.

## Consequences

- **Chrome** meets the rule: neither half is ever on disk; `storage.session` alone and the
  offscreen document alone each hold a uniformly random value; a restart restores.
- **Firefox** meets "no single place holds the URK besides the running background" (the URK
  is only where the core needs it anyway) and writes nothing key-related to the profile. It
  meets "a restart does not lock" through the keepalive: 2 hours without a stop (round 2)
  and 20 minutes with the round-3 code (`RESULTS.md` §9). It does not meet it against
  restarts the extension cannot prevent (crash, forced termination): those lock, and the PIN
  re-unlocks.
- **Known gap, both: script in an extension page.** Any script that runs in one of our
  extension pages (popup, options, offscreen, an XSS in any of them) is same-origin with all
  of them and shares their realms through `getViews()` / `getBackgroundPage()`. What it can
  do, measured (`results/round3/attacks-firefox.json`, `attacks-chrome.json`):
  - **While unlocked:** ask the background for vault data through the message router; read
    share A (Chrome).
  - **While locked with a PIN slot (Firefox, Chrome fallback):** read the whole PIN slot;
    rewrite its `failures` to 0 (8 wrong guesses evaluated, no lockout); guess it **offline**
    because there is no pepper (the probe recovered the URK from the slot with the right PIN
    among 20 guesses; with the real Argon2id(64 MiB, t = 3) a 6-digit PIN is at most
    10⁶ × 0.1–0.2 s ≈ 1.2–2.3 core-days); and simply **read the PIN as the user types it** in
    the popup's realm (measured: captured). So in Firefox the gap extends to a locked vault
    with a PIN slot.
  - **Chrome, locked with a PIN slot:** read the slot and rewrite its counter, but the
    pepper stays in the offscreen document, which counts derivations itself (5 per pepper);
    reading the PIN as it is typed works as in Firefox. A page that won the start race
    against the current holder (below) also reaches the pepper (follows from the measured
    hook; not measured separately), and the slot is then guessable offline as in Firefox.
  - **Chrome, any state:** close the offscreen document (any extension page can call
    `chrome.offscreen.closeDocument()`): the vault locks and the PIN path closes (denial of
    service, m4); or open `offscreen.html` in a tab: fail closed, same effect.
  - **Any state, both browsers: get the URK through a fresh realm.** The page makes the
    holder (Chrome) or the event page (Firefox) start anew and hooks its realm before our
    code runs (Decision, above); the next unlock hands it share B or the URK. Measured on the
    first attempt in each browser. So the holder and background hardening give no bar; the
    only defence is that **no extension page ever runs page-influenced script** (obligations
    E-01.12–E-01.14).
  - Runtime messages **and runtime ports** reach every extension page that listens: a second
    page with `runtime.onConnect` received the PIN sent over the popup's port (Chrome 160,
    Firefox 162; `portReach`).
- **Firefox quirk (measured):** idle unload of the event page is not consistent in Firefox
  162 (stopped 30.0–30.2 s after the last event in some episodes, still running 45–90 s later
  in others). Nothing relies on the unload: every lock wipes the URK and stops the keepalive.
- Restore costs about 1–5 ms inside the worker in Chrome (round 3: 4.8 ms median with the
  holder checks); the 600 ms popup budget (`07` §3) is
  dominated by WASM instantiation and core unlock, which E-01 must measure.
- Store risk: no Chrome Web Store policy text says whether a key share in an offscreen
  document with reason `CLIPBOARD` is acceptable; the keepalive fallback is ready.
- **Memory hygiene limits.** The core zeroes its WASM buffer and the JS typed-array copies
  at every lock (the probe zeroes its `urk` copy since round 3). `storage.session` keeps
  share A and the PIN slot as structured values in the browser process; `remove()` frees
  them, it cannot zero them. Structured-clone copies made by `postMessage` and the IPC
  buffers that carried B are outside our control. Garbage-collected copies may linger
  until reused.
- **Consistency with F-03i (open owner decision).** The passkey PRF unlock (spike F-03i,
  SCR-05) adds a sealed slot on disk (`storage.local`), and a deleted slot stays readable in
  the profile; in Firefox that is at odds with "nothing key-related on disk" here. Not
  resolved by this ADR (F-03i decision 2; default until decided: PRF unlock off in Firefox).
- **The ASK** (protocol §4.5, threat model N4): F-03g found no platform protection for a
  persistent secret in a WebExtension; it lies in `storage.local`, readable from the
  profile on disk (SCR-06 change 7).

## Obligations (numbered, each with its test)

**C-01 (`pr-crypto`)**

1. Register `passreach/v1/hold-check` (HKDF info, URK check value) and amend
   `passreach/v1/pin-unlock` (HKDF salt = pepper or empty). *Test:* `check_labels.py` green;
   vectors for `check` and for `K_pin` with and without pepper.

**C-07 (`pr-client`, `Platform`)**

1. `Platform` gets `session_get/put/delete`, `hold_get/put/delete`,
   `pepper_new/derive/confirm/wipe`, `hold_kind() -> Offscreen | KeepaliveOnly | Process`.
   *Test:* contract tests per `hold_kind` with a fake platform.
2. The core splits, checks and restores: restore only with matching `hold_id`, holder
   document id and `check` (constant-time compare); every failure deletes A and B and yields
   *locked*, never an error state. *Test:* each tamper case (A, B, `hold_id`, document id,
   holder gone, ambiguous holder; document id missing or different) → *locked*, nothing left
   in session or holder. Spike: `run/chrome.mjs` fail-closed cases, `attacks-chrome.mjs`
   `holderDocumentId`.
3. PinSlot as SCR-06 change 1: `failures` written and awaited before each attempt; one
   attempt in flight, others rejected; 5 failures delete the slot and wipe the pepper; the
   AEAD's associated data is the PinSlotHeader, and no behaviour is chosen from a header
   field before the decryption authenticated it. *Test:* 13 parallel attempts from two
   contexts evaluate at most one at a time, and at most 5 wrong guesses in total before the
   slot is gone; each rewritten header field (holder, pepper id, salt, kdf) makes the right
   PIN fail (spike: `pinSlotHeader`).
4. The core zeroizes the URK, `K_pin`, Argon2id output and share buffers in WASM memory at
   every lock and after every use. *Test:* memory-residue test of C-07 after lock.

**E-01 (background)**

1. Restore before handling any message (one promise awaited in the router).
2. Orphan cleanup at every background start (no A → wipe B).
3. Worker ↔ offscreen only over `Client.postMessage`/`MessagePort`; no `runtime.onMessage`
   in the offscreen document. *Test:* `attacks-chrome.mjs` suite `round2`.
4. Holder selection: only a top-level client, exactly one, cross-checked with
   `runtime.getContexts` (`OFFSCREEN_DOCUMENT`, exactly one, `documentId` stored with A);
   otherwise fail closed (wipe, lock, close the document). *Test:* suites `holderIframe`,
   `holderIframeNoCsp`, `holderTabBeforeUnlock`, `holderTabAfterUnlock`, `holderUrlSpoof`.
   E-01.4 stays because it is cheap, keeps the `documentId` binding meaningful and fails
   closed on accidental duplicates; it is no defence against extension-page script (which
   can create the real offscreen document itself, see `startRace-attackerCreates`).
5. *Withdrawn (revision 3).* Holder self-check (top-level, no opener, no `chrome.storage`/
   `chrome.tabs`): redundant with E-01.4 for iframe and tab holders, and no bar against
   extension-page script (`startRace-*`).
6. *Withdrawn (revision 3).* Holder hardening (capture all built-ins, no `instanceof`/
   spread/iterators, frozen intrinsics, locked global bindings): it only stops hooks
   installed after the holder started; an extension page hooks a fresh holder before it
   runs (`startRace-*`, first attempt, URK captured). Not worth its constraints on the holder
   code. E-01 may keep ordinary hygiene (one closure, no globals).
7. *Withdrawn (revision 3).* Background realm freeze and locked bindings, also for the WASM
   glue: same reason in Firefox (`attacks-firefox.mjs` `startRace`, `namespace`); a service
   worker has no window to reach. One closure and no global `wasm` export remain good
   practice, not an obligation.
8. Keepalive only while unlocked (Firefox, Chrome fallback), stopped by every lock. *Test:*
   endurance run ≥ 20 min per release candidate, 2 h before the first release.
9. Locks: default 15 min via `idle.setDetectionInterval` (≥ 15 s); lock on `locked` (system
   lock) at once; poll `idle.queryState` on each keepalive tick; check `now − last_activity`
   before every key use and at every Chrome restore. An idle or system-lock event that
   arrives while the restore is pending (typically: the event woke the worker) is applied
   after the restore, and no message is served before it (revision 3). The handler wipes the
   key before any other await (revision 4). *Test:* a test build
   whose idle handler is fired at every worker start: worker stopped, lock event, vault
   locked (spike: `idleWake-locked`, `idleWake-idle`; control `idleRunning`); the same with
   the handler held after the restore, so that the waking message is served while the event
   is pending: the message must report *locked* (`idleWakeSlow-locked`, `idleWakeSlow-idle`;
   a router without the wait fails it); lock time 15 s:
   restore after the threshold → *locked*, below it → restored (`autoLockRestore`); the
   guard tick locks (`autoLockTick`, Chrome and Firefox); the next message locks
   (`autoLockMessage`). The `queryState` poll answers with the machine's real idle state and
   is not driven by the spike; E-01 tests it with an injected idle API.
10. Sleep/resume guard: 20 s tick (Firefox keepalive; Chrome worker without API calls and
    offscreen holder); lock if a tick gap > 60 s on wall or monotonic clock or the clocks
    diverge > 10 s; same check before every key use; the holder wipes B on a gap. *Test:*
    suites `clock`, `clockKeepalive` (Chrome) and `clock` (Firefox) with a faked 120 s gap.
11. Memory hygiene: zero WASM buffers and JS typed-array copies at every lock (C-07.4); never
    keep hex/strings of secrets (the probe's `oracle` is test-only). State the limits of
    `storage.session` and IPC copies in the security docs.
12. Extension-page CSP in the manifest: `script-src 'self' 'wasm-unsafe-eval'; object-src
    'self'; frame-ancestors 'none'` — no `unsafe-inline`, no `unsafe-eval`, no remote
    sources. *Test:* a manifest check in CI.
13. No HTML sinks in extension pages: the ESLint rule in `apps/extension/eslint.config.js`
    (ADR 0423, on `main`) already bans `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
    `srcdoc`, `document.write(ln)` and `dangerouslySetInnerHTML`; it must cover every
    extension page, including the offscreen document. *Test:* the lint job.
14. No extension page ever renders page-influenced content as markup or script; site data
    (titles, URLs, field names) reaches pages only as text. Never call
    `storage.session.setAccessLevel`. *Test:* review checklist of E-01 and the lint job.
15. Long work (sync, Argon2id) calls an extension API at least every ~25 s or is split.
16. Never rely on the background unloading.

**E-08 (PIN)**

1. Pepper in the offscreen document (Chrome), none in Firefox and the Chrome fallback;
   `pepper_confirm` after `pinSet`. *Test:* after setting a PIN, 5 wrong attempts are
   counted (not 4).
2. Failure counter written and awaited before each attempt; the attempt that reaches 5
   deletes the slot; one attempt in flight, a second one rejected (not queued). *Test:*
   suites `pinRace-*` (Chrome) and `pinRace` (Firefox): parallel bursts from two pages
   started at the same instant; at most 5 wrong guesses evaluated in total.
3. The PIN travels only from an extension page to the background, never to a content
   script (`tabs.sendMessage`/`tabs.connect`). Runtime messages and runtime ports are both
   delivered to every extension page that listens (revision 3: measured for ports,
   `portReach`), so neither is private among extension pages; that is inside the
   extension-page gap, and the choice between them has no security weight.
4. PIN policy in Firefox per the owner's answer to the open question below (SCR-06 open
   point 2). *Test:* the PIN dialog enforces it.

**E-11 (Firefox)**

1. The settings text names the missing screen-lock signal, the idle threshold (default
   15 min) and, if PIN unlock is offered, that the PIN slot is unpeppered.

**E-12 (release)**

1. The offscreen justification states the clipboard timer and the key holding honestly; if
   review rejects it, ship the keepalive fallback for Chrome (and E-08.4 applies to it).

## Open questions for the owner

1. **PIN unlock in Firefox** (and the Chrome fallback): keep 6 digits, require ≥ 8 digits or
   a passphrase, or do not offer it (numbers in SCR-06 open point 2; F-03g proposes ≥ 8 digits
   or a passphrase). Changes product behaviour. Revision 4: against a memory image of a
   locked device (A7, Z8) peppered Chrome is no stronger than Firefox; whether the extension
   PIN is accepted against Z8 (which also asks for hardware-backed attempt limits) is part of
   the same question. *SCR-08 default until the owner decides:* PIN unlock is not offered in
   the extension; if offered, ≥ 8 digits or a passphrase of ≥ 4 words.
2. **F-03i on-disk PRF slot vs. this ADR's Firefox rule** (already open as F-03i decision 2).

## Revision 1 (security critique round 1)

| Critique proof / decision | Fix | Evidence (round 2) |
|---|---|---|
| Share B travelled over `runtime.sendMessage` and reached every extension page | point-to-point `Client.postMessage` + `MessagePort` | eavesdropping page saw no share |
| Content scripts could message the offscreen document | no `runtime.onMessage` in the offscreen document | content-script messages never reach the holder |
| An extension page could hook the offscreen realm (`Promise.prototype.then`) | frozen intrinsics, closed classic script, first capturing listener, `isTrusted` | hooks refused |
| Offscreen loss and a swapped share must leave nothing behind | fail closed deletes both halves; orphan cleanup | every tamper case: locked, nothing left |
| Firefox share B on disk | owner decision: memory-keepalive | disk search: nothing |
| Owner decision: PIN pepper only in offscreen memory | the offscreen document derives `K_pin` itself | pepper absent from `storage.session` |

## Revision 2 (security critique round 2)

| Finding | Fix | Evidence (`results/round3/`) |
|---|---|---|
| M1 global bindings of the holder replaceable (`w.Uint8Array = Proxy`) | capture all built-ins first, uncurried calls, no `instanceof`/iterators/species; lock global bindings | `attacks-chrome.json` `bindings`: 37 of 38 hooks refused, nothing captured; `critic/chrome-A.json`: not replaced, nothing captured |
| M2 iframe/tab holder picked by URL | top-level + exactly one + `getContexts` + `documentId`; holder refuses outside the real document; CSP `frame-ancestors 'none'` | `holder*` suites pass; `critic/chrome-B.json` attacker got nothing; `critic/chrome-F.json` times out because the CSP blocks the frame (see `holderIframeNoCsp` for the case without CSP) |
| M3 parallel PIN attempts bypass the counter | one attempt in flight, others rejected; counter awaited before the attempt | `pinRace-*`, `attacks-firefox.json` `pinRace`, `critic/chrome-C*.json`, `critic/ff-r2.json`: 1 evaluated, 12 busy |
| M4 idle default 60 s vs. spec 15 min | default 15 min; 15 s API minimum; 20 s tick is granularity | `attacks-firefox.json` `idleApi` |
| M5 sleep/resume not covered | guard tick with gap and clock-divergence check; check before key use; holder wipes B | `clock`, `clockKeepalive`, Firefox `clock` |
| M6 extension-page gap understated | restated above incl. the locked-vault consequences; background closure + realm hardening; obligations E-01.12–14, E-08.4 | `attacks-firefox.json` `realm` and `gap`; `critic/ff-r2.json` URK not captured |
| M7 claims beyond evidence | "nothing on disk" qualified (swap, hibernation, crash dumps; whole URK in the Firefox process); holder claim restated as "raises the bar" | — |
| M8 spec change not written | `docs/scr/SCR-06-extension-key-holding.md` | — |
| m1 fresh PIN had 4 attempts in Chrome | `pinOk` after `pinSet` | `pinRace-split-offscreen`: `pendingAfterPinSet` 0, 5 wrong guesses evaluated |
| m2 heartbeat read wakes a stopped page | runner comment and `RESULTS.md` §9 corrected | — |
| m3 memory hygiene | `urk` zeroed at lock; E-01.11, C-07.4; limits stated | — |
| m4 offscreen DoS attacker | named: any extension page | `offscreenDos` |

## Revision 3 (security critique round 3)

| Finding | Fix | Evidence (`results/round3/`) |
|---|---|---|
| MAJ-1 a system-lock or idle event that wakes the stopped worker was dropped (restore pending) | the handler awaits the restore; messages await pending event handling; E-01.9 extended | `attacks-chrome.json` `idleWake-locked`, `idleWake-idle` (6 of 6 locked, restore pending at dispatch); a mutant without the wait stays unlocked and fails the suite |
| MAJ-2 start race: a page hooks a fresh holder / event page before the hardening runs | restated: the hardening gives no bar against extension-page script; E-01.5–E-01.7 withdrawn; no mitigation found (a "worker-created only" rule is beaten too) | `startRace-attackerCreates`, `startRace-workerCreates` (Chrome), `attacks-firefox.json` `startRace`: hook on the first attempt, URK captured |
| MIN-1 runtime ports are not point to point | comments and E-08.3 corrected | `portReach` (Chrome, Firefox): the second page saw the PIN |
| MIN-2 Firefox `browser` namespace not hardened | stated (Decision, background realm); not fixed, see MAJ-2 | `attacks-firefox.json` `namespace` |
| MIN-3 a missing `documentId` skipped the binding | fail closed; tamper cases added (C-07.2) | `holderDocumentId` (null, deleted, other: locked); a mutant with the old check fails it |
| MIN-4 PIN slot fields chose behaviour unauthenticated | AAD = slot header (SCR-06 change 1); C-07.3 | `pinSlotHeader`: five rewrites fail, the control unlocks |
| MIN-5 automatic lock paths never run | suites added; E-01.9 test list | `autoLockRestore`, `autoLockTick` (both browsers), `autoLockMessage` |
| MIN-6 branch behind `main` | rebased onto `main` | — |
| MIN-7 Firefox runners need the ADR 0008 wrapper on macOS; runners exit 0 on failure | `firefoxExecutable` in all Firefox runners; nonzero exit when a suite fails | the Firefox runs of this revision |
| MIN-8 documentation slips | RESULTS §8 heading, SCR-06 change 8 (docs/03 §11), core-day figure, A7 instead of N1 | — |

## Revision 4 (security critique round 4)

| Finding | Fix | Evidence |
|---|---|---|
| MIN-A the message wait of MAJ-1 was untested (a router without `await idleEventDone` passed `idleWake-*`), and the handler wrote its marker before the wipe | the handler wipes first, then writes the marker; new suites `idleWakeSlow-locked`, `idleWakeSlow-idle` (test build `idleHandlerDelayMs`: the handler waits 1.5 s after the restore); `idleWake-*` and `idleWakeSlow-*` check `keyHeldAtMarker` false; E-01.9 extended | `results/round3/attacks-chrome.json`; mutants (router without the wait; marker before the wipe) fail the new checks (`RESULTS.md` §7.6) |
| MIN-B SCR-06 called the memory readout of a locked device N1; the Chrome memory-image case was not stated | SCR-06 change 1, change 5 and open point 2 name A7/Z8 for both browsers; Decision (PIN pepper) and RESULTS §11 state that an image of a locked Chrome holds slot and pepper | — (follows from the design; no memory image taken) |
