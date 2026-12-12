# ADR 0310: Key holding in the extension across background restarts (spike F-03g, BX-1)

- Status: proposed (the coordinator decides whether the Firefox residual in "Consequences"
  goes to the owner under `05` §2.4)
- Date: 2026-12-12
- Work package: F-03g; binds E-01
- Evidence: `spikes/f03g/` (probe extension, runners, `results/*.json`, `RESULTS.md`),
  measured in Chrome for Testing 160.0.8195.19 and Firefox 162.0 (Playwright 1.66.0 builds),
  macOS, headless

## Context

The URK (account root key) lives in the WASM memory of the extension background. Both
backgrounds die when idle: measured 30.0 s after the last event in Chrome (MV3 service
worker) and 30.1–30.2 s in Firefox (MV3 event page). An open idle `runtime.Port` does not
change that in either browser, timers alone do not keep the background alive, and Firefox
rejects `"persistent": true` in MV3. Locking the vault every 30 s is not acceptable, so the
URK must be restored after each restart.

Decision rule of the spike (`05` §4): choose the variant in which **no single storage
location holds the URK in plaintext** and **a worker restart does not lock the vault**;
Firefox: wrapped in `storage.session`.

`storage.session` is in memory in both browsers: a marker written there was not found in
any file of the profile, either while the browser ran or after it exited (positive controls in
`storage.local` and IndexedDB were found). It survives background restarts and is cleared by
extension reload and update (measured; Chrome reports both as `onInstalled` reason
`update`). Its quota is 10 MiB in both. Content scripts cannot read it by default (Chrome:
"Access to storage is not allowed from this context"; Firefox: `storage.session` is not even
present in content scripts, and there is no `setAccessLevel`).

The only memory-only place outside the background that survives its restarts is the
**Chrome offscreen document**: it stays open across idle and forced worker stops, with
reason `CLIPBOARD` or `WORKERS` (no lifetime limit seen); with `AUDIO_PLAYBACK` it closes
after about 30 s. Firefox has no such place. IndexedDB survives everything but is on disk, and
a "non-extractable" WebCrypto `CryptoKey` stored there is written to disk **with its raw key
bytes** in both browsers (measured), so non-extractability gives no protection at rest.

## Decision

One design in both browsers: the URK is **split** into two 32-byte XOR shares, fresh at every
unlock.

| Location | Chrome | Firefox |
|---|---|---|
| `storage.session` (browser process RAM) | share A = URK ⊕ B, plus `hold_id` and a check value | same |
| Holder of share B | offscreen document memory (reason `CLIPBOARD`, which E-01 needs anyway for the clipboard timer) | IndexedDB of the extension (on disk) |
| Background WASM memory | URK while the background lives | URK while the background lives |
| Disk | nothing key-related | share B only; deleted at lock, but measured still present in the sqlite file 5 s after deletion (gone after browser exit) |

After a background restart the background reads A, asks the holder for B and recombines.
If either half is missing or does not match, it deletes both and the vault is locked.

Rejected:
- **URK in `storage.session` as is** (Bitwarden): violates the rule.
- **Second half only in background memory** (task variants (a)-Firefox and (c)): measured; the
  vault locks after every restart.
- **AES-GCM wrap with the key in the offscreen document** (variant (b)): meets the rule
  and works, but every restore sends the **plaintext URK** from the offscreen document to the
  worker as JSON through the browser's IPC. With the split only share B travels, and the URK
  is formed only in the worker.
- **Non-extractable `CryptoKey` in IndexedDB** (variant (b')): meets the rule, but the key's
  raw bytes are on disk all the same; it is the split with extra WebCrypto steps. The split is
  simpler and identical across browsers.
- **Whole core in the offscreen document** (Chrome only): avoids restores, but the URK would
  sit as a whole in one long-lived place, the store-policy risk of the offscreen document
  grows, and Firefox would still need a second design.
- **Keepalive tricks** (port traffic, alarms below 30 s): not reliable, they defeat the idle
  design of MV3, and a locked vault after an unexpected stop would still have to be handled.

## Consequences

- **Chrome meets the rule fully:** neither half is ever on disk; `storage.session` alone and
  the offscreen document alone each hold a uniformly random value.
- **Firefox meets the rule as written, but weaker:** share B lies on disk while the vault is
  unlocked. Alone it is useless, and A is never on disk. But a disk image plus a RAM image of
  the browser process (or a swap file) from the same unlock period yields the URK. That
  combination is N1 territory (readout of the running device). Not reachable in Firefox:
  a design in which nothing key-related ever touches disk *and* a restart does not lock.
  Firefox offers no memory-only place that outlives the event page other than
  `storage.session` itself. The coordinator may want to put this to the owner as a "security
  goal looks unreachable" case. The best alternative without disk would be: lock on every
  event-page restart and unlock again with the PIN slot.
- Restoring costs about 1–5 ms inside the background and 3–18 ms end to end including
  the background start (Chrome split-offscreen median 3.2 ms, Firefox split-idb 13 ms). The 600 ms popup budget (`07` §3)
  is therefore dominated by WASM instantiation and core unlock, not by key holding; that
  part could not be measured yet.
- `Platform` (`08` §10) gets a session-hold API next to the persistent secure slot; E-01
  requirements are listed in `spikes/f03g/RESULTS.md` §7. `08` §10 and the PROVISIONAL text in
  `spec/protocol.md` §4.5/§11 need a spec change to name the design. This ADR alone does not
  change the spec.
- Store risk: no Chrome Web Store policy text says whether holding a key share is acceptable in an
  offscreen document whose reason is `CLIPBOARD`. If review rejects it, Chrome falls back to the
  Firefox holder (IndexedDB), which was measured to work in Chrome too.
