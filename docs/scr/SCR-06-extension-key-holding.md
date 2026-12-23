# SCR-06 — Key holding in the browser extension (F-03g)

- Status: applied by SCR-08 (2026-12-14). Open point 2 (PIN policy, Z8) and the PRF question are **decided** for this version: the owner allows only the master password, so neither PIN nor PRF unlock is offered (2026-12-22, SCR-12 section 3). If a later version offers a PIN: at least 8 digits or a 4-word passphrase (SCR-08)
- Date: 2026-12-12, revised 2026-12-13 after security critique rounds 3 and 4
- Origin: spike F-03g (BX-1), security critiques rounds 1 to 4; decision note ADR 0310
- Evidence: `spikes/f03g/RESULTS.md`, `spikes/f03g/results/round3/`
- Affected packages: **C-01** (labels), **C-07** (`pr-client`, `Platform`), **E-01** (background, locks),
  **E-08** (PIN), **E-11** (Firefox settings text), **E-12** (store justification)

## Why

`spec/protocol.md` §4.5 and §11 are PROVISIONAL "(F-03g)", and `docs/08` §10 names the
platform slot only as "Ergebnis Vorab-Test BX-1". F-03g has decided how the extension holds
the URK across background restarts (ADR 0310). The PIN slot changes shape (pepper in
Chrome, failure counter), one label is added, one label's use is amended, the lock rules
get a sleep/resume rule and a stated Firefox gap, and the `Platform` trait gets session and
holder methods. This request gives the target text. Every rule below is measured in
`results/round3/` unless marked as a decision.

## Changes

| # | Where | Target text (summary; full text below) | Packages |
|---|---|---|---|
| 1 | protocol §11.2 | `PinSlot` gains `holder`, `pepper_id`, `failures`; HKDF salt = pepper or empty | C-07, E-08 |
| 2 | spec/labels.md | `pin-unlock` row 46 amended (salt); new `hold-check` | C-01 |
| 3 | protocol §11.4 | default 15 min, detection granularity, sleep/resume rule, Firefox screen-lock gap | E-01, E-11 |
| 4 | protocol §11.5 (new) | session split in Chrome, memory-only URK in Firefox | C-07, E-01 |
| 5 | docs/08 §10 | `Platform` row of the trait table; new trait methods; §10.1 PIN row | C-07 |
| 6 | docs/05 F-03g card | "Firefox: gewrappt in `storage.session`" is wrong (applied on the spike branch) | — |
| 7 | protocol §4.5, threat model N4 | where the ASK lives in the extension; no platform protection | C-07, E-01 |
| 8 | docs/03 §11 | Browser-Extension row: "in Firefox gewrappt in `storage.session`" is wrong; screen-lock line qualified for Firefox | — |

### 1. protocol §11.2 PIN slot (extension)

Replace the block and the paragraph after it:

```
PinSlot   = [suite, "pin-slot", account_id, kdf, salt, holder, pepper_id, failures, sealed_urk]
holder    = 0 (none: Firefox, Chrome keepalive fallback) / 1 (Chrome offscreen document)
pepper_id = bstr (16) if holder = 1, else null
pepper    = 32 random bytes, created in and never leaving the holder (holder = 1 only)
K_pin     = HKDF(ikm = Argon2id(UTF-8(NFKC(PIN)), salt, kdf),
                 salt = pepper if holder = 1, else empty,
                 info = "passreach/v1/pin-unlock", L = 32)
sealed_urk = aead_seal(K_pin, aad = enc(PinSlotHeader), URK)
             # header = slot without failures and sealed_urk
```

Because the header is the associated data, a rewritten `holder`, `pepper_id`, `salt` or
`kdf` makes the right PIN fail like a wrong one, so no behaviour is chosen by a field the
decryption did not authenticate (measured in the probe with a JSON stand-in for the header:
five rewrites fail, the untouched slot unlocks; `attacks-chrome.json` `pinSlotHeader`).

`kdf` is Argon2id with m = 64 MiB, t ≥ 3, p = 1. PIN: at least 6 digits or one word
(see open point 2 below for Firefox). The slot lives **only** in `storage.session`
(memory of the browser process; never found on disk). With `holder = 1` the HKDF step runs
inside the holder: the core sends the Argon2id output and receives `K_pin`; the holder
counts derivations not confirmed as successful and wipes the pepper after 5.

`failures` is written and awaited **before** each attempt; the attempt that reaches 5
deletes the slot (and wipes the pepper). Only one PIN attempt may be in flight per
background; a second one is rejected, not queued. `failures` is not integrity-protected:
any extension page can rewrite `storage.session` (see §11.5, extension-page script).

Valid until browser restart, extension update, a full lock, or 5 failures; an idle lock
keeps it. It protects against access at the running browser. It does not protect against
reading the memory of the running, unlocked device (non-goal N1), against script in an
extension page, or against a memory image of the device while the vault is locked with a
PIN slot (for example a screen-locked machine; attacker A7, goal Z8 in `02`): the image
holds the slot and, in Chrome, also the pepper, which stays in the offscreen document's
memory after an idle lock. Without a pepper (Firefox, the Chrome fallback), or with the
pepper taken from such an image, a copy of the slot can be guessed offline at Argon2id
cost: for a 6-digit PIN at most 10⁶ Argon2id(64 MiB, t = 3) evaluations, about 1.2–2.3
core-days (0.1–0.2 s per evaluation on one core). Whether that is accepted against Z8 is
open point 2.

### 2. spec/labels.md

Row 46, amended (use unchanged, salt now stated):

| `passreach/v1/pin-unlock` | HKDF info | PIN slot key from Argon2id(PIN); HKDF salt = holder pepper (Chrome) or empty | protocol §11.2 | 08 §9; amended by SCR-06 |

New row (origin F-03g):

| `passreach/v1/hold-check` | HKDF info | Check value of a split URK in the extension (`check = HKDF(ikm = URK, info, L = 32)`), verified before a restore is accepted | protocol §11.5 | F-03g (SCR-06) |

### 3. protocol §11.4 Lock

Replace with:

> Automatic lock after idle (**default 15 min**, user setting), on system lock (where the
> platform reports it), on sleep/resume, and at browser start.
>
> - **Idle.** The extension passes the lock time to `idle.setDetectionInterval` and also
>   polls `idle.queryState(lock time)` on every guard tick, because an idle event can be
>   missed. The API's minimum is 15 s in both browsers (Firefox rejects smaller values:
>   "must be at least 15"); 15 min is accepted. The lock time is the setting; the 20 s
>   guard tick is only the detection granularity.
> - **Sleep/resume.** A guard tick runs every 20 s while the vault is unlocked (Firefox:
>   the keepalive tick; Chrome: a timer in the worker without API calls, and one in the
>   offscreen holder). The vault locks if the gap since the previous tick exceeds
>   3 × 20 s = 60 s on the wall clock (`Date.now`) or the monotonic clock
>   (`performance.now`), or if the two clocks diverge by more than 10 s (the monotonic
>   clock does not advance during sleep on every platform; a wall-clock jump also locks,
>   which is the safe direction). The same check runs before every message that uses the
>   key, together with "now − last activity > lock time". In Chrome the holder wipes its
>   share on such a gap, so the next restore fails closed.
> - **Lock events that start the background.** An idle or system-lock event is often the
>   event that starts a stopped background (Chrome stops the worker 30 s after the last
>   event). The background applies such an event only after its restore has finished, and
>   serves no message before a pending event is applied, so a restore never outlives the
>   lock it was woken for.
> - **Firefox: no screen-lock signal.** Firefox's `idle` API never reports `locked`; between
>   screen lock and the idle threshold the vault stays unlocked. Accepted by the owner; the
>   Firefox settings text names it.
> - An idle, sleep or system lock keeps the PIN slot; browser start, update, "forget PIN"
>   and 5 PIN failures remove it.

### 4. protocol §11.5 Session key holding in the extension (new)

> The URK lives in the core's (WASM) memory in the background. Both backgrounds stop after
> 30 s without events.
>
> - **Chrome (service worker).** At every unlock: `B = random(32)`, `hold_id = random(16)`,
>   `A = URK ⊕ B`, `check = HKDF(ikm = URK, info = "passreach/v1/hold-check", L = 32)`.
>   `A ‖ hold_id ‖ check` (and the offscreen document's id) go to `storage.session`;
>   `B ‖ hold_id` go to the offscreen document's memory, over a `Client.postMessage` +
>   `MessagePort` channel only. The worker accepts a holder only if it is the single
>   top-level window client with the offscreen URL and `runtime.getContexts` lists exactly
>   one `OFFSCREEN_DOCUMENT`; anything else fails closed. A restore is accepted only with
>   matching `hold_id`, offscreen document id and `check` (constant-time); a missing
>   document id counts as a mismatch; otherwise A and B are deleted and the vault is locked.
>   Store fallback: the Firefox design.
> - **Firefox (event page).** The URK exists only in the event page's memory; while the
>   vault is unlocked the background makes one extension API call every 20 s (keepalive),
>   stopped by every lock. If the page dies anyway, the vault is locked and the PIN
>   re-unlocks.
> - **Nothing key-related is written to the profile** by this design in either browser
>   (measured with SIGKILL of the browser). Not covered: OS swap and hibernation files and
>   crash dumps; in Firefox the extension process holds the whole URK while unlocked, in
>   Chrome each of two processes holds one share.
> - **Script in an extension page** is outside this protection: it shares the origin, can
>   read and write `storage.session` (share A, the PIN slot and its counter), reaches the
>   event page (Firefox) and the offscreen document (Chrome) as same-origin windows, and
>   can read the PIN as the user types it. Hardening the holder or background realm does
>   not help: such script can make a fresh holder or background start (close the offscreen
>   document, or wake the unloaded event page) and change its realm before any of our code
>   runs there. Runtime messages and runtime ports reach every extension page that listens.
>   Extension pages therefore never run page-influenced script (E-01).

### 5. docs/08 §10

Trait table, row `Platform` — replace the WASM column:

| `Platform` (`random`, `now`, `secure_slot_get/put/delete`, `session_get/put/delete`, `hold_*`, `pepper_*`, `hold_kind`, `argon2_hint`) | OS-Keychain optional; `session_*` = Prozessspeicher; kein `hold_*`/`pepper_*` | `secure_slot_*` = `storage.local` (ASK, `PrfSlot`; ohne Plattformschutz, SCR-06 Nr. 7); `session_*` = `storage.session` (nur Standard-Zugriffsebene); Chrome: `hold_*`/`pepper_*` = Offscreen-Dokument über `Client.postMessage`/`MessagePort`; Firefox: keine (`KeepaliveOnly`) |

New text after the table (German, as `08`):

> **Schlüsselhaltung in der Extension (F-03g, ADR 0310).** Neue Trait-Methoden:
> `session_get/put/delete(name)` (flüchtig, überlebt Hintergrund-Neustarts),
> `hold_get/put/delete(name)` (zweite Hälfte außerhalb des Hintergrunds; nur Chrome),
> `pepper_new() -> id`, `pepper_derive(id, ikm) -> K_pin`, `pepper_confirm()`, `pepper_wipe()`
> (nur Chrome), `hold_kind() -> Offscreen | KeepaliveOnly | Process`. Der Kern teilt
> (`B` zufällig, `A = URK ⊕ B`, `hold_id`, `check` mit Label `hold-check`), stellt nur bei
> passendem `hold_id`, Dokument-ID und `check` wieder her und meldet sonst *gesperrt* (löscht
> A und B). Bei `KeepaliveOnly` (Firefox, Chrome-Fallback) hält er den URK nur im Speicher;
> die Plattform ruft während entsperrt alle 20 s eine Extension-API auf. Ein Wächter-Takt
> (20 s) sperrt bei Lücke > 60 s oder Uhrenabweichung > 10 s (Schlaf).

§10.1, row **PIN** — replace the mechanics cell:

> URK liegt mit `aead_seal(K_pin, …)` **nur in `storage.session`**, nie auf der Platte;
> `K_pin = HKDF(Argon2id(PIN, m=64 MiB), salt = Pepper | leer, "passreach/v1/pin-unlock")`.
> Chrome: Pepper nur im Offscreen-Dokument; Firefox: ohne Pepper. Fehlversuchszähler im
> Slot, vor jedem Versuch geschrieben; ein Versuch zugleich; 5 Fehlversuche löschen den
> Eintrag. Schützt vor Zugriff am laufenden Browser; nicht vor Auslesen des Arbeitsspeichers
> am entsperrten Gerät (N1), nicht vor Skript in einer Extension-Seite und nicht vor einem
> Speicherabbild des Geräts, solange der Tresor mit PIN-Eintrag gesperrt ist (etwa bei
> Bildschirmsperre; A7, Ziel Z8): Das Abbild enthält den Eintrag und in Chrome auch den
> Pepper, der nach einer Leerlaufsperre im Offscreen-Dokument bleibt; die PIN ist dann
> offline zu raten (6 Ziffern: ≈ 1,2–2,3 Kern-Tage).

§10.1, row **Automatisch gesperrt** — replace:

> nach Leerlauf (Standard 15 min; Erkennung über `idle`-API, Mindestwert 15 s), bei
> Systemsperre (Firefox meldet sie nicht: Lücke bis zur Leerlaufschwelle), nach
> Ruhezustand (Wächter-Takt), beim Browser-Start

### 6. docs/05, F-03g card (line 84)

"Firefox: gewrappt in `storage.session`" contradicts the decision (owner: nothing
key-related in a wrapped form outside memory; URK only in event-page memory with
keepalive). Applied on the spike branch as: "Firefox: URK nur im Speicher der Event-Page,
Keepalive solange entsperrt; Neustart der Event-Page sperrt, PIN entsperrt neu (ADR 0310)".

### 7. protocol §4.5 and threat model N4: the ASK in the extension

Answer from F-03g: **there is no platform protection for a persistent secret in a
WebExtension.** The only memory-only places (`storage.session`, the offscreen document) are
cleared at browser exit, so they cannot hold the ASK. Every persistent store
(`storage.local`, IndexedDB) is a file in the profile; a "non-extractable" `CryptoKey`
stored in IndexedDB is written with its raw key bytes (measured, round 1). There is no
WebExtension API to the OS keychain (native messaging would need a native host, out of
scope for v1).

Target text for §4.5, replacing "(`Platform.secure_slot_put`, OS keychain or extension
storage), PROVISIONAL (F-03g)":

> … kept in the platform's secure slot (`Platform.secure_slot_put`): the OS keychain where
> available (native); in the extension `storage.local`, **without platform protection**
> (F-03g, SCR-06): it is readable from the profile on disk.

Target text for N4, replacing "In the browser extension it lies in extension storage that
is readable from the disk of a stolen device unless F-03g finds platform protection;":

> In the browser extension it lies in `storage.local`, readable from the disk of a stolen
> device (F-03g found no platform protection; SCR-06);

Still open (not decided by F-03g): whether the extension should wrap the ASK under
something the thief does not have (for example a passkey PRF secret) — that is the F-03i
question below, not a storage question.

### 8. docs/03 §11, Browser-Extension row and vault timeout

The last sentence of the "Gesperrt-Zustand" cell, "Plan: in Chrome URK **geteilt** in
`storage.session` + Offscreen-Dokument (…), in Firefox gewrappt in `storage.session` mit
kurzem Timeout", contradicts the decision (same reason as change 6). Target text:

> Chrome: URK **geteilt** in `storage.session` + Offscreen-Dokument (ADR 0310; Web-Store-
> Akzeptanz offen, Fallback wie Firefox). Firefox: URK nur im Speicher der Event-Page,
> Keepalive solange entsperrt; Neustart der Event-Page sperrt, PIN entsperrt neu.

Vault-timeout line "Bei Bildschirmsperre des Geräts wird sofort gesperrt (konfigurierbar)."
— append: "(Firefox-Extension: Firefox meldet keine Bildschirmsperre; dort sperrt die
Leerlaufschwelle, SCR-06 Nr. 3.)"

## Open points for the owner

1. **F-03i vs. "nothing key-related on disk" (Firefox).** The passkey PRF unlock (spike
   F-03i, SCR-05) stores a sealed `PrfSlot` in `storage.local` and measured that a deleted
   slot stays readable in the profile files. That is at odds with ADR 0310's Firefox rule.
   Open owner decision (F-03i decision 2); default until decided: PRF unlock off in Firefox.
   This SCR does not resolve it.
2. **PIN unlock in Firefox.** Without a pepper, a copy of the PIN slot (from a
   `storage.session` dump or from script in an extension page) is guessable offline:
   at 0.1–0.2 s per Argon2id(64 MiB, t = 3) evaluation on one core, 6 digits (10⁶) ≈
   1.2–2.3 core-days for the whole space; 8 digits ≈ 115–230 core-days; "one word" from a
   10⁵-word list ≈ 3–6 core-hours (weaker than 6 digits); a 4-word passphrase from a
   7 776-word list ≈ 3.7 × 10¹⁵ guesses, out of reach. Memory hardness limits GPUs, but a
   rented cluster divides these times by its core count. Script in an extension page does
   not need to guess at all (it can read the PIN as it is typed). Options:
   (a) keep 6 digits and state it; (b) require at least 8 digits or a passphrase in Firefox;
   (c) do not offer PIN unlock in Firefox. Changes product behaviour → owner. Default
   proposed by F-03g: (b).
   **Goal Z8, both browsers (critique round 4, MIN-B).** A memory image of the device while
   the vault is locked with a PIN slot (attacker A7: thief of a locked device, for example
   a screen-locked laptop) holds the slot in every browser and, in Chrome, also the pepper
   from the offscreen document. So the pepper does not stop offline guessing against A7, and
   the numbers above apply to Chrome too. Z8 also asks for hardware-backed limits on PIN
   attempts, which no browser extension has. The owner decides whether the extension PIN
   is accepted against Z8 as it stands, whether options (b)/(c) apply to Chrome as well, or
   whether Z8 gets a stated exception for the browser extension (a change to `02`).
   F-03g's default stays (b) for Firefox and the Chrome fallback; it does not propose a
   change for peppered Chrome. Note that the memory-image case follows from the design
   (where the pepper and the slot live); F-03g took no memory image.

## Not changed

`spec/protocol.md` §11.1 (device keys, local index) and §11.3 (`PrfSlot`, see open point 1)
apply as written. The message router rules of E-01 (`docs/05`) apply unchanged.
