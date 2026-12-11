# 03 — Browser extension: how Bitwarden does it, hard problems, published attacks, platform reality

Status: research only, nothing built. Date of analysis: 2026-12-10.

**Evidence basis.** Repo paths are relative to `/private/tmp/claude-501/s/258708347706/scratchpad/repos/`.
`clients` is at commit `1c961055` (2026-12-10), manifest version `2026.11.1`; the latest published browser
release is `browser-v2026.11.0` (2026-11-19, https://github.com/bitwarden/clients/releases/tag/browser-v2026.11.0).
Where docs and code disagree, code wins; the `contributing-docs` autofill deep-dive is partly stale (it still
describes a `notificationBar.js` content script that no longer exists). Claims I could not confirm are marked
**UNVERIFIED**. "Inferred" means my reading of the code's purpose, not a statement by Bitwarden.
A verification pass on 2026-12-10 replaced every UNVERIFIED/(K) marker with ✔ verified / ✘ corrected /
⚠ still unverified plus a primary source; the summary table is in the last section.

---

## 1. Extension anatomy

### 1.1 What Bitwarden ships per browser today

| Browser | Manifest | Background context | Evidence |
|---|---|---|---|
| Chrome, Edge, Opera | **MV3** | service worker `background.js` | `clients/apps/browser/package.json` (`build:chrome`/`edge`/`opera` set `MANIFEST_VERSION=3`); CI artifacts `dist-chrome-MV3`, `dist-edge-MV3`, `dist-opera-MV3` (`clients/.github/workflows/build-browser.yml:251-281`) |
| Firefox | **MV2** | persistent background page (`background.html`, `"persistent": true`) | `build:firefox` sets no `MANIFEST_VERSION`; `webpack.base.js:15` defaults to 2; the MV3 Firefox artifact is literally named `DO-NOT-USE-FOR-PROD-dist-firefox-MV3` (`build-browser.yml:274-277`); AMO API for 2026.11.0 lists MV2-only permissions (`<all_urls>`, `webRequestBlocking`, no `scripting`) — https://addons.mozilla.org/api/v5/addons/addon/bitwarden-password-manager/ |
| Safari (macOS) | **MV2** | background page, packaged as `safari.appex` inside the Bitwarden desktop app | CI runs `dist:safari` (no `:mv3`), `scripts/package-safari.ps1` signs for MAS and Developer ID; Xcode project in `clients/apps/browser/src/safari/` |

`clients/apps/browser/src/autofill/lifecycle/design.md` states it outright: "Firefox runs Manifest V2 with a
persistent background page; Chrome runs Manifest V3". One manifest template per version
(`src/manifest.json`, `src/manifest.v3.json`) with `__firefox__`/`__safari__`/`__chrome__`/`__opera__` key prefixes
flattened at build time (`webpack/manifest.js`). If Firefox is built as MV3 it uses `background.scripts`
(`manifest.v3.json:38-40`) and webpack target `web`, not `webworker` (`webpack.base.js:497`).

Firefox for Android: the manifests contain no `gecko_android` key, and the AMO API reports compatibility for
`firefox` only (`min 91.0`) for 2026.11.0. So Bitwarden's extension is **not** offered for Firefox for Android;
there is no prior art to copy for that target.

### 1.2 MV3 manifest facts (`clients/apps/browser/src/manifest.v3.json`)

| Item | Value | Why (inferred from code use) |
|---|---|---|
| `minimum_chrome_version` | 134 (l.3); gecko `strict_min_version` 141 (l.175-180) | lets them drop core-js polyfills; SDK uses `using`/`Symbol.dispose` (`webpack.base.js:150-166`) |
| `permissions` (l.49-66) | `activeTab, alarms, clipboardRead, clipboardWrite, contextMenus, idle, offscreen, scripting, sidePanel, storage, tabs, unlimitedStorage, webNavigation, webRequest, webRequestAuthProvider, notifications` | `scripting`: programmatic injection; `webNavigation`: authoritative frame URLs/frame tree; `webRequest`: detect form submission for save prompts (`overlay-notifications.background.ts:242-251`); `webRequestAuthProvider`: answer HTTP Basic auth (`web-request.background.ts:332-335`); `alarms`: timers that survive worker death; `idle`: lock on OS lock (`idle.background.ts`); `offscreen`: clipboard + `localStorage` |
| `optional_permissions` (l.100) | `nativeMessaging`, `privacy` | biometrics via desktop app; turning off the browser's built-in password manager |
| `host_permissions` (l.103) | `https://*/*`, `http://*/*` — **all sites, at install** | autofill everywhere and `fetch` to any self-hosted server without a runtime prompt |
| CSP (l.104-107) | `extension_pages`: `script-src 'self' 'wasm-unsafe-eval'; object-src 'self'`; sandbox: `sandbox allow-scripts; script-src 'self'` | WASM SDK needs `wasm-unsafe-eval` |
| `sandbox.pages` (l.108-111) | `overlay/menu-button.html`, `overlay/menu-list.html` (removed for Firefox) | inline-menu UI runs in an opaque-origin page with no extension APIs |
| `web_accessible_resources` (l.159-174) | `content/fido2-page-script.js`, `notification/bar.html`, 2 icons, `overlay/menu-button.html`, `overlay/menu-list.html`, `overlay/menu.html`, `popup/fonts/*`; `matches: <all_urls>`; `use_dynamic_url: true` | every page may frame these |
| `side_panel` (Chrome only, l.112-114) | `sidepanel-disabled.html`, an empty page | **not** a vault UI; a per-tab autofill "triage" tool (`webpack.base.js:487`, `browser-api.ts:777-802`). Firefox/Opera get the popup in `sidebar_action` (l.181-197) |
| `commands` (l.115-158) | `_execute_action` Ctrl+Shift+Y, `autofill_login` Ctrl+Shift+L, `autofill_card`, `autofill_identity`, `generate_password` Ctrl+Shift+9, `lock_vault` | |
| `storage.managed_schema` (l.187-189) | `managed_schema.json` → `environment.{base,webVault,api,identity,icons,notifications,events}` | enterprise policy can pin the server |
| `externally_connectable` | absent; no `onMessageExternal` listener anywhere | web pages cannot message the extension directly |

### 1.3 Content scripts

Only two are static (`manifest.v3.json:18-34`); everything else is injected by the background.

| Script | Frames / timing / world | Role |
|---|---|---|
| `content/content-message-handler.js` (static) | top frame, `document_start`, isolated | relays a short allowlist of `window.postMessage` commands from the web vault (SSO/Duo/WebAuthn results) to the background |
| `content/trigger-autofill-script-injection.js` + `autofill.css` (static) | all frames, `document_start`, isolated | one line: `sendMessage({command:"triggerAutofillScriptInjection"})` — the background then picks what to inject |
| `content/bootstrap-autofill{,-overlay,-overlay-menu,-overlay-notifications}.js` | per frame via `scripting.executeScript` | collect + fill; variant chosen by settings so users with the inline menu off never get that code (`autofill.service.ts:255-343`) |
| `content/autofiller.js` | per frame, only if autofill-on-page-load is on | reports page transitions |
| `content/contextMenuHandler.js` | per frame | remembers the right-clicked element |
| `content/fido2-content-script.js` + `content/fido2-page-script.js` | all frames, `https://*/*` + `http://localhost/*`, `document_start`; page script in **`world: "MAIN"`** via `scripting.registerContentScripts` (`fido2.background.ts:46-51, 230-246`); MV2 appends a `<script>` tag | passkey provider |
| `content/ipc-content-script.js` | MV3 only, feature-flagged, `https://*/*` (`ipc-content-script-manager.service.ts`) | web vault ↔ extension IPC |
| `content/auto-submit-login.js` | policy-gated | enterprise IdP auto-login |

Everything is in the default isolated world except the one passkey page script. `*.xml` URLs are excluded.

### 1.4 Other surfaces

- **Popup**: Angular app at `popup/index.html`; the entry only styles a shell and imports the app after `load`,
  because Chrome shows the popup only at `load` (`src/popup/main.ts`). Pop-out windows are used for unlock,
  passkey prompts, add/edit and re-prompt.
- **Offscreen document** (not Firefox): clipboard copy/read and a `localStorage` backup store
  (`platform/offscreen-document/offscreen-document.ts:17-21`).
- **Native messaging**: `connectNative("com.8bit.bitwarden")` (`platform/ipc/transports/desktop-ipc.transport.ts:119`),
  now carried over the SDK's generic IPC framework (`sdk-internal/crates/bitwarden-ipc`,
  `contributing-docs/docs/architecture/deep-dives/ipc.md`). Used for biometric unlock and "shared unlock" with
  the desktop app. Safari does biometrics in Swift (`LAContext` + keychain,
  `src/safari/safari/SafariWebExtensionHandler.swift:89-360`).
- **Context menus**: autofill, copy username/password/TOTP, generate password
  (`autofill/background/context-menus.background.ts`).

---

## 2. State and key handling in MV3

### 2.1 Where things live while unlocked

| Data | MV3 (Chromium) | MV2 (Firefox/Safari) | Evidence |
|---|---|---|---|
| Decrypted **user key** | `chrome.storage.session`, **as plain JSON**, no extra wrapping | JS heap of the background page | `USER_KEY` is defined on `CRYPTO_MEMORY` (`libs/common/src/key-management/state-definitions.ts:44`, `libs/state/src/core/state-definitions.ts:303`); "memory" maps to `BrowserMemoryStorageService` = `chrome.storage.session` (`apps/browser/src/background/main.background.ts:705-711`, `platform/services/browser-memory-storage.service.ts`) |
| Decrypted vault (ciphers, folders, collections, sends) | **encrypted with an ephemeral session key and written to `chrome.storage.local`** under `session_*`; the session key itself sits in `chrome.storage.session` | JS heap | `"memory-large-object"` override for browser (`state-definitions.ts:200-242`); `LocalBackedSessionStorageService` (`platform/services/local-backed-session-storage.service.ts:30-78, 212-268`) |
| Encrypted vault, tokens, settings | `chrome.storage.local` | same | `BrowserLocalStorageService` |
| "Never lock" key | plain in `chrome.storage.local` | same | `main.background.ts:703` ("secure storage is not supported in browsers, so we use local storage and warn users"); warning text `_locales/en/messages.json:3207` |
| Keys inside the Rust SDK | WASM linear memory of each context that created a client | same | SDK initialised with `method: { clientManagedState: {} }` — it reads keys from JS-managed state through a bridge (`libs/common/src/platform/services/sdk/default-sdk.service.ts:321-324`, `libs/common/src/key-management/state-bridge.ts`) |

Notes:

- There is no call to `chrome.storage.session.setAccessLevel` anywhere, so the default (trusted contexts only)
  applies; content scripts cannot read it.
- The popup is a **second full client**: in MV3 it reads `chrome.storage.session` directly and proxies large
  objects through a port to the background (`popup/services/services.module.ts:546-569`), and it instantiates
  its own WASM SDK (`browser-foreground-sdk-client-factory.ts`). The user key therefore exists in at least
  three places at once: session storage, the worker's WASM/JS heap, the popup's WASM/JS heap.
- Bitwarden's stated threat model does not cover user-space memory attacks in general; the requirement is only
  that a *locked* vault cannot be unlocked from leftovers
  (`contributing-docs/docs/architecture/deep-dives/memory-hardening.md`). Lock/logout therefore ends in a
  **full extension reload** (`chrome.runtime.reload()`), after closing popups
  (`key-management/browser-process-reload.service.ts`), because JS cannot zeroize.

### 2.2 When the service worker dies

Nothing keeps it alive (no keep-alive code found). On the next event the whole `MainBackground` is rebuilt
(`platform/background.ts`, `main.background.ts` `bootstrap()` ~l.1910-1962): load managed config → load and
init the WASM SDK → run state migrations → IPC → auto-unlock "never lock" accounts → register listeners. The
user key comes back from `storage.session`, the decrypted vault from the encrypted `session_*` blobs. What is
lost is every plain in-memory structure: inline-menu cipher map, per-tab port keys, notification queue, frame
monitoring state. The autofill lifecycle design is written around that ("durable on Firefox but ephemeral on
Chrome, where it must be reconstructed on each restart").

### 2.3 Loading WASM in the worker

`platform/services/sdk/browser-sdk-load.service.ts:8-25`: MV3 workers cannot use dynamic `import()`, so the
`.wasm` import promise is created at module evaluation and awaited in `load()`; MV2 imports lazily. Webpack
`experiments.asyncWebAssembly` emits `assets/[modulehash].wasm`. Two builds ship, SIMD and MVP, chosen by a
runtime probe (`libs/common/src/platform/services/sdk/wasm-simd.ts`). The log line "WASM SDK loaded in N ms"
exists because this is paid on **every worker cold start**.

### 2.4 Vault timeout, sync, notifications

- Timeout: a 10-second check comparing `lastActive` to the configured timeout
  (`libs/common/src/key-management/vault-timeout/services/vault-timeout.service.ts:48-124`). Timers shorter than
  a minute run as `setInterval` backed by a ladder of `chrome.alarms` so they survive worker termination
  (`platform/services/task-scheduler/browser-task-scheduler.service.ts:60-130`). "On system lock" uses
  `chrome.idle.onStateChanged === "locked"` (`background/idle.background.ts:52-82`). The check never locks
  while an extension view is focused.
- Sync: full sync if the last one is older than 6 h (`main.background.ts:2285-2297`), a 5-minute scheduler tick
  (`libs/platform/src/background-sync/background-sync.service.ts:7`), plus server push.
- Server notifications: MV3 tries **Web Push** through the worker's `registration.pushManager`
  (`main.background.ts:1495-1510`, ADR `adr/0019-adopt-web-push.md`), falling back to **SignalR over WebSocket**;
  MV2 uses SignalR only. The socket is dropped when the machine is idle for 5 min and reconnected on activity
  (`idle.background.ts:38-50`).

---

## 3. Autofill pipeline

Design intent is written down in `clients/apps/browser/src/autofill/{principles.md, autofill.design.md,
orchestration/design.md, lifecycle/design.md}`; these are recent and match the code I checked.

1. **Injection.** The static trigger script messages the background, which injects the right bootstrap bundle
   into that `frameId` (`background/runtime.background.ts:165-168`, `autofill.service.ts:255-304`).
2. **Collection** (`autofill/services/collect-autofill-content.service.ts`). Query
   `input:not([type=hidden|submit|…]), textarea, select` (l.180-200) across the document and **all shadow
   roots**: open roots via `element.shadowRoot`, closed ones via `chrome.dom.openOrClosedShadowRoot` (Chrome) or
   `element.openOrClosedShadowRoot` (Firefox) (`dom-query.service.ts:532-566`); falls back to a `TreeWalker`.
   For each field it records ids, name, type, `autocomplete`, placeholder, `aria-*`, `data-*`, label text
   found left/right/above, maxLength, visibility, owning form. Each field gets an `opid`. A `MutationObserver`
   (also enrolled on each shadow root) and an `IntersectionObserver` keep it current. **Each frame collects its
   own details**; the background never sees DOM, only this metadata.
3. **Targeting rules ("Fill Assist")**, newer: before heuristics, the content script asks the background for
   per-URL rules (`getUrlAutofillTargetingRules`); rules are CSS selectors per host/path from the
   `map-the-web` forms map, fetched every 6 h from a URL the server's config endpoint supplies
   (`targeting-rules-data.service.ts`, `server-config.data.ts:85`). An empty rule set is a blocklist. Feature
   flagged, with heuristic fallback.
4. **Qualification.** Keyword and `autocomplete` heuristics: `autofill-constants.ts` (1,104 lines of
   multilingual name lists for username, TOTP, card, expiry formats, identity) and
   `inline-menu-field-qualification.service.ts` (1,325 lines: `isFieldForLoginForm`, `…CreditCardForm`,
   `…AccountCreationForm`, `…IdentityForm`, `isTotpField`, `isNewPasswordField` …). TOTP = text/number/tel field
   with OTP keywords or `autocomplete="one-time-code"`, excluding "backup/recovery" (`autofill.service.ts:1054-1062`).
   `autocomplete="off"` is treated as a hint, never an opt-out; the page-controlled `data-bwignore` /
   `data-bwautofill` are honoured only if the user opted in (`collect-autofill-content.service.ts:119-200`).
5. **Fill-script generation, in the background** (`autofill.service.ts:481-600, 648-760, 999-1350`): a list of
   `[fill_by_opid | click_on_opid | focus_by_opid, opid, value]`. Custom fields first, then per-type logic.
   Guards at this point: tab id and URL must equal those the details were collected from (l.503-505).
6. **Execution.** `tabs.sendMessage(tab, {command:"fillForm", fillScript}, {frameId})` (l.556-566). **The
   plaintext username/password/TOTP is in that message**, so it does reach the isolated-world content script of
   the target frame. The content script refuses sandboxed frames, shows a native `confirm()` for an untrusted
   iframe or an HTTP downgrade, then sets values with simulated events, 20 ms apart
   (`insert-autofill-content.service.ts:45-145`).
7. **Outcome → TOTP.** A fill returns Filled / Absent / Denied. On Filled, the TOTP is copied to the clipboard
   if auto-copy is on (default on) (`autofill.design.md` "Outcomes"; `overlay.background.ts:1626-1633`).

### 3.1 Behaviours you asked about

| Topic | Behaviour | Evidence |
|---|---|---|
| Autofill on page load | **Off by default**; never raises an unlock prompt; only the active tab of the focused window; refused (not prompted) in an untrusted iframe; re-validates that the frame still holds the same document | `libs/common/src/autofill/services/autofill-settings.service.ts:265`; `autofill.design.md`; `autofill.service.ts:538-545` |
| URI match modes | Domain (default), Host, StartsWith, Exact, RegularExpression (case-insensitive `new RegExp`), Never; per URI with a global default | `libs/common/src/models/domain/domain-service.ts`; `libs/common/src/vault/models/view/login-uri.view.ts:143-194` |
| Public suffix list | `tldts` 7.6.0 with `allowPrivateDomains: true`; the list is whatever was bundled at build time | `libs/common/src/platform/misc/utils.ts:483-517` |
| Equivalent domains | global list from the server plus user-defined groups, unioned into the match set | `domain-settings.service.ts:420`; `login-uri.view.ts:163-168` |
| Cross-origin iframes | inline-menu candidates are chosen by the **tab's top-level URL** (`overlay.background.ts:499-541`); at fill time the frame URL is matched against the cipher's URIs; mismatch = `untrustedIframe` → `confirm()` for user-initiated fills, denial for page-load fills | `autofill.service.ts:1583-1605`; `insert-autofill-content.service.ts:108-119` |
| HTTP pages | `confirm()` if the page is `http:` and the item has an `https:` URI for that host | `autofill.service.ts:1618-1650` |
| HTTP Basic auth | answered through `webRequest.onAuthRequired`, proxies rejected, same-origin initiator required | `web-request.background.ts:160-205, 332-335` |

**Relevant to a Tailscale deployment:** the Public Suffix List contains `ts.net` and `*.c.ts.net` as private
suffixes (verified against https://publicsuffix.org/list/public_suffix_list.dat on 2026-12-10). With
`allowPrivateDomains: true` the registrable domain of `nas.tail1234.ts.net` is `tail1234.ts.net`, so
Bitwarden-style "base domain" matching treats **every machine in a tailnet as the same site**. Bare IPs and
`localhost` match on the full hostname only.

### 3.2 Inline menu: rendering and tamper resistance

Structure (`autofill/overlay/inline-menu/`):

```
page DOM (top frame only — bootstrap-autofill-overlay.ts:15-18)
└─ <random-name-xyz popover="manual">        custom element, name random per page (Firefox: plain <div>)
   └─ #shadow-root (closed)                   iframe-content/autofill-inline-menu-iframe-element.ts
      └─ <iframe src=ext://overlay/menu.html> extension page, has chrome.runtime; relay only
         └─ <iframe sandbox="allow-scripts" src=ext://overlay/menu-list.html>   opaque origin, no extension APIs
            └─ custom element with closed shadow root — the actual list UI
```

Defences found in code:

- Top layer: `popover="manual"` + `showPopover()`; when the page opens its own dialog/popover the menu is
  re-promoted (`hidePopover()`/`showPopover()`), with a back-off (5 refreshes / 5 s) after which the menu is
  disabled and the user sees an `alert()` ("topLayerHijackWarning")
  (`content/autofill-inline-menu-content.service.ts:23-34, 586-664`).
- **Opacity check**: the menu closes if computed opacity of `html` or `body` is ≤ 0.6 (l.672-694); attribute
  observers on `html`/`body` re-run it.
- `MutationObserver`s revert any attribute/style change on the host element and the iframe; >10 foreign
  mutations or a mutation storm closes the menu (l.475-528; `autofill-inline-menu-iframe.service.ts`
  `handleMutations`).
- Menu elements are kept as the last children of `body`; an element that keeps overriding gets its z-index
  demoted, and `elementFromPoint` at the menu centre is checked (l.740-812).
- Messaging: a per-tab random `portKey` on every port message (`overlay.background.ts:3661-3663, 3837-3848`),
  a per-container random `token` between the relay page and the sandboxed page, `event.source` identity
  checks, an allowlist of commands the UI may send (`pages/menu-container/autofill-inline-menu-container.ts`).
- All click/keyboard handlers ignore events with `isTrusted === false` (`utils/event-security.ts`).
- The list receives a projection: opaque ids `inline-menu-cipher-N`, name, username, icon URL, card subtitle,
  passkey rp/user name — **and the current TOTP code** when relevant (`overlay.background.ts:989-1022`). Never
  the password. This init message travels background → content-script port → `postMessage` (targeted at the
  extension origin) → relay page → sandboxed page, so it does transit the content script.

Not found: `IntersectionObserver` v2 (`trackVisibility`) or any occlusion test other than the
centre-point probe. Bitwarden's own principles say hostile pages are "out of scope, but not ignored" and that
these protections must not be presented as guarantees (`principles.md`, last section).

### 3.3 Save/update notification bar

Detection: content scripts report typed credentials (`formFieldSubmitted`), the background arms
`webRequest.onBeforeRequest`/`onCompleted` filters for that tab's origins and shows the prompt when a
POST-like request completes (`background/overlay-notifications.background.ts:242-430`). Rendering: an
`<iframe credentialless src=ext://notification/bar.html>` inside a closed shadow root on a host element with
the **fixed** tag name `bit-notification-bar-root`
(`overlay/notifications/content/overlay-notifications-content.service.ts:196-262`) — a stable marker that
their own principles now discourage. The bar page is a real extension page and talks to the background
directly.

---

## 4. Passkeys (WebAuthn)

- **Interception**: a MAIN-world page script saves the native functions and reassigns
  `navigator.credentials.create/get` (`autofill/fido2/content/fido2-page-script.ts:34-87`). There is no use of
  `chrome.webAuthenticationProxy`. Bitwarden's doc: "There are currently no browser APIs that allow extensions
  to provide passkeys alongside the browser's native implementation"
  (`contributing-docs/docs/architecture/deep-dives/passkeys/implementations/provider/browser-extension.md`).
- **Flow**: page script → `window.postMessage` handshake carrying a `MessageChannel` port (same-origin target,
  `isTrusted` and origin checked, sandboxed/opaque origins rejected —
  `fido2/content/messaging/messenger.ts:39-124`) → isolated content script → `runtime.sendMessage` →
  `Fido2Background` → `Fido2ClientService` → `Fido2AuthenticatorService` → popout UI.
- **Origin is never taken from the page**: the isolated content script adds
  `origin: location.origin` and `sameOriginWithAncestors: self === top`
  (`fido2-content-script.ts:141-145`). The client requires HTTPS (or localhost), validates rpId against origin
  including related-origin requests via `/.well-known/webauthn`, and rejects cross-origin frames
  (`libs/common/src/platform/services/fido2/fido2-client.service.ts:120-160, 282-305`,
  `domain-utils.ts`). The background additionally evaluates Permissions-Policy for the frame
  (`fido2/background/permissions-policy/`) and walks the ancestor frame chain against the user's blocked
  domains (`fido2.background.ts:377-447`).
- **Authenticator**: in the extension it is **TypeScript on WebCrypto**, not Rust
  (`libs/common/src/platform/services/fido2/fido2-authenticator.service.ts`); `bitwarden-wasm-internal` does
  not depend on `bitwarden-fido`. `bitwarden-fido` + the `passkey-rs` fork serve the mobile apps
  (`sdk-internal/crates/bitwarden-fido/Cargo.toml:32-35`).
- **Algorithms**: ES256 (P-256) and ES384 (P-384) only (`fido2-algorithms.ts`); the default offer when the RP
  sends none is ES256 + RS256, of which only ES256 is implementable. Attestation `fmt: "none"`, fixed AAGUID
  `d548826e-79b4-db40-a3d8-11116f7e8349`, backup-eligible flag set, only the `credProps` extension — **no PRF**.
- **Fallback**: the popout offers "use browser", which rejects with `fallbackRequested` and the page script
  calls the saved native function.
- **User verification is not real**: `handleUserVerification` asks for the master password only if the item
  has re-prompt enabled; otherwise it returns whatever the RP requested, so the UV flag is asserted on the
  strength of "vault is unlocked and the user clicked" (`autofill/popup/fido2/fido2.component.ts:486-498`,
  with a TODO; the doc says UV is "not yet fully" supported).

---

## 5. Message-passing trust boundaries

What the background can rely on, and what Bitwarden does with it:

| Mechanism | Detail | Evidence |
|---|---|---|
| Ingest tagging | every `runtime.onMessage` message is stamped with the browser-supplied `sender` under a private `Symbol` (non-writable) and tagged "external"; same-context messages travel on an `IntraprocessMessageSender` whose subject is a `#private` field, so "untagged" can only mean "published in this context" | `platform/utils/from-chrome-runtime-messaging.ts`; `platform/utils/web-ext-sender.ts`; `libs/messaging/src/{is-external-message,intraprocess-message.sender}.ts` |
| "Is this an extension page?" | `BrowserApi.senderIsInternal`: `sender.origin` equals the extension origin **and** `frameId` is 0 or absent (so a web-accessible page framed inside a website does not count) | `platform/browser/browser-api.ts:78-109` |
| Decrypted data only to extension pages | `GET_CIPHER_LIST_VIEWS`, `collectPageDetailsForPopup`, `fillCipherForPopup` all gate on `senderIsInternal`; the popup's fill passes a cipher **id** plus tab id/URL and the background re-fetches and re-checks | `background/runtime.background.ts:173-227` |
| Frame identity | handlers use `sender.tab`, `sender.frameId` and `webNavigation.getFrame` for the live frame URL, because `sender.url` is pinned at commit time for same-document navigations | `browser-api.ts:644-670`; `runtime.background.ts:256-265` |
| Sensitive retries stay in-process | commands retried after unlock are re-dispatched intraprocess and consumers drop them if tagged external | `overlay.background.ts:3579-3584`; `notification.background.ts:1670` |
| Web vault → extension | content-message-handler forwards only named commands, with the referrer derived from `event.origin`; the background checks the hostname against the configured web-vault hosts | `autofill/content/content-message-handler.ts:100-127`; `platform/utils/valid-vault-referrer.ts` |
| Foreground check before every fill | active tab of the focused window, re-checked at commit; tab URL must still equal the targeted URL | `orchestration/design.md` "Invariants" |

What reaches a content script (isolated world): the fill script with secrets for the frame being filled;
inline-menu init data (names, usernames, TOTP) in transit; notification-bar cipher metadata is requestable via
`bgGetDecryptedCiphers` without a sender check (`notification.background.ts:151, 256-306`) — metadata for the
current tab's matches, no passwords. A compromised renderer process therefore gets the credentials filled into
it, plus that metadata; it does not get the vault or the key.

Limits Bitwarden states itself: `senderIsInternal` is "best-effort … relies on the browser correctly
populating `sender.origin`"; a content script "running outside an isolated world" is treated as a real
possibility (`orchestration/design.md`, "Recorded activity reflects a real fill").

---

## 6. Server URL configuration

- **Model**: `Region` (US, EU, self-hosted) + `Urls { base, api, identity, webVault, icons, notifications,
  events, keyConnector, send, scim }`. With only `base` set, services are `base + /api | /identity | /icons |
  /notifications | /events` (`libs/common/src/platform/services/default-environment.service.ts:92-130,
  402-430`). Stored globally and per account.
- **UI**: a dialog with base URL plus optional per-service URLs; every field has an **HTTPS-only validator**
  (bypassed in dev builds) (`libs/angular/src/auth/self-hosted-env-config-dialog/self-hosted-env-config-dialog.component.ts:65-129`).
  `formatUrl` strips trailing slashes and prepends `https://` if no scheme is given
  (`default-environment.service.ts:340-351`).
- **No validation that the URL is a real server at save time.** `setEnvironment` just stores it. Afterwards the
  client polls `GET {api}/config` for version, feature flags, push settings and the fill-assist feed URL
  (`libs/common/src/platform/services/config/config-api.service.ts:14-16`). There is no server identity pinning
  beyond WebPKI.
- **Host permissions**: none requested at runtime — the manifest already holds all `https://*/*` and
  `http://*/*`. The only runtime permission requests in the codebase are `nativeMessaging` and `privacy`.
- **Client certificates / mTLS**: no code for it in the extension; requests go through the browser's network
  stack. Whether a certificate-selection prompt can be satisfied from a service-worker `fetch` is
  ⚠ still unverified: no Chrome/Mozilla doc covers it; the only hit is a forum report of
  `ERR_SSL_CLIENT_AUTH_CERT_NEEDED` from an MV3 worker `fetch`
  (https://groups.google.com/a/chromium.org/g/chromium-extensions/c/jm1c6KaDaRY); Chrome's
  `AutoSelectCertificateForUrls` policy suppresses the prompt
  (https://developer.chrome.com/docs/extensions/reference/api/certificateProvider). Not needed for a tailnet
  deployment. For SSO-cookie-protected load balancers the SDK has
  `bitwarden-server-communication-config`, whose README notes browser clients "naturally inherit cookies from
  the browser's cookie store".
- **Enterprise policy**: `chrome.storage.managed.environment` is read on install and applied as the
  self-hosted environment (`platform/services/browser-environment.service.ts:55-85`,
  `runtime.background.ts:646-647`). Firefox has no `managed_schema` (`__firefox__storage: null`).
- **Trusting the web vault origin**: messages from web pages are accepted only from the configured web-vault
  hostname; the code comment records a known gap when a self-hosted server's real vault URL differs from what
  the client was told (`valid-vault-referrer.ts`).

---

## 7. Published attacks and incidents (brief — a separate report covers this in depth)

Evidence level for this section: one web search per item today plus repo evidence; items marked **(K)** are from
my background knowledge (cutoff mid-2026) and were **not re-fetched today → treat as UNVERIFIED** until the
dedicated report confirms them. *Verification pass 2026-12-10: the three (K) rows were re-checked; results inline.*

| Attack | Root cause | Bitwarden response visible in code | Design rule |
|---|---|---|---|
| **DOM-based extension clickjacking** (Marek Tóth, DEF CON 33, Aug 2025; 11 managers tested incl. 1Password, Bitwarden, iCloud Passwords, LastPass) — https://thehackernews.com/2025/08/dom-based-extension-clickjacking.html, CERT/CC VU#516608 https://kb.cert.org/vuls/id/516608 | UI injected into the page's DOM inherits page-controlled rendering: opacity on `html`/`body`/host, overlays, top-layer ordering. One click on a fake cookie banner selects an item. | Fixed in 2025.8.0 (opacity); community post notes not all variants need opacity (https://community.bitwarden.com/t/should-i-be-worried-about-clickjacking/87988). Today's code: opacity threshold, `popover="manual"` re-promotion with back-off, mutation reverts, centre-point probe (§3.2); test page `test-the-web/client/docs/scenarios/security/clickjacking-top-layer-demo.mdx`. CERT/CC (Oct 2025): vendors "remain variably exposed". | Never let a single click on in-page UI release a secret. Prefer UI the page cannot style: popup, side panel, keyboard shortcut. |
| **Cross-origin iframe autofill** (Flashpoint, Mar 2023; flagged in the 2018 Cure53 audit) ✔ verified 2026-12-10 (https://flashpoint.io/blog/bitwarden-password-pilfering/; CVE-2018-25081, Bitwarden ≤ 2023.2.1, https://nvd.nist.gov/vuln/detail/CVE-2018-25081; known since a Nov 2018 assessment — ⚠ auditor name "Cure53" not re-checked) | fill decided by top-level URL; iframes of other origins got credentials; base-domain default matches hostile subdomains | `untrustedIframe` flag, `confirm()` for manual fills, denial for page-load fills, page-load fill off by default (§3.1) | Match per frame against the frame's own origin; default to host match. |
| **Inline-menu spoofing** | page draws a look-alike dropdown, or covers the real one | random element names, closed shadow roots, sandboxed inner frame; principles admit best-effort only | Do not train users to trust in-page UI; show the matched origin in trusted UI. |
| **Look-alike / shared-suffix domains** | registrable-domain matching depends on PSL quality; `ts.net` case in §3.1 | `tldts` with private suffixes; `DomainMatchBlacklist` for `script.google.com` (`utils.ts:74-76`) | Host-level default; ship PSL updates; never fuzzy-match. |
| **Extension supply chain** — Cyberhaven, Dec 2024 (OAuth phishing of a CWS publisher: ✔ verified 2026-12-10 — malicious OAuth app authorised 2024-12-24, build 24.10.4 live 2024-12-25 01:32 → 12-26 02:50 UTC, https://cyberhaven.com/blog/cyberhavens-chrome-extension-security-incident-and-what-were-doing-about-it; wider campaign "dozens" of extensions, https://www.techtarget.com/searchsecurity/news/366617636/Dozens-of-Chrome-extensions-hacked-in-threat-campaign; ⚠ still unverified: the "~35" count, found only in a secondary blog); npm worms (Shai-Hulud Nov 2025, axios backdoor Mar 2026 — cited in Bitwarden's own `adr/0030-adopt-pnpm.md`) | publisher account or build dependency compromised → signed malicious update auto-installs | `save-exact`, min-release-age, SHA-pinned Actions, move to pnpm (blocked lifecycle scripts), "every dependency is attack surface" for content scripts | CWS **Verified CRX uploads** (own signing key; https://developer.chrome.com/blog/verified-uploads-cws), hardware-key 2FA, tiny dependency tree, lifecycle scripts off, reproducible build. |
| **Secrets in extension memory / `storage.session`** | JS cannot zeroize; keys sit in plain session storage and multiple heaps (§2.1) | declared out of threat model except for the locked state; reload on lock | Keep key material in WASM memory of one context; store only a wrapped key in `storage.session`; reload on lock. |
| **Passkey hijack by page script** (SquareX "Passkeys Pwned", DEF CON 33) ✔ verified 2026-12-10 (talk 2025-08-10; a malicious extension or injected script intercepts `navigator.credentials.create/get` — https://sqrx.com/passkeys-pwned, https://infocondb.org/con/def-con/def-con-33/passkeys-pwned-turning-webauthn-against-itself) | `navigator.credentials` is patchable by any MAIN-world script, including the manager's own | origin taken in isolated world, never from page (§4) | Same; plus never accept rpId/origin from MAIN world. |

---

## 8. Cross-browser reality check (late 2026)

Only the rows marked ✔ were checked today (the delegated web research hit a rate limit). Everything else is
**(K) — background knowledge to mid-2026, UNVERIFIED today**; confirm before committing to a design.
**Verification pass 2026-12-10:** every former (K) statement below now carries ✔ / ✘ / ⚠ with its source;
one row (offscreen documents) was added because it drives the key-handling spike.

| Topic | Status |
|---|---|
| Firefox MV3 background | ✔ Still **event pages** (`background.scripts`); `service_worker` not supported in release (a Bugzilla entry closed this week still says so; gated behind `extensions.backgroundServiceWorker.enabled`). Declaring both keys works in Chrome 121+/Firefox 121+ (https://blog.mozilla.org/addons/?p=9142, https://wiki.mozilla.org/WebExtensions/BackgroundServiceWorker). ✔ Bitwarden still ships MV2 there (§1.1). ✔ verified 2026-12-10: meta bug 1573659 still NEW (https://bugzilla.mozilla.org/show_bug.cgi?id=1573659); the pref defaults to `false` and is **locked** in builds without `MOZ_WEBEXT_WEBIDL_ENABLED` (https://searchfox.org/firefox-main/source/modules/libpref/init/all.js); MDN: "`background.service_worker` is not supported" (https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/manifest.json/background). **New:** event pages are unloaded after **30 s idle** by default (`extensions.background.idle.timeout` = 30000 ms, clamped 0.1 s–5 min); an open native-messaging port exempts the page, pending listener promises reset the timer once (https://searchfox.org/firefox-main/source/toolkit/components/extensions/parent/ext-backgroundPage.js). MDN says message ports do *not* keep an event page alive (https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Background_scripts). So an MV3 Firefox background is as ephemeral as Chrome's worker — Bitwarden only avoids this by staying on MV2 `persistent: true`. |
| Firefox MV2 | ✔ verified 2026-12-10: no announced deprecation; Mozilla "no plans" to drop MV2 and promises ≥ 12 months' notice; blocking `webRequest` stays (https://blog.mozilla.org/addons/2024/03/13/manifest-v3-manifest-v2-march-2024-update/, https://blog.mozilla.org/addons/2024/05/14/manifest-v3-updates/); no later reversal found on the add-ons blog. |
| Firefox MV3 host permissions | ✔ verified 2026-12-10 (https://extensionworkshop.com/documentation/develop/manifest-v3-migration-guide/): from Fx 127 `host_permissions` and content-script hosts are shown in the install prompt and granted at install; users can "grant or revoke any host permission on an ad-hoc basis"; hosts added by an update are not shown (bug 1893232). An extension must cope with "no access to this site". On **Android** users cannot edit grants at all (see Android row). |
| Firefox data-collection consent | ✔ verified 2026-12-10: new extensions must declare `browser_specific_settings.gecko.data_collection_permissions` since **2025-11-03**; use `"required": ["none"]` when nothing is collected; supported in Fx desktop 140+ / Android 142+; existing add-ons "at a later date" — the announced H1-2026 extension to all add-ons is not confirmed on the blog (https://extensionworkshop.com/documentation/develop/firefox-builtin-data-consent/, https://blog.mozilla.org/addons/2025/10/23/data-collection-consent-changes-for-new-firefox-extensions/). Once used, the key must stay in all later versions. ✔ Bitwarden's AMO entry shows it empty. |
| Firefox for Android | ✔ open ecosystem since **2023-12-14** (Fx 120 cycle) (https://blog.mozilla.org/addons/2023/12/14/a-new-world-of-open-extensions-on-firefox-for-android-has-arrived/). ✔ no `sidebarAction`, no `menus`/`contextMenus`, no native messaging (MDN browser-compat-data, `firefox_android: false`, https://github.com/mdn/browser-compat-data/tree/main/webextensions/api). ✘ corrected: `commands` and `windows` are **not supported at all** on Android (BCD `false`; "only one Firefox on Android 'window'"), not "limited". ✔ popup "opens as an overlay, covering the browser window until the user closes the overlay" (https://extensionworkshop.com/documentation/develop/differences-between-desktop-and-android-extensions/). `storage.session` and `scripting` are available (BCD mirrors desktop 115+/102+); `storage.managed` is not; there is no `offscreen` in any Firefox. **New:** Mozilla recommends **MV2 for Android** because MV3 host-permission requests are not visually indicated and users cannot edit host grants in the Add-ons Manager (https://extensionworkshop.com/documentation/develop/developing-extensions-for-firefox-for-android/, updated 2026-10-18). ✔ Bitwarden does not target it. Autofill content scripts work normally: ⚠ still unverified — APIs are present, real-world fill on Android not tested. |
| Safari | ✔ verified 2026-12-10 (https://developer.apple.com/documentation/safariservices/distributing-your-safari-web-extension): ships inside a macOS/iOS/visionOS app; Apple Developer Program required to distribute; macOS via App Store or Developer ID + notarization; iOS/visionOS via App Store (TestFlight / ad-hoc for beta). ✔ iOS needs a non-persistent background (BCD `background.persistent`); Safari 15.4+ also accepts `service_worker` but prefers `scripts` (MDN `background`). ✔ `storage.session` from Safari 16.4 (BCD). No `offscreen`: ⚠ still unverified — absent from Apple's compatibility doc and BCD, but no explicit statement. ✔ native messaging only to the containing app (BCD note → Apple "messaging between the app and JavaScript"). `webRequest` limited (✔ no `onAuthRequired`, per `web-request.background.ts:262`). WWDC25 web-based packager that avoids a Mac: ✘ corrected — it exists but was presented at **WWDC26** (session 216): App Store Connect → Users and Access → Xcode Cloud → Safari Web Extension Packager, from any browser, no Mac/Xcode; requires Apple Developer Program, uses the 25 Xcode-Cloud hours/month, output goes to TestFlight / App Store only (https://developer.apple.com/documentation/safariservices/packaging-and-distributing-safari-web-extensions-with-app-store-connect, https://developer.apple.com/videos/play/wwdc2026/216/); forum threads (Sept 2026) report the upload section missing for some accounts. |
| Chrome distribution | ✔ verified 2026-12-10: "Windows and Mac installs must come from Chrome Web Store" (their `update_url` must point to CWS) except enterprise policy; Linux may use an external CRX / self-hosted update XML (https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions). ✔ one-time registration fee (https://developer.chrome.com/docs/webstore/register; amount US$5 per https://blog.chromium.org/2020/03/new-developer-dashboard-and.html — current docs do not state it). ✔ "Unlisted" = no listing, installable by anyone with the URL; "Private" = trusted testers / Google Groups (https://developer.chrome.com/docs/webstore/cws-dashboard-distribution). ✔ Verified CRX uploads (2025-05-07): opt in on the item's Package tab with an RSA public key; every later upload must be a CRX signed with it; CWS still re-signs with its own key; a lost key means CWS support, "up to one week"; opt-out/rotation not documented (https://developer.chrome.com/blog/verified-uploads-cws, https://developer.chrome.com/docs/webstore/update). ✔ No remotely hosted code — explicitly "JavaScript and WASM" (https://developer.chrome.com/docs/extensions/develop/migrate/remote-hosted-code); WASM must be bundled. |
| Firefox distribution | ✔ verified 2026-12-10: release/beta Firefox only install Mozilla-signed add-ons (unsigned only in Developer Edition/Nightly/ESR with `xpinstall.signatures.required=false`); **unlisted** = signed but self-distributed, via AMO upload, `web-ext sign` (v8+: listed or unlisted) or the V5 API (https://extensionworkshop.com/documentation/publish/signing-and-distribution-overview/). ✔ Source submission is required for minified, bundled or "otherwise machine-generated" code, and the policies apply to listed *and* self-distributed add-ons (§3.1, https://extensionworkshop.com/documentation/publish/add-on-policies/, updated 2026-12-01). The reviewer rebuilds with open-source tools run locally and "there must be no differences"; default reviewer box is Ubuntu 24.04 ARM64 with Node 24 — a Rust→WASM toolchain must be specified in the README; source zip ≤ 200 MB (https://extensionworkshop.com/documentation/publish/source-code-submission/). ✔ Bitwarden's CI builds a source zip "for reviewers" and fails if a file exceeds 5 MB (`build-browser.yml:174-215, 359-378`). |
| Edge Add-ons | ✔ verified 2026-12-10: "There is no registration fee"; Partner Center account with a Microsoft account (MSA) as primary owner; separate submission and review at Partner Center (https://learn.microsoft.com/en-us/microsoft-edge/extensions/publish/create-dev-account, updated 2026-09-02). |
| WASM in MV3 worker | ✔ works with `'wasm-unsafe-eval'` (part of Chrome's minimum extension-page CSP, https://developer.chrome.com/docs/extensions/reference/manifest/content-security-policy; required in Firefox MV3, migration guide); ✔ no dynamic `import()` in the worker, static `import` needs `"type": "module"` (https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/basics) (§2.3). Top-level await: ✔ verified 2026-12-10 — the Service Worker spec rejects registration with `TypeError` if the script or any static import is an async module (Update algorithm, "Is Async Module", https://w3c.github.io/ServiceWorker/#update-algorithm; Firefox bug 1669612, fixed in 85); initialise lazily behind a promise. **SIMD** Chrome 91 / Firefox 89 / Safari 16.4 (BCD `webassembly/fixed-width-SIMD`). **Threads** need `SharedArrayBuffer` = cross-origin isolation: Chrome extensions can opt in via `cross_origin_embedder_policy` + `cross_origin_opener_policy` (Chrome 93) but isolation "is not fully implemented for service and shared workers" (https://developer.chrome.com/docs/extensions/develop/concepts/cross-origin-isolation); Firefox rejects those keys (bug 1673477 open, https://bugzilla.mozilla.org/show_bug.cgi?id=1673477) → plan single-threaded WASM. **Memory**: wasm32 up to 4 GiB in V8 since Chrome 83 (https://v8.dev/blog/4gb-wasm-memory); Argon2id at 64–256 MiB is well inside; behaviour on low-RAM Android ⚠ not checked. |
| Worker lifetime | ✔ verified 2026-12-10 (https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle): terminated after 30 s idle (reset by events and, since Chrome 110, extension API calls); 5 min per single event/API call; 30 s max wait for a `fetch()` response. Native-messaging port keeps it alive (Chrome 105); offscreen-document messages reset the timers (109); since Chrome 114 *sending messages* on a long-lived port keeps it alive but merely opening/holding a port does not — so an open popup port pins the worker only while it talks. WebSocket activity extends it (Chrome 116) only if messages flow within each 30 s window; Google's sample sends a keepalive every 20 s (https://developer.chrome.com/docs/extensions/how-to/web-platform/websockets). Min alarm period 30 s (Chrome 120) ✔. |
| `storage.session` | ✔ verified 2026-12-10 (https://developer.chrome.com/docs/extensions/reference/api/storage): "stored in-memory and will not be persisted to disk"; 10 MB (1 MB before Chrome 112, BCD); "not exposed to content scripts" by default (`TRUSTED_CONTEXTS`), `setAccessLevel` can widen it; held "while an extension is loaded" → survives worker restarts; "cleared if the extension is disabled, reloaded, updated, and when the browser restarts". Firefox 115+ ✔: in memory for the browser session, cleared on browser stop / disable / uninstall, not exposed to content scripts (https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/storage/session); **note:** Firefox has **no `setAccessLevel`** (BCD `false`; bug 1823717 open) and quota APIs only from 131. Safari 16.4+. ✔ Bitwarden works around the quota by encrypting large objects into `storage.local` (§2.1). |
| Offscreen documents *(row added in verification pass)* | ✔ verified 2026-12-10 (https://developer.chrome.com/docs/extensions/reference/api/offscreen): Chrome 109+, Chromium only (Firefox/Safari have none, https://github.com/w3c/webextensions/issues/170); one per profile; `reasons` ∈ {TESTING, AUDIO_PLAYBACK, IFRAME_SCRIPTING, DOM_SCRAPING, BLOBS, DOM_PARSER, USER_MEDIA, DISPLAY_MEDIA, WEB_RTC, CLIPBOARD, LOCAL_STORAGE, WORKERS, BATTERY_STATUS, MATCH_MEDIA, GEOLOCATION} plus a free-text `justification`; "The AUDIO_PLAYBACK reason sets the document to close after 30 seconds without audio playing. All other reasons don't set lifetime limits." Only `chrome.runtime` is available inside. Technically an offscreen document can therefore hold a WASM key in memory across worker restarts; but no reason describes "hold state" — ⚠ still unverified whether CWS review accepts e.g. `WORKERS` for that (no policy text found). From Chrome 157 the worker can write the clipboard directly. |
| WebAuthn/PRF from extension pages | ✘ corrected / refined (2026-12-10). **Chrome**: an extension page may claim its own ID as RP ID, and Chrome then uses the *whole origin* `chrome-extension://<id>` as effective RP ID (`ChromeWebAuthenticationDelegate::MaybeGetRelyingPartyIdOverride`, https://chromium.googlesource.com/chromium/src/+/HEAD/chrome/browser/webauthn/chrome_web_authentication_delegate.cc) — credentials are bound to that one extension ID. Since **Chrome 122** it may also claim an RP ID covered by its host permissions — exact host only: no claiming a parent domain from a subdomain permission, no non-default ports, no eTLDs (private PSL entries such as `ts.net` included), no IPs (same file; https://lists.w3.org/Archives/Public/public-webauthn/2023Dec/0078.html). **Firefox 150+**: host-permission RP IDs only; the extension's own origin is rejected with `SecurityError` (bug 1693562 still open on 159.0.1, patch pending; https://bugzilla.mozilla.org/show_bug.cgi?id=1693562, https://bugzilla.mozilla.org/show_bug.cgi?id=1956484); `clientDataJSON.origin` is a stable `moz-extension://<sha256(add-on ID)>`; the **action popup closes when the WebAuthn prompt opens** (bug 2026687 open) → run the ceremony in an extension tab/window (https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Use_the_web_authn_api). **Safari**: `NotAllowedError` from extension pages, no supported path as of Mar 2026 (https://developer.apple.com/forums/thread/774351). **PRF**: ✔ works from a Chromium extension popup in production — Bitwarden ships PRF unlock there with the web-vault hostname as RP ID and switches it off on non-Chromium browsers (`clients/libs/key-management-ui/src/lock/services/default-webauthn-prf-unlock.service.ts:42-46, 245-262`). ⚠ still unverified: PRF with the scheme-prefixed own-origin RP ID per authenticator (iCloud Keychain, Windows Hello, Google Password Manager), and PRF from Firefox extension pages (Firefox PRF exists since 135, Android 149, per Bugzilla). `webAuthenticationProxy` ✔ verified: lets "remote desktop software running on a remote host intercept" WebAuthn requests, one active proxy (https://developer.chrome.com/docs/extensions/reference/api/webAuthenticationProxy); ✔ Bitwarden's docs say no provider API exists. |
| Side panel | ✔ verified 2026-12-10: `chrome.sidePanel` Chrome 114+, `open()` Chrome 116+ "may only be called in response to a user action", `close()` Chrome 141+ (https://developer.chrome.com/docs/extensions/reference/api/sidePanel) (✔ code comment `context-menu-clicked-handler.ts:323`); Firefox `sidebar_action` (desktop only); none in Safari (BCD `sidePanel`: Firefox/Safari `false`). |
| Popover / top layer | ✘ corrected: Popover API is **Baseline 2025** (newly available since Jan 2025), not 2024 (https://developer.mozilla.org/en-US/docs/Web/API/Popover_API). ✔ "the last element in the top layer is rendered on top of everything else" (CSS Positioned Layout 4 §3, https://drafts.csswg.org/css-position-4/#top-layer), so a page can always re-show its own popover above yours — ✔ hence Bitwarden's re-promotion loop and back-off (§3.2). |
| Closed shadow roots | ✔ verified 2026-12-10: page scripts cannot reach them, but CSS uses the flattened tree (shadow tree = host's contents) "for all purposes after Selectors (including inheritance and box construction)" (https://drafts.csswg.org/css-shadow-1/) and opacity composites "the element (including its descendants)" (https://drafts.csswg.org/css-color-4/#transparency) → ancestor opacity/filters/transform apply to closed-shadow content. ⚠ Nuance not tested: a top-layer host is rendered as a sibling of the root, so ancestor clipping/positioning stop applying; the host's own, page-writable styles still apply. ✔ extensions can pierce page roots via `dom.openOrClosedShadowRoot`. |
| `use_dynamic_url` | ✔ Bitwarden sets it; reliability across Chrome versions: ✔ verified 2026-12-10 — the key "had no effect" in Chrome 88–129 and is honoured from **Chrome 130** (BCD `web_accessible_resources.use_dynamic_url`; PSA https://groups.google.com/a/chromium.org/g/chromium-extensions/c/Nr3QNKFv74c — the 130 rollout broke content-script loading for tools that had it enabled; a fix followed). The dynamic ID is regenerated per session (browser restart / extension reload). Firefox: ✔ key unsupported; `moz-extension://` UUID "randomly generated for every browser instance", not the add-on ID (https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/manifest.json/web_accessible_resources). Safari: base URL always dynamic (BCD). |

---

## 9. Build and tooling

- **Bitwarden**: Nx 23 monorepo, **Angular 21** popup, **webpack 5** with `@ngtools/webpack`, babel, Tailwind 3;
  Lit 3 for injected UI; background built as a separate webpack config (`ts-loader`, target `webworker`)
  (`clients/package.json`, `apps/browser/webpack.base.js`). Content/notification/overlay bundles are excluded
  from minification and source maps (l.131-134, 330), presumably for store review.
- **Size**: release zips for 2026.11.0 — Chrome 31.7 MB, Firefox 25.3 MB (GitHub release assets); AMO reports
  the XPI at 28.1 MB. Builds need an 8 GB Node heap (`package.json`).
- **Dependencies** (whole monorepo, not browser-only): 58 direct + 117 dev dependencies; `package-lock.json`
  has 3,459 packages, 643 non-dev.
- **Supply-chain controls**: `save-exact=true` and a min-release-age policy (`.npmrc`), Actions pinned by SHA,
  ADR 0030 (2026-06) to move to pnpm, a stated rule that content-script dependencies need separate
  justification (`principles.md`).
- **Reproducibility**: none claimed. No `SOURCE_DATE_EPOCH`, provenance attestation or checksum publication in
  `build-browser.yml`; the only "source build" is the reviewer zip for stores. The WASM SDK arrives as a
  prebuilt npm package (`@bitwarden/sdk-internal`).
- **Lean alternatives, maturity only (K, not re-checked today)**: plain esbuild or Vite/Rollup with a
  hand-written manifest is fully adequate for an extension and gives the smallest toolchain. WXT is the most
  active framework (Vite-based, MV2+MV3 output for Chrome/Firefox/Safari), Plasmo is in low-maintenance mode,
  CRXJS revived in 2025. Preact, Svelte 5, Lit and Solid are all mature; Lit is what Bitwarden trusts in-page.
  `webextension-polyfill` is no longer necessary for promise support in Chrome.
  ✔ verified 2026-12-10 via the GitHub API: `wxt-dev/wxt` pushed 2026-12-10, release 2026-11-21;
  `PlasmoHQ/plasmo` last release v0.90.5 on 2025-05-17 (repo still receives commits) → low-maintenance holds;
  `crxjs/chrome-extension-tools` vite-plugin v2.7.0 on 2026-06-19. **New:** `mozilla/webextension-polyfill` is
  **archived** (2026-07), and Chrome 148 ships a native `browser.*` namespace in which the polyfill is a no-op
  (https://developer.chrome.com/docs/extensions/develop/concepts/browser-namespace). Framework-vs-esbuild
  adequacy is a judgement, not re-checked.

---

## 10. Test corpus

| Repo | Contents | Licence |
|---|---|---|
| `test-the-web` | Docusaurus + Express "pattern library": ~60 abstracted form pages under `client/docs/forms/{login,create,update,multi-step,payment,identity,search,subscribe}` — shadow-root (open/closed) inputs, nested and sandboxed iframes, honeypots, hidden logins, top-layer dialog/popover logins, ARIA focus traps, multi-input OTP, `autocomplete=off`, Basic auth — plus `scenarios/security/clickjacking-top-layer-demo` and stability cases | GPL-3.0 |
| `browser-interactions-testing` (BIT) | Playwright suite driving a real Chromium build of the extension against test-the-web (`tests/static`), ~95 live public sites (`constants/public/test-pages.ts`, no sign-in), trigger tests (page load, popup), a11y, fill-assist, benchmarks; uses a Docker "Bitwarden Lite" server and seeds the vault via CLI. Chromium only. | GPL-3.0 |
| `map-the-web` | `maps/forms/forms.jsonc` (55 KB, ~30 hosts) + JSON schema: per host/path CSS selectors for fields, with `>>>` for shadow/iframe crossing. Explicitly experimental. | GPL-3.0 |

Use for a new project: run test-the-web unmodified as an external fixture server in CI (running GPL software
as a test target does not affect your code's licence); write your own Playwright harness; add your own pattern
pages for cases you care about (per-frame origin matching, tailnet hosts). Copying pages, selectors or the map
data into your repo makes that part GPL-3.0. Design the field classifier so a selector map can be plugged in
later.

---

## 11. Licensing

- `clients`: GPL-3.0 by default; everything under `/bitwarden_license` is Bitwarden License v1.0 (internal
  dev/test only, no production use) (`clients/LICENSE.txt`). The browser OSS build excludes it; `bit-browser`
  is the commercial variant.
- `sdk-internal`: "GPL-3.0 **or** Bitwarden SDK License v2.0" at your choice; `bitwarden_license` directories SDK
  licence only (`sdk-internal/LICENSE`). `passkey-rs`: MIT/Apache-2.0.
- Trademarks are not licensed.
- Implication: reading the code to learn architecture and behaviour is fine; ideas, protocols and heuristics
  are not copyrightable. Copying or closely translating code (for instance the keyword lists in
  `autofill-constants.ts` or the fill-script generator) creates a derivative work that must be GPL-3.0. If
  PassReach is GPL-3.0-compatible this is a non-issue; if it is to be MIT/Apache, keep a clean separation and
  do not paste. Not legal advice.

---

## 12. Synthesis

### Hardest engineering problems
1. **In-page UI that a hostile page cannot redress.** Bitwarden's inline menu needs ~6k lines of defence and is
   still declared best-effort.
2. **Ephemeral worker + secrets.** Fast cold start with WASM, state that survives restarts, and no plaintext
   key in `storage.session`.
3. **Field classification on the real web** (shadow DOM, SPAs, multi-step, iframes): heuristics plus a curated
   map plus a regression corpus.
4. **Per-frame origin correctness under navigation races** — the reason for the orchestrator's
   read-then-commit design.
5. **Three platforms, three background models** (Chrome worker, Firefox event page, Safari/iOS native wrapper;
   Firefox Android without sidebars, menus, `commands` or `windows`). Verification pass: the Chrome worker and
   the Firefox MV3 event page both die after ~30 s idle, so "survives restarts" is a problem on both.
6. **Passkey provider by monkey-patching**, with real user verification and safe fallback.

### Design rules for a new extension
1. No secret-releasing click inside page DOM. Default to popup / side panel / shortcut; make any inline menu
   opt-in.
2. Decide and verify the fill target in the background: per frame, by the frame's live origin, foreground tab
   only, re-checked at commit.
3. Default URI match = host (with port); base-domain only by explicit choice. Treat `ts.net`, IPs and
   `localhost` as host-only.
4. Content scripts get nothing until the user acts, then only the fields for that frame; no vault metadata
   push; no third-party code in content scripts.
5. Authenticate every message by browser-supplied sender (origin + frameId + tab), never by payload; separate
   in-process and cross-context buses.
6. Keys live in one context's WASM memory; anything in `storage.session` is wrapped; lock = reload.
   *Verification pass:* no background context outlives ~30 s idle (Chrome worker; Firefox event page), so the
   "one context" can only be an offscreen document (Chrome only, no lifetime limit, ⚠ store-policy fit
   unverified) or the key must be re-hydrated from `storage.session` (in-memory, survives background restarts,
   cleared on reload/update/browser restart, no content-script access by default in Chrome and Firefox).
   Wrapping the copy in `storage.session` only adds protection if the wrapping key survives somewhere else
   (offscreen document on Chrome); on Firefox there is no such place.
7. Narrow permissions: fixed server origin instead of all-hosts `fetch`; consider optional host permissions for
   autofill. *Verification pass:* `activeTab` covers the top-level page and **same-origin** frames only; in
   MV3 a cross-origin iframe needs its own host permission in every browser
   (https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/activeTab_permission). On Firefox
   for Android users cannot manage MV3 host grants (Mozilla recommends MV2 there).
8. Supply chain: own CRX signing key (verified uploads), reproducible build with published hashes, pinned
   minimal dependencies, lifecycle scripts off.

### Things that contradict common assumptions
- Bitwarden is **not** "MV3 everywhere": Firefox and Safari ship MV2 with a persistent background.
- The unlocked user key is stored **unwrapped** in `chrome.storage.session`; the decrypted vault is written to
  disk (encrypted under a session key).
- The extension's passkey authenticator is TypeScript/WebCrypto, not the Rust SDK, has no PRF, and its **UV flag
  is not backed by a verification**.
- Chrome's side panel is not used for the vault.
- Autofill-on-page-load is off by default; the inline menu is switched on at install
  (`runtime.background.ts:~643`).
- Passwords do reach the content script (isolated world) at fill time; the TOTP code reaches the inline-menu
  frame before any click.
- There is no reproducible-build story, and the extension is ~30 MB.
- A self-hosted URL is accepted without any server check; host permissions are simply "all sites".

### Open / unverified
Section 8 rows marked (K); section 7 rows marked (K); mTLS from a worker `fetch`; PRF from extension pages;
`use_dynamic_url` reliability; current WXT/Plasmo status.
*After the 2026-12-10 verification pass, still open:* mTLS from a worker `fetch`; whether CWS accepts an
offscreen document used as key holder; PRF with a `chrome-extension://` own-origin RP ID per authenticator and
PRF from Firefox extension pages; Safari `offscreen`; real-world fill on Firefox for Android; WASM memory on
low-RAM Android; Cyberhaven "~35" count; auditor name for the 2018 assessment; top-layer vs ancestor-opacity
nuance.

---

## Verification pass (2026-12-10)

Scope: every (K), UNVERIFIED and inferred platform statement in this file, re-checked against primary sources
(developer.chrome.com, Chromium source, MDN + browser-compat-data, extensionworkshop.com, blog.mozilla.org,
bugzilla.mozilla.org, Firefox source on searchfox, developer.apple.com, learn.microsoft.com, W3C/WHATWG/CSSWG
specs) or, for Bitwarden behaviour, against the code. Result counts: **✔ 40 · ✘ 6 · ⚠ 10**.

| # | Claim | Before | Result | Source | Changes a design conclusion? |
|---|---|---|---|---|---|
| 1 | Firefox MV3 background = event page; `service_worker` not in release | ✔ (search level) | ✔ pref `extensions.backgroundServiceWorker.enabled` = false, **locked** outside WebIDL builds; meta bug still NEW | searchfox `all.js`; bugzil.la/1573659; MDN `background` | no |
| 2 | Firefox event page idle unload | — (new) | ✔ 30 s default (`extensions.background.idle.timeout`, clamp 0.1 s–5 min); native-messaging port exempts; ports do not | searchfox `ext-backgroundPage.js`; MDN Background_scripts | **yes** — Firefox MV3 is as ephemeral as Chrome; no "durable background" to hold keys |
| 3 | Firefox MV2 not deprecated, blocking `webRequest` stays | (K) | ✔ "no plans", ≥ 12 months' notice | blog.mozilla.org/addons 2024-03-13, 2024-05-14 | no |
| 4 | Firefox MV3 host permissions granted at install (Fx 127), user-revocable | (K) | ✔ | extensionworkshop MV3 migration guide | no |
| 5 | `data_collection_permissions` required for new extensions (Nov 2025) | (K) | ✔ since 2025-11-03; `["none"]` if nothing collected; Fx 140+/Android 142+ | extensionworkshop firefox-builtin-data-consent; add-ons blog 2025-10-23 | no (manifest detail) |
| 6 | Firefox Android open ecosystem since Fx 120 (Dec 2023) | (K) | ✔ 2023-12-14 | add-ons blog 2023-12-14 | no |
| 7 | Firefox Android: no `sidebarAction`, `contextMenus`, native messaging; popup as overlay | (K) | ✔ | BCD; extensionworkshop differences page | no |
| 8 | Firefox Android: `commands`/`windows` "limited" | (K) | ✘ **not supported at all** | BCD `commands`, `windows` (`firefox_android: false`) | **yes** — no keyboard-shortcut fill and no pop-out-window flows on Android |
| 9 | Mozilla recommends MV2 for Android (MV3 host grants not editable) | — (new) | ✔ | extensionworkshop developing-for-Android (2026-10-18) | **yes** — "optional host permissions" (rule 7) is unusable on Android; consider an MV2 Android build or install-time hosts |
| 10 | Autofill content scripts work normally on Firefox Android | (K) | ⚠ APIs present (`scripting`, content scripts); behaviour not tested | BCD | no (test item) |
| 11 | Safari: native app wrapper, Developer Program, Mac App Store or Developer ID + notarization, iOS App Store | (K) | ✔ | developer.apple.com distributing-your-safari-web-extension | no |
| 12 | Safari: iOS non-persistent background; native messaging only to containing app; `storage.session` | (K) | ✔ (Safari 16.4+ for `storage.session`) | BCD; MDN `background` | no |
| 13 | Safari: no `offscreen` | (K) | ⚠ absent from Apple compat doc and BCD, no explicit statement | — | no |
| 14 | Web-based Safari packager "WWDC25" | UNVERIFIED | ✘ exists, but **WWDC26**; any browser, no Mac; Developer Program + Xcode Cloud hours; TestFlight/App Store only | developer.apple.com packaging-…-with-app-store-connect; WWDC26 session 216 | **yes** — a Safari build is possible without a Mac (still paid program, App Store only) |
| 15 | Chrome: Windows/macOS install only via CWS or enterprise policy; Linux self-host | (K) | ✔ | developer.chrome.com install-extensions | no |
| 16 | CWS one-time US$5 fee; "unlisted" visibility | (K) | ✔ one-time (amount from 2020 Chromium blog; current docs silent); unlisted = URL-only | developer.chrome.com register, cws-dashboard-distribution | no |
| 17 | Verified CRX uploads | ✔ | ✔ + every upload must be CRX signed with the key; lost key → CWS support "up to one week"; opt-out not documented | developer.chrome.com/docs/webstore/update | no (key-custody runbook) |
| 18 | No remotely hosted code; WASM must be bundled | (K) | ✔ RHC explicitly includes WASM | developer.chrome.com remote-hosted-code | no |
| 19 | Firefox: Mozilla signing required; unlisted via `web-ext sign`, self-hosted | (K) | ✔ | extensionworkshop signing-and-distribution-overview | no |
| 20 | Firefox source submission when bundled/minified | (K) | ✔ also "machine-generated"; applies to self-distributed; reviewer rebuild must match exactly; default env Ubuntu 24.04 ARM64 | add-on policies §3.1; source-code-submission | **yes** — the Rust→WASM build must be reproducible on Mozilla's reviewer box, toolchain documented |
| 21 | Edge Add-ons: free registration, separate review | (K) | ✔ "no registration fee" | learn.microsoft.com create-dev-account | no |
| 22 | Top-level await not allowed in service workers | (K) | ✔ registration rejected (`TypeError`) if any static module is async | w3c.github.io/ServiceWorker Update algorithm; bugzil.la/1669612 | no (lazy init already planned) |
| 23 | `wasm-unsafe-eval`; static import only in worker | ✔ | ✔ | developer.chrome.com CSP, service-workers/basics; Firefox migration guide | no |
| 24 | WASM SIMD / threads in extensions | — (new) | ✔ SIMD Chrome 91/Fx 89/Safari 16.4; threads need COI — not fully implemented for extension workers in Chrome, manifest keys rejected by Firefox | BCD; developer.chrome.com cross-origin-isolation; bugzil.la/1673477 | **yes** — Argon2id single-threaded in WASM |
| 25 | WASM memory headroom for Argon2id 64–256 MiB | — (new) | ✔ wasm32 up to 4 GiB (V8, Chrome 83) | v8.dev/blog/4gb-wasm-memory | no |
| 26 | Worker lifetime: 30 s idle, 5 min/event, WebSocket (116), native ports, alarm 30 s (120) | (K) | ✔ + WebSocket only with traffic inside each 30 s window (20 s keepalive); since 114 an open port alone does not keep it alive | developer.chrome.com lifecycle, websockets | **yes** — a popup port does not pin the worker; keepalive must exchange messages |
| 27 | `storage.session`: in-memory, 10 MB (112+), survives worker restarts, cleared on reload/browser restart; Firefox 115+ | (K) | ✔ (also cleared on disable/update) | developer.chrome.com storage; MDN storage/session; BCD | **yes** — the only cross-browser carrier that survives background restarts |
| 28 | `storage.session` default = trusted contexts only | inferred (§2.1) | ✔ Chrome and Firefox; Firefox has no `setAccessLevel` at all | developer.chrome.com storage; BCD; MDN | no |
| 29 | Offscreen documents: reasons, lifetime | — (new) | ✔ 15 reasons; only AUDIO_PLAYBACK auto-closes; only `runtime` API; Chromium only | developer.chrome.com offscreen | **yes** — Chrome-only option to keep a WASM key alive across worker restarts |
| 30 | Offscreen document as long-term key holder accepted by CWS | — (new) | ⚠ no policy text found; no reason fits "hold state" | — | yes (risk to evaluate in E-02) |
| 31 | Chrome extension page can use its own origin as RP ID | (K) | ✔ effective RP ID is the whole origin `chrome-extension://<id>` | Chromium `chrome_web_authentication_delegate.cc` | **yes** — credentials bound to one extension ID |
| 32 | Extension pages may claim host-permission RP IDs | UNVERIFIED | ✔ Chrome 122+ (exact host, port 443, no eTLD/private suffix, no IP); Firefox 150+ | Chromium source; W3C list 2023-12-13; MDN Use_the_web_authn_api; bugzil.la/1956484 | **yes** — use the server hostname (e.g. `vault.<tailnet>.ts.net`) as RP ID: one credential for web + Chrome + Firefox |
| 33 | Firefox extension own-origin RP ID | UNVERIFIED | ✘ rejected with `SecurityError` (bug 1693562 open, patch pending) | bugzil.la/1693562 | **yes** |
| 34 | Firefox: WebAuthn from the action popup | — (new) | ✔ popup closes when the prompt opens (bug 2026687 open) | MDN Use_the_web_authn_api; bugzil.la/2026687 | **yes** — Firefox unlock UI must be a tab/window |
| 35 | Safari: WebAuthn from extension pages | UNVERIFIED | ✘ `NotAllowedError`; no supported path (Mar 2026) | developer.apple.com/forums/thread/774351 | **yes** — no passkey/PRF unlock on Safari |
| 36 | PRF available from Chromium extension pages | UNVERIFIED | ✔ Bitwarden ships PRF unlock in Chromium extensions (host-permission RP ID), disabled elsewhere | `default-webauthn-prf-unlock.service.ts:42-46, 245-262` | **yes** — PRF unlock is viable on Chromium |
| 37 | PRF with own-origin RP ID per authenticator; PRF from Firefox extension pages | UNVERIFIED | ⚠ not documented; Firefox PRF exists (135, Android 149) but untested from extensions | Bugzilla PRF bugs | yes (prototype before committing) |
| 38 | `webAuthenticationProxy` is for remote desktop, not a provider API | (K) | ✔ | developer.chrome.com webAuthenticationProxy | no |
| 39 | `sidePanel` 114+, `open()` needs user gesture | (K) | ✔ (`open()` 116+, `close()` 141+) | developer.chrome.com sidePanel | no |
| 40 | Popover API Baseline 2024 | (K) | ✘ Baseline **2025** (Jan 2025) | MDN Popover_API | no |
| 41 | Top layer: last shown is on top | (K) | ✔ | CSS Positioned Layout 4 §3 | no |
| 42 | Closed shadow content inherits ancestor opacity/filters | (K) | ✔ flat tree + opacity compositing | CSS Shadow 1; CSS Color 4 §3.3 | no |
| 43 | Top-layer host escapes ancestor opacity | — (new) | ⚠ spec renders top-layer boxes as root siblings; not tested in browsers | CSS Positioned Layout 4 §3 | no |
| 44 | `use_dynamic_url` unreliable | UNVERIFIED | ✔ no effect in Chrome 88–129, honoured from 130 (rollout broke some tools, then fixed) | BCD; chromium-extensions PSA | yes (minor) — only effective with `minimum_chrome_version` ≥ 130 |
| 45 | Firefox random per-install extension UUID | (K) | ✔ "randomly generated for every browser instance"; `use_dynamic_url` unsupported | MDN web_accessible_resources; BCD | no |
| 46 | `activeTab` + `scripting` enough for user-initiated fill in all frames (incl. cross-origin) | (K)/question | ✘ top-level + **same-origin** frames only; cross-origin frames need host permission (MV3, all browsers) | MDN activeTab_permission; developer.chrome.com activeTab | **yes** — cross-origin iframe fill needs a runtime host-permission request |
| 47 | mTLS from a worker `fetch` | UNVERIFIED | ⚠ no doc; one forum report of `ERR_SSL_CLIENT_AUTH_CERT_NEEDED` | chromium-extensions thread | no (not needed on a tailnet) |
| 48 | Flashpoint cross-origin iframe autofill (Mar 2023) | (K) | ✔ CVE-2018-25081 | flashpoint.io; NVD | no |
| 49 | …flagged in the 2018 "Cure53" audit | (K) | ⚠ Nov 2018 assessment confirmed; auditor name not re-checked | — | no |
| 50 | Cyberhaven, Dec 2024, OAuth phishing of CWS publisher | (K) | ✔ | cyberhaven.com incident post | no |
| 51 | …"~35 extensions" | (K) | ⚠ only a secondary blog; "dozens" per TechTarget (text changed) | techtarget.com | no |
| 52 | SquareX "Passkeys Pwned", DEF CON 33 | (K) | ✔ 2025-08-10 | sqrx.com/passkeys-pwned | no |
| 53 | WXT active, Plasmo low-maintenance, CRXJS alive; polyfill unnecessary | (K) | ✔ + `webextension-polyfill` archived; Chrome 148 native `browser.*` | GitHub API; developer.chrome.com browser-namespace | no (simplifies) |
| 54 | WASM memory on low-RAM Android | — (new) | ⚠ not checked | — | no (test item) |
| 55 | Firefox `storage.session` quota | — (new) | ✔ 10 MB per MDN; quota APIs from Fx 131 (BCD) | MDN storage/session; BCD | no |
| 56 | Inferred code-purpose statements (§1.2 "Why", §9 "presumably for store review") | inferred | ⚠ code-reading inferences, no external source; not re-checked | — | no |

Net effect on the key-handling spike (E-02): plan for a background that restarts every ~30 s of idleness on
**both** Chrome and Firefox; `storage.session` is the only cross-browser in-memory carrier that survives it;
an offscreen document is a Chrome-only alternative with an open store-policy question. For passkey-PRF unlock:
viable on Chromium (Chrome 122+) and probably Firefox 150+ if the RP ID is the server's own hostname claimed via
a narrow host permission, run in a tab/window on Firefox; not available on Safari.
