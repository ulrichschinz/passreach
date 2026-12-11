# 04 — Bitwarden Android: how it works today, where it hurts, and what the platform offers (as of 2026-12-10)

Scope: read-only analysis of `bitwarden/android` at commit `b620cf47` (2026-12-09, app version 2026.11.x), `sdk-internal`, `contributing-docs`, plus GitHub issues, the Bitwarden community forum and Android platform documentation.
Paths are relative to `repos/android/` unless prefixed. `APP/` = `app/src/main/kotlin/com/x8bit/bitwarden/`.
Claims not backed by code or a primary source were marked **UNVERIFIED**. A verification pass on 2026-12-10 replaced every marker with ✔ verified, ✘ corrected or ⚠ still unverified; see the final section for the table.

---

## 1. App architecture

| Aspect | Finding | Evidence |
|---|---|---|
| Modules | `app` (password manager, 1136 Kotlin files / ~157k lines), `authenticator`, `authenticatorbridge`, `core`, `data`, `network` (221 files), `ui` (225 files), `cxf`, `annotation`, `testharness`, `detekt-rules` | `settings.gradle.kts`; `docs/ARCHITECTURE.md` |
| SDK levels | minSdk 29, targetSdk 37, compileSdk 37.1, JVM 21, Kotlin 2.4.21, AGP 9.5.2 | `gradle/libs.versions.toml` |
| UI | Jetpack Compose (BOM 2026.11.01), Material 3, single `MainActivity` plus trampolines; **Navigation 3** (`androidx.navigation3` 1.2.2) with type-safe routes | `libs.versions.toml`; `APP/MainActivity.kt`; `docs/ARCHITECTURE.md` |
| State pattern | MVVM with unidirectional flow: `BaseViewModel<State, Event, Action>`; all state changes synchronous in `handleAction`; async results re-enter as internal actions; `SavedStateHandle` for process death | `docs/ARCHITECTURE.md` (ViewModels / MVVM) |
| DI | Hilt 2.60.1, `@HiltViewModel` with assisted injection; interface + manually constructed `…Impl` provided through Hilt modules | `docs/ARCHITECTURE.md` (Note on Dependency Injection) |
| Data layer | DataSource (disk / network / SDK) → Manager → Repository; `Result` at the bottom, sealed result classes at the top; `StateFlow<DataState<T>>` for streams | `docs/ARCHITECTURE.md` |
| Persistence | Room 3 (`androidx.room3` 3.0.3), **no SQLCipher**: `ciphers` table stores `cipher_json` (server-encrypted EncStrings) with `cipher_type`, `organization_id`, `user_id` in clear. Three kinds of SharedPreferences: plain, `EncryptedSharedPreferences` (deprecated androidx security-crypto 1.1.0), and a newer home-grown `KeystoreEncryptedSharedPreferences` (AES-256-GCM Keystore key) | `APP/data/vault/datasource/disk/entity/CipherEntity.kt`; `data/src/main/kotlin/com/bitwarden/data/datasource/disk/di/PreferenceModule.kt`; `core/.../encryption/KeystoreManagerImpl.kt`, `EncryptionManagerImpl.kt` |
| Networking | Retrofit 3 + OkHttp 5.5.1 + kotlinx.serialization; platform TLS (`SSLContext.getInstance("TLS")`), no certificate pinning, no bundled Conscrypt; interceptors for base URL, auth token refresh, device id, cookies, local-network permission | `network/.../retrofit/RetrofitsImpl.kt`; `network/.../ssl/SslCertificateUtils.kt` |
| Background work | WorkManager used **only** for clipboard clearing. No periodic sync worker | grep `androidx.work` → `ClearClipboardWorker.kt`, `BitwardenClipboardManagerImpl.kt` only |
| Rust SDK | Maven artifact `com.bitwarden:sdk-android` (version `4.0.0-10849-569e7756`) from **GitHub Packages** (`maven.pkg.github.com/bitwarden/sdk`, needs a GitHub token); UniFFI 0.32.0 Kotlin bindings over **JNA** | `settings.gradle.kts`; `libs.versions.toml`; `sdk-internal/Cargo.toml:171`; `sdk-internal/crates/bitwarden-uniffi/kotlin/sdk/build.gradle` |

### SDK vs. Kotlin split
- **In the SDK (Rust):** all vault crypto (init/unlock, encrypt/decrypt ciphers, folders, sends, attachments, collections), PIN enrolment, KDF updates, TOTP generation, generators, exporters/importers including CXF, FIDO2 authenticator (register/assert/silent discovery), fingerprint, key rotation helpers. See the method list of `APP/data/vault/datasource/sdk/VaultSdkSource.kt`.
- **Moving into the SDK:** cipher create/edit through the SDK's own HTTP client, behind feature flag `FlagKey.SdkCipherOperations` (`APP/data/vault/manager/CipherManagerImpl.kt:94-103`). The SDK gets tokens from Kotlin (`ClientManagedTokens`) and stores state through Kotlin-implemented repositories (`APP/data/platform/manager/sdk/repository/SdkCipherRepository.kt`, `SdkStateBridge`). One SDK `Client` per user id (`SdkClientManagerImpl.kt`).
- **In Kotlin:** all UI, the whole autofill/accessibility/credential-provider integration, URI matching (`CipherMatchingManagerImpl.kt`), search, sync orchestration, Retrofit API, lock/timeout logic, biometric and Keystore handling, privileged-app allowlists.
- Consequence: two HTTP/TLS stacks in one app (OkHttp on platform Conscrypt; reqwest + rustls with the **ring** provider and `rustls-platform-verifier` in the SDK, `sdk-internal/Cargo.toml:126-146`).

### Build flavors
`standard` (default) vs `fdroid` (`app/build.gradle.kts`, `flavorDimensions "mode"`).

| | standard | fdroid |
|---|---|---|
| Push | Firebase Cloud Messaging (`app/src/standard/.../BitwardenFirebaseMessagingService.kt`) | none — no UnifiedPush, WebSocket or polling replacement (grep found none) |
| Crash reporting | Firebase Crashlytics | no-op `LogsManagerImpl` |
| Billing | Google Play Billing | stub returning "supported" |
| In-app review | Play Review | stub |
| Card scanner | ML Kit text recognition | separate `CardTextAnalyzerImpl` without ML Kit |
| Google tasks | google-services, Crashlytics mapping upload | disabled in `afterEvaluate` |

The F-Droid build is shipped through Bitwarden's **own** F-Droid repo, not f-droid.org; its README states "push notifications for live sync updates of your vault will not work. Manual vault syncing is required." (https://github.com/bitwarden/f-droid).
Other Google-cloud dependency present in both flavors: passkey origin checks for native apps call `https://digitalassetlinks.googleapis.com/` (`network/.../BitwardenServiceClientImpl.kt:141-144`).

---

## 2. Autofill

### Pipeline
`BitwardenAutofillService` → `AutofillProcessorImpl` → `AutofillParserImpl` → `FilledDataBuilderImpl` → `SaveInfoBuilderImpl` → `FillResponseBuilderImpl` (`docs/AUTOFILL.md`; files under `APP/data/autofill/`).

- **Service config** (`app/src/main/res/xml/autofill_service_configuration.xml`): `supportsInlineSuggestions="true"` and **92 `compatibility-package` entries**. Chrome stable/beta are capped at `maxLongVersionCode=711900039`, Brave at `427912623`; everything else at `10000000000` (effectively forever). Newer Chrome/Brave are expected to use native third-party autofill.
- **Parsing** (`parser/AutofillParserImpl.kt`, `util/ViewNodeExtensions.kt`, `util/ViewStructureUtils.kt`): only the last `FillContext` is used. Classification order: Android autofill hints → `inputType` → substring/regex heuristics on `idEntry`, `hint` and HTML attributes. Term lists are tiny and English-only: username = `email|phone|username`, password = `password|pswd`, ignore = `search|find|recipient|edit`. Repair passes promote an unused field with password terms to password, and the field directly before a password to username. Partition (Login / Card / Identity) is chosen from the focused view. Identity autofill is behind `FlagKey.IdentityAutofill`.
- **Fill Assist** (new in 2026.8.0): server-delivered, human-written per-host selector rules that *replace* the heuristics for a covered host; if the rules match nothing the request becomes unfillable, with no fallback to heuristics (`docs/AUTOFILL.md` "Fill assist"; https://bitwarden.com/help/fill-assist/).
- **URI for matching:** `webDomain` reported by the view structure, or a URL-bar text for 11 hard-coded browser packages (`URL_BARS`), else `androidapp://<package>` (`util/AutofillViewExtensions.kt:129-137`). Package name comes from `idPackage`, falling back to the window title.
- **Matching** (`APP/data/platform/manager/ciphermatching/CipherMatchingManagerImpl.kt`): per-URI match types Domain, Host, StartsWith, Exact, Regex, Never; equivalent-domain lists. For apps there is a "fuzzy" path: `androidapp://com.foo.bar` is turned into web host `foo.com` (`StringExtensions.kt:86-99`) and matched if that host is in an equivalent-domain set.
- **Inline suggestions:** up to 5 cipher chips plus one "open vault" chip (`FilledDataBuilderImpl.kt` `MAX_INLINE_SUGGESTION_COUNT`), max 20 datasets.
- **Locked vault:** only the "vault item" dataset is returned, with a `PendingIntent` to `MainActivity`; after unlock the user picks an item and the result dataset is returned via `EXTRA_AUTHENTICATION_RESULT` (`util/FilledDataExtensions.kt`, `manager/AutofillCompletionManagerImpl.kt`). Unlock waits use short timeouts: 500 ms for unlock status, 2 s for ciphers, 1 s for domains (`AutofillCipherProviderImpl.kt`, `CipherMatchingManagerImpl.kt`) — on a cold process a slow start yields **no suggestions** rather than late ones.
- **Unlocked vault:** matching items are offered directly; items with master-password re-prompt are excluded from suggestions (`AutofillCipherProviderImpl.kt:94`). No per-fill biometric step.
- **Save flow:** `SaveInfo` requires a password field. **No save prompt at all for logins in compatibility mode** (`SaveInfoBuilderImpl.kt:36-45`) — that covers Firefox and every compat browser. `onSaveRequest` opens the add-item screen pre-filled; there is **no "update existing login" path** (`AutofillSaveItem` only feeds `toDefaultAddTypeContent`). Saving needs network (section 5).
- **TOTP after fill:** copied to the clipboard, premium-gated, toggleable (`manager/AutofillTotpManagerImpl.kt`). No OTP field detection or OTP fill exists in the autofill package.
- **Accessibility fallback:** the accessibility service only acts after the user taps the Autofill quick-settings tile (`accessibility/processor/BitwardenAccessibilityProcessorImpl.kt:26`, `APP/data/tiles/BitwardenAutofillTileService.kt`); declared `isAccessibilityTool="false"`, event type `typeWindowStateChanged` only (`res/xml/accessibility_service.xml`).
- **Chrome native mode:** the app reads Chrome/Brave/Vivaldi's `AutofillThirdPartyModeContentProvider` to detect whether "Autofill using another service" is on and nags the user (`manager/browser/BrowserThirdPartyAutofillManagerImpl.kt`).

### Caller verification — the important gap
- **No signing-certificate check and no Digital Asset Links check anywhere in the autofill path.** A repo-wide grep for `signingInfo`/`assetlinks` hits only the passkey code. `webDomain` is trusted from *any* package, not just known browsers; app matching is by package name string only.
- Consequences (from code; exploitation on a device ⚠ still unverified: no device test was run. The attack class itself, password managers mapping package names to web domains, was demonstrated against LastPass, 1Password, Dashlane and Keeper in Aonzo et al., "Phishing Attacks on Modern Android", ACM CCS 2018, https://www.eurecom.fr/publication/5637/download/sec-publi-5637.pdf): (a) a native app can report an arbitrary `webDomain` on its own views and be offered that site's logins; (b) a sideloaded app with a look-alike package name (`com.<brand>.x`) gets fuzzy matches for brands in the equivalent-domain lists. Both need the user to tap the suggestion.
- **AutoSpill** (Black Hat EU 2023: credentials for a WebView page being filled into the host app's native fields; https://i.blackhat.com/EU-23/Presentations/EU-23-Gangwal-AutoSpill-Zero-Effort-Credential-Stealing.pdf): the current code fills a view only if the view's own website equals the matched URI, or the matched URI is the app URI (`FilledDataBuilderImpl.kt:175-195`). So web credentials are not written into native fields without a web domain — the classic AutoSpill direction is mitigated. The reverse (app credentials into WebView fields) is allowed. ✘ corrected: a Bitwarden employee posted a holding statement on 2023-12-12 ("Bitwarden was not a part of this research and has not been notified by the researchers that it affects Bitwarden. The team is currently investigating the details and will address it if needed."). No technical follow-up appears in that thread (https://community.bitwarden.com/t/is-bitwarden-vulnerable-to-autospill/60989).
- Observation: `AutofillCallbackActivity` is `exported="true"` and returns a filled dataset for a given cipher id when the vault is unlocked (`AndroidManifest.xml`, `AutofillCallbackViewModel.kt`). A caller would need a valid cipher UUID and a parseable `AssistStructure`; I did not test exploitability. A non-exported design would be safer.

### Known reliability problems (documented by Bitwarden itself)
- Firefox 160 on Android 17 sometimes sends an empty structure; shadow-DOM forms are invisible; Firefox never gets a save prompt (`docs/AUTOFILL.md` "Known limitations").
- Native apps that never signal "login finished" get no save prompt (same doc).
- A missing web domain silently degrades to matching the browser package, which finds nothing — exactly the 2025.10.1 regression (#6107).

---

## 3. Passkeys / Credential Manager

- **Service:** `BitwardenCredentialProviderService` → `CredentialProviderProcessorImpl` (`APP/data/credentials/`). Capabilities: password and public-key credentials (`res/xml/provider.xml`). `CredentialProviderActivity` is a non-exported translucent trampoline.
- **Get:** locked vault → one `AuthenticationAction` (unlock). Unlocked → passkeys via SDK `silentlyDiscoverCredentials` per RP id, filtered by `allowCredentials`; password entries matched **by calling package name only** through the same matcher as autofill (`BitwardenCredentialManagerImpl.kt:143-157`).
- **Create:** one `CreateEntry` per logged-in account; on Android 15+ a `BiometricPromptData` with a Keystore `CryptoObject` (`BIOMETRIC_STRONG`) enables the single-tap flow. Clear-credential-state is unsupported.
- **Origin trust** (`manager/OriginManagerImpl.kt`, `APP/data/platform/util/CallingAppInfoExtensions.kt`):
  - Browser (origin populated): package + signing-cert must be in a bundled **Google allowlist (73 entries)**, a **community allowlist (9 entries)**, or a **user trust list** stored in Room; apps with multiple signers are rejected.
  - Native app: Digital Asset Links `handle_all_urls` check through **Google's hosted DAL API** with package and SHA-256 cert fingerprint — no direct fetch of the RP's `assetlinks.json`, no offline path.
- **User verification:** tracked in a mutable flag `isUserVerified`; options are biometric prompt, PIN, master password, or forced PIN set-up; max 5 attempts. The SDK is always told `isUserVerificationSupported = true` and UV is enforced in Kotlin beforehand (`BitwardenCredentialManagerImpl.kt:347-349`).
- **Credential Exchange (`cxf` module):** built on `androidx.credentials.providerevents` 1.0.0-alpha06; registers as exporter for 14 credential types; import via `IMPORT_CREDENTIALS` intent; payload conversion in the SDK (`exportVaultDataToCxf`, `importCxf`). ✘ corrected: it does **not** work without Play services. `cxf/build.gradle.kts:81-83` adds `providerevents-play-services` as `standardImplementation` only, with the comment "Play Services backend for ProviderEventsManager is not FOSS, so it is excluded from the F-Droid flavor. The F-Droid flavor supplies no-op stubs instead." The androidx library only instantiates a closed-source provider class declared in the manifest, with no framework fallback (androidx `credentials/providerevents/providerevents/src/main/java/androidx/credentials/providerevents/internal/ProviderFactory.kt`; providerevents is at 1.0.0-beta01, 2026-09-09, https://developer.android.com/jetpack/androidx/releases/credentials-providerevents). So system-mediated CXP import/export is a Play-services feature; a GMS-free app needs file-based CXF import/export.

---

## 4. Unlock and key storage

| Topic | Finding | Evidence |
|---|---|---|
| Unlocked key | Lives inside the SDK `Client` (Rust heap, zeroize-on-drop per `contributing-docs/.../deep-dives/memory-hardening.md`). Lock = destroy the per-user client | `VaultLockManagerImpl.kt` `setVaultToLocked` → `VaultSdkSourceImpl.clearCrypto` |
| Biometric unlock | `BiometricPrompt` + `CryptoObject`. Keystore AES key, **CBC/PKCS7**, `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`. **No `setKeySize`** → AOSP default 128-bit for AES; **no StrongBox**, no `setUnlockedDeviceRequired`, no GCM. The user key is exported from the SDK as a `String`, encrypted with that cipher, stored with its IV in EncryptedSharedPreferences | `APP/data/platform/manager/BiometricsEncryptionManagerImpl.kt:92-102`; `SettingsRepositoryImpl.kt:634-657`; AOSP `AndroidKeyStoreKeyGeneratorSpi.java` (`super(KM_ALGORITHM_AES, 128)`) |
| PIN unlock | SDK `enrollPin` → PIN-protected user key envelope on disk; optional "require master password on restart" | `SettingsRepositoryImpl.kt:659-680`; `PinProtectedUserKeyManagerImpl.kt` |
| Timeout "Never" | The **decrypted user key** is stored in EncryptedSharedPreferences (`userKeyAutoUnlock`) and the vault unlocks itself at start | `VaultLockManagerImpl.kt` `handleUserAutoUnlockChanges` |
| Timeout mechanics | Default 15 min + Lock. Timer is an in-process coroutine `delay` started on background; a `SCREEN_ON` receiver re-checks. **Any process death locks the vault** unless timeout is Never (`AppCreated.firstTimeCreation`) | `VaultLockManagerImpl.kt` `checkForVaultTimeout`; `SettingsRepositoryImpl.setDefaultsIfNecessary` |
| Failed unlocks | 5 invalid attempts → logout | `VaultLockManagerImpl.kt:87` |
| Screen capture | `FLAG_SECURE` on by default, user-toggleable; only on `MainActivity`'s window | `MainActivity.kt:206-212` |
| Clipboard | `EXTRA_IS_SENSITIVE`; clearing via WorkManager one-shot; **default is Never** | `BitwardenClipboardManagerImpl.kt`; `SettingsRepositoryImpl.kt:190-197` |
| On disk | Encrypted prefs: access/refresh tokens, biometric-wrapped key + IV, auto-unlock key, device key, account crypto state. Plain prefs: master-key-wrapped user key, master password hash, wrapped local data key, settings. Room: encrypted cipher JSON | `AuthDiskSourceImpl.kt` key list and `putEncryptedString` / `putString` calls |
| Memory | Master password, PIN, user key and decrypted `CipherView`s cross the FFI as immutable JVM `String`s; they cannot be zeroized on the Kotlin side | `VaultSdkSource.kt` signatures (`getUserEncryptionKey(): Result<String>`) |

---

## 5. Sync and offline

- **Read offline: yes.** Vault is served from Room and decrypted locally.
- **Write offline: no (verified).** Create/edit is encrypt → POST → write to Room only on success (`CipherManagerImpl.kt:104-131`). The add/edit screen blocks with "Internet connection required" (`VaultAddEditViewModel.kt:551-558`). No outbox/pending-change code exists (grep for `offline|outbox|pending` in `data/vault` is empty). The same dialog guards folders, sends, attachments, move-to-org, TOTP screens.
- **"Online" is the wrong test for a tailnet:** connectivity = active network has `NET_CAPABILITY_INTERNET` (`NetworkConnectionManagerImpl.kt`). Server reachability is never probed, so with the VPN down the app believes it is online and fails with request errors.
- **Sync model:** full `GET /sync` and `replaceVaultData`; a cheap revision-date check first; no delta sync (`VaultSyncManagerImpl.kt:238-323`). A security-stamp mismatch logs the user out.
- **Triggers:** opening the vault screen if last sync > 30 min, pull-to-refresh / settings button, login/unlock, FCM push (standard flavor only), DB schema change. No background sync.
- **F-Droid flavor:** no push at all → stale until the app is opened and 30 minutes have passed, or a manual sync.

---

## 6. Server / environment configuration

- Self-hosted settings: base URL plus optional web vault, API, identity, icons URLs; `notifications` and `events` exist in the model (`data/.../EnvironmentUrlDataJson.kt`; `APP/ui/auth/feature/environment/EnvironmentViewModel.kt`). MDM can push `baseEnvironmentUrl` (`res/xml/app_restrictions.xml`).
- **Validation is purely syntactic** (`URI.create`); `https://` is prefixed if missing; no reachability probe, no server identity check, no pinning (`EnvironmentViewModel.kt:131-165`). `http://` is accepted in the form but cleartext is blocked in release by the network security config.
- **mTLS: supported.** PKCS#12 import into AndroidKeyStore or selection from the system KeyChain; presented via a custom `X509ExtendedKeyManager`; the SDK constructor also accepts a `ClientCertificate` (`APP/data/platform/manager/CertificateManagerImpl.kt`; `network/.../ssl/`; `sdk-internal/crates/bitwarden-uniffi/src/lib.rs`).
- **User CAs: trusted** for non-Bitwarden hosts (`res/xml/network_security_config.xml`: system + user anchors in base config; Bitwarden domains system-only in release).
- **Local network permission:** an OkHttp `PermissionInterceptor` resolves the host and demands `ACCESS_LOCAL_NETWORK` if the address is RFC1918 or **IPv6 ULA/link-local** (`network/.../interceptor/PermissionInterceptor.kt`). It does not look at the interface. Tailscale IPv6 addresses are ULA, so a `*.ts.net` host resolving to IPv6 first would trigger a permission prompt that the OS itself would not require (inference from code; ⚠ still unverified on device, because no device test was run). What was checked: the interceptor flags `isSiteLocalAddress` (RFC1918) plus IPv6 `fc00::/7` and `fe80::/10` on the first address `InetAddress.getByName` returns. Android's own definition counts IPv4 link-local, **100.64.0.0/10** and RFC1918, plus IPv6 link-local and directly connected routes, but only on broadcast-capable interfaces, and it excludes VPN and cellular (https://developer.android.com/privacy-and-security/local-network-definition, updated 2026-03-06). So the app is stricter than the OS for ULA addresses over a VPN, and looser for 100.64/10 on Wi-Fi.

---

## 7. Security hardening inventory

| Control | Status | Evidence |
|---|---|---|
| FLAG_SECURE | Yes, default on, main window only | `MainActivity.kt` |
| Tapjacking | `filterTouchesWhenObscured = true` on the activity decor view only; no `setHideOverlayWindows` | `MainActivity.kt:67`; grep |
| Root / integrity detection | None (no Play Integrity, no root checks) | grep |
| Backup | `allowBackup="false"`, all domains excluded from cloud backup and device transfer | `AndroidManifest.xml`; `res/xml/backup_rules.xml`, `data_extraction_rules.xml` |
| Intent validation | `Intent.validate()` force-unparcels extras and drops them on error; `intentMatchingFlags="enforceIntentFilter"` | `ui/.../IntentExtensions.kt`; manifest |
| Exported components | `MainActivity`, `AuthCallbackActivity`, **`AutofillCallbackActivity`**, the system-bound services (permission-protected), `AuthenticatorBridgeService` (signature\|knownSigner permission). Credential provider and accessibility activities are not exported | manifest |
| App links | `autoVerify` only for Bitwarden's own domains; self-hosted SSO/Duo/WebAuthn callbacks use the `bitwarden://` custom scheme | manifest |
| Cleartext | Blocked, except CRL/OCSP hosts | network security config |
| Certificate pinning | None | grep |
| Clipboard | Sensitive flag yes; auto-clear off by default | section 4 |
| Logging | Timber with redaction rules; "Flight Recorder" writes logs to private storage on user request | `docs/AUTOFILL.md` |
| AutoSpill | Per-view website check present | section 2 |
| Caller identity for autofill | **Absent** | section 2 |

---

## 8. User pain points 2024–2026 (ranked)

Sources: `gh issue list -R bitwarden/android` sorted by 👍 and comments (bug tracker only); community forum feature requests fetched as JSON on 2026-12-10 (vote counts are live values).

| # | Complaint / missing feature | Evidence |
|---|---|---|
| 1 | **Autofill breaks or regresses between releases**; suggestions vanish, wrong URI (browser package instead of site), Chrome/Brave/Edge/Firefox each behave differently | #6107 (165 👍, 100 comments, 2025-10) https://github.com/bitwarden/android/issues/6107 ; #5777 (37 👍); #5278 "totally broken since the UI overhaul"; #5425 Chrome (47 comments, open); #5609 Brave; #7527 Firefox host matching; #7229 Edge; staff notice https://community.bitwarden.com/t/important-android-autofill-updates/87321 |
| 2 | **Passkeys fail in native apps** ("not supported for this app" / "missing asset links"), plus browser allowlist gaps | #5329 WhatsApp (43 👍, 90 comments, open since 2025-06; staff: signing-cert mismatch against asset links) ; #7451 "[Critical] … broadly broken" (2026-10) ; #6587 X ; #6164 Revolut ; #6463 ; #7236 no way to trust custom-signed browsers |
| 3 | **Unlock/session friction**: biometrics and timeout reset, logged out when server unreachable, vault locks whenever the process dies | #4650 (67 comments, open, self-host) ; #4366 "App logs me out if vault is unreachable" ; #4081 random logouts on self-hosted ; #4477 ; #6887 settings reset on re-login |
| 4 | **No offline editing** | Forum "Offline Editing", open since 2018, 274 votes, last post 2026-10 https://community.bitwarden.com/t/offline-editing-management-of-writeable-vault-items/107 ; verified in code (section 5) |
| 5 | **Weak organisation and search**: no tags, limited sorting, search only over name/subtitle/URI | Forum: Sorting options 678 votes (t/2484), Tags 491 (t/132), "Full search function on Mobile apps" 49 (t/29041), "Ability to search for passwords" 120; code: `APP/ui/platform/feature/search/util/SearchTypeDataExtensions.kt:152-168`; #5412 search slows with vault size to ANR |
| 6 | **Stability/perf after the native rewrite**: stuck on loading after unlock, crash on launch, OOM | #3881 (33 👍) ; #6884 GrapheneOS crash (26 👍) ; #5442 ; #6800 ; #5402 |
| 7 | **Data loss while editing / editing ergonomics** | Forum "Persist unsaved data … (prevent data loss)" 341 votes (t/5470); URI reorder 37; #5525 generator resets on app switch |
| 8 | **Autofill scope gaps**: identities/cards, HTTP basic auth, multi-page logins, custom fields, no update-on-save, TOTP only via clipboard | Forum "Auto-Fill Identities and Cards on Mobile" 99 votes, open since 2018 (t/934); #5789 basic auth ; community guide lists unsupported custom fields and split logins https://community.bitwarden.com/t/short-guide-tips-autofill-on-android/88941 ; code (section 2) |
| 9 | **Attachments and item model**: cannot view attachments without downloading; few item types; no templates; no field history | Forum: View attachments 406 votes (t/52); Additional item types 679 (t/228); templates 211; history for all fields 91 |
| 10 | **2FA/login flow for the app itself**: WebAuthn 2FA broken, worse when Firefox is default browser | #5014 (open) ; #7205 ; #7264 |
| 11 | **F-Droid/de-Googled users are second class**: no push, stale vault, GrapheneOS regressions, Authenticator not in the repo | https://github.com/bitwarden/f-droid README; #6884 ; #5629 |
| 12 | **UI nitpicks after redesign**: font readability, status-bar artifacts, dynamic color | #4584 ; #4377 (58 comments) ; #5822 |

**What people praise in alternatives.** Keyguard (third-party Bitwarden client, Android-first): Material You UI, "fast, powerful search", **offline add/edit with conflict resolution**, a Watchtower (pwned/reused passwords, inactive 2FA/passkeys, duplicates, expiring items), placeholders and URL overrides, SSH/GPG agent, passkeys — but its source is "available for personal use only" and editing is paid (https://github.com/AChep/keyguard-app). Play reviewers call its UX better than the official app, while others report unreliable autofill/passkeys (aggregated listings, lower confidence). Review sites rate Proton Pass above Bitwarden on polish and "smooth autofill" (https://cybernews.com/password-managers/proton-pass-vs-bitwarden/). ⚠ still unverified: I could not retrieve Reddit threads or Play Store review text. reddit.com is blocked for the search and fetch tools. The static Play page shows only 2019–2021 "most relevant" reviews, and scripted retrieval of the newest reviews was not permitted in this session. Substitute evidence follows.

**Additional 2026 evidence (verification pass 2026-12-10).** Play listing aggregate: 4.7★, ~195K reviews, 10M+ downloads, updated 2026-11-19 (https://play.google.com/store/apps/details?id=com.x8bit.bitwarden). The most-viewed Android-tagged forum topics of the past year (https://community.bitwarden.com/tag/os-android/148/l/top?period=yearly) add these themes to the ranking above:
- **Login failures after the encryption migration**: "Missing the required MasterPasswordUnlock data property" (2026-01, ~8.0k views, plus a ~2.1k-view duplicate), "Android App won't accept Master password verification" (~2.1k), and confusion about "Update your encryption settings" prompts (2026-04). The lesson is that crypto/KDF migrations must not lock users out of a mobile client.
- **Passkeys**: WhatsApp "passkeys not supported" (2026-01, ~2.0k views), 2026.1.0 regressions with apps and browsers, and "No passkeys available" shown wrongly. This is consistent with pain #2.
- **Accessibility friction**: a new Google-mandated accessibility disclosure pop-up appeared in 2026-06; a user reports that Advanced Protection prevents enabling the service; Discord keeps asking for accessibility (https://community.bitwarden.com/t/new-android-accessibility-disclaimer/98138).
- **Side-loaded update channels broke**: when Authenticator APKs were added to the same GitHub releases, Obtainium and F-Droid tried to update the password manager with the wrong APK and failed with a signature mismatch (2026-03, https://community.bitwarden.com/t/fdroid-and-obtainium-upgrades-from-github/94558). The design lesson is one release stream per app, with unambiguous APK names.
- **Keyguard** is actively released (r20261208 on 2026-12-08, ~3.7k GitHub stars, licence "Other", i.e. source-available, not FLOSS) (https://github.com/AChep/keyguard-app).

---

## 9. Android platform state, late 2026

| Topic | State | Source / confidence |
|---|---|---|
| Autofill framework API | Essentially frozen. API 37 diff for `android.service.autofill` adds only `FillEventHistory.Event.TYPE_RESPONSE_DISCARDED`; API 36 deprecated `AutofillService.getFillEventHistory()` | https://developer.android.com/sdk/api_diff/37/changes/pkg_android.service.autofill ; https://developer.android.com/sdk/api_diff/b-beta2/changes/android.service.autofill.AutofillService |
| Autofill ↔ Credential Manager | Since Android 15, apps can attach a `GetCredentialRequest` to a View (`setPendingGetCredentialRequest`); provider results appear in the autofill/keyboard UI | https://developer.android.com/identity/autofill/credential-manager-autofill |
| Chrome | Native third-party autofill ("Autofill using another service") from Chrome 135; compat mode being retired; Bitwarden notes a Chrome/Brave bug needing a flag until 144 | https://android-developers.googleblog.com/2024/10/chrome-3p-autofill-services.html ; Bitwarden notice above |
| Credential Manager provider API | Framework API since Android 14; Jetpack `credentials` 1.6.0 stable (✔ 2026-04-08; 1.7.0-alpha03 on 2026-07-29) adds conditional create, Signal API, creation-option registration; system-level import/export (Credential Exchange) rolled out mid-2026. ✘ corrected: the Jetpack import/export library `providerevents` (1.0.0-beta01, 2026-09-09) needs the closed-source Play-services backend, with no framework path (see §3) | https://developer.android.com/jetpack/androidx/releases/credentials ; https://developer.android.com/jetpack/androidx/releases/credentials-providerevents |
| Keystore ML-DSA | **Shipped in Android 17**: ML-DSA-65 and ML-DSA-87 via `KeyPairGenerator`, hardware-backed (TEE; StrongBox not mentioned). ✔ verified 2026-12-10: `KeyProperties.KEY_ALGORITHM_ML_DSA` / `_ML_DSA_65` / `_ML_DSA_87` were added in **API 37**. It needs a KeyMint AIDL **V5** HAL (`Algorithm.ML_DSA = 4` first appears in frozen V5), and the Android 17 framework still accepts KeyMint V1–V5, so availability is **device-dependent** even on Android 17 | https://blog.google/security/security-for-the-quantum-era-implementing-post-quantum-cryptography-in-android/ (2026-03-25); https://developer.android.com/reference/android/security/keystore/KeyProperties ; AOSP `hardware/interfaces` branch `android17-release`: `security/keymint/aidl/aidl_api/android.hardware.security.keymint/5/.../Algorithm.aidl`, `compatibility_matrices/compatibility_matrix.202604.xml` |
| Keystore ML-KEM | **Not shipped**; "roadmap" item for KeyMint. ✔ verified 2026-12-10: `Algorithm.ML_KEM = 5` exists only in the unfrozen ("current") KeyMint AIDL on `android17-qpr2-release`, not in any frozen version, and there is no Keystore API constant. Software ML-KEM is available in bundled Conscrypt (`KEM`/`KeyPairGenerator`, ML-KEM-768/1024 since 2.6.0) | same source; AOSP `hardware/interfaces` branch `android17-qpr2-release`; https://github.com/google/conscrypt/releases |
| Keystore Ed25519 / X25519 | Added with KeyMint v2 (Android 13 era); Ed25519 sign-only, X25519 agree-only per AOSP commits. ⚠ still unverified which devices have it hardware-backed. Verified: `CURVE_25519` was added in KeyMint AIDL **V2** (absent in V1), and the Android 17 compatibility matrix still accepts KeyMint V1–V5, so hardware backing depends on the device's KeyMint HAL; StrongBox does not list Curve25519. Plan a fallback | AOSP `hardware/interfaces` `android17-release`: `security/keymint/aidl/aidl_api/android.hardware.security.keymint/{1,2}/.../EcCurve.aidl`, `compatibility_matrix.202604.xml` |
| StrongBox | Optional hardware; only RSA-2048, AES-128/256, ECDSA/ECDH **P-256**, HMAC-SHA256, 3DES. No Curve25519, no PQ. "Slower … supports fewer concurrent operations" (✔ verified 2026-12-10, unchanged) | https://developer.android.com/privacy-and-security/keystore |
| Biometrics | Only Class 3 (`BIOMETRIC_STRONG`) may unlock per-operation Keystore keys / be used with `CryptoObject`; Class 2 is time-based only | https://source.android.com/docs/security/features/biometric |
| Accessibility | Under **Advanced Protection Mode on Android 17**, services not flagged `isAccessibilityTool="true"` are revoked and cannot be enabled. Play policy says password managers are not accessibility tools. ✔ verified 2026-12-10: the English policy lists "password managers" among the "apps that are not accessibility tools". Google's own announcement says Advanced Protection on Android 17 "restricts AccessibilityService access exclusively to verified applications categorized as Accessibility Tools". Since 2026-06, Google also requires an accessibility disclosure pop-up | https://support.google.com/googleplay/android-developer/answer/10964491?hl=en ; https://blog.google/security/android-advanced-protection-updates/ (2026-10-01) ; https://thehackernews.com/2026/03/android-17-blocks-non-accessibility.html |
| Advanced Protection Mode | Since Android 16: blocks sideloading, restricts USB, forces Play Protect; `AdvancedProtectionManager` lets apps query the state (✔ verified 2026-12-10). Consequence: users with AAPM on cannot install any app from F-Droid, Obtainium or the web, whether or not it is registered | https://developer.android.com/about/versions/17/features ; https://securityaffairs.com/189497/ |
| Developer verification | ✔ verified 2026-12-10 against primary sources, with dates refined. Enforced since **2026-09-30 in BR, ID, SG, TH** for installs from 7 participating stores on certified devices with Android 8+. **Global rollout begins January 2027** with the same 7 stores; Google says protections cover other stores and all installation sources "by March 2027". Options: full registration ($25, government ID + proof of address, package name + signing key), **limited distribution up to 50 devices** (raised from 20; no ID, no fee), or the user-side **advanced flow** (one-time, 24-hour wait, then 7 days or indefinitely; an "Install anyway" warning remains). ADB installs are exempt. Details in §15 | https://developer.android.com/developer-verification/guides ; https://developer.android.com/developer-verification/guides/faq ; https://developer.android.com/blog/posts/android-developer-verification-2027 (2026-11-19) ; https://developer.android.com/developer-verification/guides/distributor-resources |
| F-Droid position | Says it cannot register apps on developers' behalf; calls the scheme existential; advises developers not to sign up. ✔ verified 2026-12-10: up to that date, F-Droid has announced no registration of its own and no Developer-Console-API integration | https://f-droid.org/2026/02/24/open-letter-opposing-developer-verification.html ; https://f-droid.org/en/2025/09/29/google-developer-registration-decree.html ; https://f-droid.org/en/2026/07/01/adv-malware.html |
| Local network permission | Enforced for targetSdk 37: `ACCESS_LOCAL_NETWORK` runtime permission. "Local" = broadcast-capable interfaces (Wi-Fi/Ethernet), **explicitly excluding VPN and cellular**; ranges include RFC1918 **and 100.64.0.0/10**. So traffic through Tailscale's tun interface should not need it; reaching the server over plain LAN would (✔ verified 2026-12-10). New: on Play, apps targeting API 37+ must file a **Play Console declaration** for this permission, effective 2027-08-25 | https://developer.android.com/privacy-and-security/local-network-definition ; https://developer.android.com/privacy-and-security/local-network-permission ; https://support.google.com/googleplay/android-developer/answer/16909972 |
| VPN | One active VPN service per user/profile; always-on and "block connections without VPN"; per-app allow or deny lists. A user running another VPN cannot have Tailscale up in the same profile | https://developer.android.com/develop/connectivity/vpn |
| Private DNS vs MagicDNS | Long-standing conflict: a custom Private DNS (DoT) hostname breaks/bypasses Tailscale DNS; issue closed 2024 but 2026 reports of "DNS unavailable" and MagicDNS failures on Android continue (✔ verified 2026-12-10: #915 closed 2024-10-08; #20983, #21375 and #22273, opened 2026-08 to 2026-11, are still open) | https://github.com/tailscale/tailscale/issues/915 ; #21375, #22273, #20983 in the same repo |
| ts.net certificates | Let's Encrypt, 90-day, names visible in Certificate Transparency logs | https://tailscale.com/kb/1153/enabling-https |
| Hybrid PQ TLS on Android | ✘ corrected (conflict resolved): **platform TLS does not offer X25519MLKEM768 by default on stock Android 17 / 17 QPR2.** Platform TLS is the Conscrypt Mainline module, which OkHttp and `HttpsURLConnection` use. Its code gates the PQ default behind aconfig flag `tls_pqc_default_named_groups` plus compat change `ENABLE_TLS_PQC_DEFAULT_GROUPS` (556729260), added 2026-10-15; Google can switch this on later through Mainline or flags without an OS update. On-device evidence: a Pixel 6a on Android 17 negotiated X25519 through OkHttp but X25519MLKEM768 through Cronet (2026-12-05). GrapheneOS 2026120400 (Android 17 QPR2) makes PQ the default "instead of it being opt-in as it is for the standard Android TLS provider". **Bundled `conscrypt-android` ≥ 2.7.0 (2026-08-31) uses X25519MLKEM768 by default.** **WebView and Chrome** have had ML-KEM on by default on all platforms including mobile since a Chromium change of 2024-12-04. OkHttp just uses whatever the provider offers | google/conscrypt `platform/src/main/java/org/conscrypt/Platform.java` (commit e8bac4c5); https://github.com/google/conscrypt/releases ; https://github.com/immich-app/immich/issues/33889 ; https://grapheneos.org/releases#2026120400 ; https://chromium.googlesource.com/chromium/src/+/ed1a8b05afa0cd16e9aa7e7c9b64041f8575f463 |
| PQ TLS from Rust | rustls offers X25519MLKEM768 only with the **aws-lc-rs** provider; Bitwarden's SDK uses **ring**, so its own HTTP is classical-only | https://docs.rs/crate/rustls/latest/source/src/manual/defaults.rs ; `sdk-internal/Cargo.toml:140-146` |

---

## 10. Distribution for an open-source app

- **f-droid.org main repo:** built from source on F-Droid infrastructure; FLOSS-only toolchain and dependencies; Firebase/Crashlytics forbidden (a clean flavor is required); Rust via rustup is listed as acceptable; library dependencies must be built from source or come from a trusted Maven repo; apps must not download executable code without opt-in (https://f-droid.org/en/docs/Inclusion_Policy/). NDK handling: ✔ verified 2026-12-10. The NDK is requested per build with the `ndk:` metadata field (r10e or later; several versions allowed) (https://f-droid.org/en/docs/Build_Metadata_Reference/), and the Inclusion Policy explicitly allows prebuilt Rust/Rustup binaries. A private-registry AAR like Bitwarden's SDK would not qualify — the Rust core has to build in-tree. Reproducible builds allow shipping the developer-signed APK, which also means only one key has to be registered for developer verification (§15).
- **Own F-Droid repo:** what Bitwarden does (CI-built APK, nightly repo update). Full control over signing key and cadence, no review, but users must add the repo and trust the fingerprint.
- **Obtainium + GitHub Releases:** zero infrastructure; users should verify the signing-cert fingerprint out of band (AppVerifier / Privacy Guides "Verified Apps" integration). Publish the SHA-256 cert fingerprint and per-APK checksums as Bitwarden does (`*.apk-sha256.txt`).
- **Play Store:** requires identity verification anyway; AccessibilityService use needs a Play Console declaration and prominent disclosure, and password managers do not qualify as accessibility tools; target-SDK deadlines apply. AutofillService/credential-provider rules: ⚠ still unverified as an absence. No autofill- or credential-provider-specific Play declaration appears in the Permissions and APIs policy preview (announced 2026-10-29) or in the AccessibilityService policy. What does apply: an `ACCESS_LOCAL_NETWORK` Play Console declaration for targetSdk 37+ from 2027-08-25 (https://support.google.com/googleplay/android-developer/answer/16909972). New personal accounts must run a closed test with ≥12 testers for 14 consecutive days before production (https://support.google.com/googleplay/android-developer/answer/14151465). Play publicly shows a personal developer's legal name, country and email, plus the full address if the app is monetised; for organisations it shows name, D-U-N-S, address, email and phone (https://support.google.com/googleplay/android-developer/answer/13628312).
- **Developer verification impact:** from January 2027 (Play and 6 OEM stores) and for all installation sources by about March 2027, an unregistered app is installable on certified devices only through the advanced flow or ADB. A ≤50-device limited-distribution account is the other way out. For a self-hosted family/team tool the limited account may be enough; public distribution needs one registered identity that owns the package name and signing key. ✔ verified: updates of unregistered apps fail unless the advanced flow is on or ADB is used (FAQ, updated 2026-03-25, https://developer.android.com/developer-verification/guides/faq). See §15.
- **Signing key:** one long-lived key ties together Android updates, developer-verification registration, reproducible-build signature copying, passkey origin (`android:apk-key-hash:`) and any `signature|knownSigner` permissions. Keep it offline or in an HSM, use APK Signature Scheme v3 rotation lineage, and decide before first release whether Play App Signing (Google holds the key) is acceptable.

---

## 11. UniFFI / Rust on Android in practice

- **Packaging:** `crates/bitwarden-uniffi` (`cdylib`), built with `cross` for 4 targets (arm64-v8a, armeabi-v7a, x86_64, x86), wrapped in an Android library with generated Kotlin and published as an AAR to GitHub Packages; minSdk 28 (`sdk-internal/.github/workflows/build-android.yml`; `kotlin/sdk/build.gradle`).
- **Binary size (measured from the 2026.11.1 F-Droid APK's zip directory):** `libbitwarden_uniffi.so` = **17.5 MiB arm64**, 11.3 MiB armv7, 19.3 MiB x86, 19.5 MiB x86_64, stored uncompressed; JNA's `libjnidispatch.so` ≈ 0.2 MiB per ABI (plus stray armeabi/mips copies). Universal APK: **93 MiB (fdroid), 138 MiB (standard)**. This is with `opt-level="z"`, LTO, `codegen-units=1`; `strip = true` is commented out (`sdk-internal/Cargo.toml:237-240, 316-317`).
- **Pain visible in the code:**
  - JNA instead of JNI: the SDK cannot get a `JavaVM` normally and digs it out with `libloading` + `JNI_GetCreatedJavaVMs` to initialise `rustls-platform-verifier` (`src/android_support.rs`, with a link to uniffi-rs issue 1778).
  - Below API 31 the library must be loaded manually before any `Client` is created (`SdkClientManagerImpl.kt` init).
  - `uniffi.toml` carries `omit_checksums = true` as a workaround for uniffi-rs issue 2740.
  - Exact version pin `uniffi = "=0.32.0"`; bindings and library must match.
  - Errors surface as exceptions and are wrapped into `Result` on every call (`runCatchingWithLogs`).
  - Callback-heavy design (token provider, state repositories, state bridge, log callback) — Mozilla's own guidance warns callbacks into Kotlin cost threads and GC care (https://mozilla.github.io/application-services/book/android-faqs.html).
  - Secrets become JVM strings at the boundary (section 4).
- **Alternatives:** hand-written JNI for a narrow hot path; UniFFI's experimental JNI generator (✘ corrected: it was **released** as `uniffi-bindgen-kotlin-jni` in UniFFI **v0.33.0 on 2026-11-20**, marked experimental and "use at your own risk"; the same release cuts JNA call overhead. https://github.com/mozilla/uniffi-rs/blob/main/CHANGELOG.md); Gobley (UniFFI for Kotlin Multiplatform; ✔ verified 2026-12-10 as stalled: last release v0.3.7 on 2025-10-08, last push 2026-10-02, AGP 9 issue #288 open since 2026-06, https://github.com/gobley/gobley/issues/288). A smaller, purpose-built core with a narrow API is the most reliable way to avoid a 17 MiB library.

---

## 12. Licensing

- `bitwarden/android`: **GPL-3.0** (`LICENSE.txt`).
- `sdk-internal`: dual **GPL-3.0 OR Bitwarden SDK License v2.0**; directories named `bitwarden_license` are SDK-license only (`sdk-internal/LICENSE`).
- Trademarks are not licensed (same file).
- Implication (not legal advice): reading the code to learn behaviour, protocols and pitfalls is fine; ideas, API shapes and algorithms are not copyrightable. Copying or closely translating code would make PassReach a derivative work that must be GPL-3.0 (acceptable only if PassReach is GPL-3.0-compatible). Data files copied verbatim (e.g. the privileged-browser allowlists, heuristic term lists, equivalent-domain lists) carry the same obligation — Google publishes the upstream browser allowlist itself. Do not use the Bitwarden name or logo.

---

## 13. Opportunities to be clearly better (derived from the evidence)

1. Offline-first writes with an outbox and conflict handling; reachability measured against the configured server, not "has internet" (§5, pain #4).
2. Autofill and password-credential matching bound to **verified caller identity**: signing cert + browser allowlist before trusting `webDomain`; Digital Asset Links for apps; never package-name guessing (§2).
3. Passkey origin checks that fetch `assetlinks.json` directly, cache it, explain failures, and let the user pin a specific app certificate — no dependency on Google's DAL API (§3, pain #2).
4. Unlock that survives process death safely: StrongBox-preferred AES-256-GCM key, `setUnlockedDeviceRequired`, no plaintext "never lock" key; never log out because the server is unreachable (§4, pain #3).
5. Sync without Google: delta sync plus a foreground-triggered and WorkManager-based refresh, optional UnifiedPush/long-poll while the tailnet is up (§5, pain #11).
6. Real search and organisation: indexed full-text over notes/fields/usernames, multi-term, tags, sort options (pain #5).
7. Autofill completeness: update-existing on save, OTP field fill, multi-step logins, save in more contexts; deterministic rather than time-boxed cold-start behaviour (§2, pain #1/#8).
8. Tailnet-aware onboarding: probe the server, detect VPN-down / Private-DNS problems and say so; pin the server identity (§6, §9).
9. Small footprint: narrow Rust core, per-ABI APKs, stripped symbols — tens of MiB less than 93–138 MiB (§11).
10. One TLS stack with hybrid PQ key exchange under our control (rustls + aws-lc-rs) instead of depending on the device's Conscrypt (§9).

## 14. Things that contradict common assumptions

- Bitwarden Android is no longer "Kotlin UI over a crypto library": the SDK now performs some API calls and owns state through Kotlin-implemented repositories.
- Passkey support does **not** require Play Services, but native-app passkeys do require reaching Google's Digital Asset Links web API.
- The accessibility service is not a background screen reader any more; it only acts after a quick-settings tile tap.
- The biometric wrapping key is AES-128-CBC without StrongBox; the newer generic prefs encryption is AES-256-GCM.
- Android treats 100.64.0.0/10 as "local network", but VPN interfaces are exempt — Tailscale traffic should not need the new permission.
- Android 17 Keystore has ML-DSA but **no ML-KEM**; StrongBox still tops out at P-256. ML-DSA also needs a KeyMint V5 HAL, so it is device-dependent even on Android 17.
- Stock Android's platform TLS does **not** offer hybrid PQ key exchange by default yet (Android 17 QPR2), while WebView/Chrome and bundled Conscrypt ≥ 2.7.0 do.
- Credential Exchange (system import/export) on Android depends on a closed-source Play-services backend; a de-Googled app cannot use it.
- Developer verification does not care where an APK comes from (Play, F-Droid, GitHub); it only checks whether the package name + signing key are registered to a verified developer.
- Chrome's move to native autofill made things worse before better; compat mode also silently disables login save prompts.

---

## 15. Android developer verification — what registration takes (as of 2026-12-10)

**Short answer.** The registration is not hard. It is bureaucratic and costs little: one Google account, US$25 once, a government ID and a proof of address (individual), or additionally a D-U-N-S number and a verified website (company). Google says the identity step takes "about 10 minutes if you have all of the required information ready" and registering an app "less than ten minutes". The real cost is elsewhere. Google then holds your legal identity, the package name is bound to your signing key, and F-Droid opposes the scheme. Anyone who does not register forces users of certified phones through a 24-hour "advanced flow".

### 15.1 Who must register, and from when

- **Rule:** an app must be registered by a verified developer to be **installed or updated** on a *certified* Android device. That means Android 8 / API 26 and higher, per the FAQ updated 2026-11-10; an older Google page said Android 7. The rule applies whatever the download source. Enforcement is delivered through Google Play services and a new system service, "Android Developer Verifier". AOSP builds and non-certified devices (for example GrapheneOS, or LineageOS without Google apps) are not covered. Checks do not run in comprehensively sanctioned countries. ADB installs are always exempt (https://developer.android.com/developer-verification/guides ; https://developer.android.com/developer-verification/guides/faq ; https://support.google.com/android/answer/17065026).
- **Timeline** (primary sources):

| Date | Step |
|---|---|
| 2026-03 | Verification opened to all developers (Play Console and the new **Android Developer Console**, ADC) |
| 2026-06 / 07 | Verifier system service rollout; Developer ID Status API; early access to the Console API and limited distribution |
| 2026-08 | Limited-distribution accounts, Console API and the **advanced flow** launched globally (advanced flow rollout reported 2026-08-18) |
| **2026-09-30** | Enforced in **Brazil, Indonesia, Singapore, Thailand**, only for installs from 7 participating stores (Google Play, Samsung Galaxy Store, Honor, Oppo, Xiaomi GetApps, Transsion Palm Store, vivo). Sideloads and other stores are not yet affected (FAQ 2026-07-15) |
| **2027-01** | "Global rollout will begin in January 2027" with the same 7 stores, then gradually all countries and **all installation sources** (blog 2026-11-19) |
| **by 2027-03** | Distributor guide: protections "will be in effect for other stores by March 2027"; distributors should tell developers to register by **2027-03-01** |

  Google has published no country-by-country order. Germany and the EU are not named and not excluded for 2027 (https://developer.android.com/blog/posts/android-developer-verification-2027 ; https://developer.android.com/developer-verification/guides/distributor-resources ; https://android-developers.googleblog.com/2026/06/android-developer-verification.html ; https://www.androidauthority.com/google-android-advanced-flow-sideloading-rollout-begins-3700073/).
- **Play-only developers** are registered automatically, and Play App Signing apps are claimed automatically. Play developers must register **off-Play** builds (other keys) in the Play Console's verification page.

### 15.2 Account types and what you must provide

| | Full distribution, personal | Full distribution, organisation | Limited distribution |
|---|---|---|---|
| Fee | **US$25 once**, card only (Mastercard, Visa, Amex; no prepaid); not refunded if the ID data is invalid | US$25 once | **free** |
| Identity | Legal name and address (taken from the linked **Google payments profile**); **government photo ID + proof-of-address document**; documents vary by country, and Google publishes only US examples (passport, ID card, driving licence; utility bill, bank statement, insurance statement) | Organisation name and address from the payments profile; **D-U-N-S number** (mandatory; free from Dun & Bradstreet; "can take up to 28 days", elsewhere "up to 30 days"); **website verified in Google Search Console**; official organisation documents (US examples: IRS letters, certificate of incorporation, business credit report); contact name, organisation type and size | No ID. Google account with **2-Step Verification**, a payments profile (legal name and address), contact email. Personal account type only |
| Contact | Email and phone, each verified by one-time password | Same, plus organisation phone | Email (not shown publicly) |
| Reach | Unlimited apps and installs | Unlimited | Unlimited apps, **up to 50 devices** that users explicitly authorise through a QR or link handshake (raised from 20, announced 2026-11-19; FAQ 2026-11-30). Meant for "no commercial intent" (hobbyists, students, family). Can be upgraded to full distribution, but not the other way |
| Shown publicly? | ADC docs say nothing about publishing your name or address. The organisation identifier "isn't shown publicly to Android users", and the developer name is visible to other console users, e.g. during package transfers. **On Google Play**, a personal account's legal name, country and email are public, plus the full address if monetised, and trader status in the EEA/UK | On Play: legal name, D-U-N-S, address, email and phone are public | — |
| Time | "about 10 minutes" of form work; no published SLA for document review (package status shows *In review* until done) | Add D-U-N-S lead time (up to ~30 days) | Minutes |

Sources: https://developer.android.com/developer-verification/guides/full-distribution ; https://developer.android.com/developer-verification/guides/limited-distribution ; https://support.google.com/android-developer-console/answer/16604405 ; https://support.google.com/android-developer-console/answer/16640818 ; https://support.google.com/android-developer-console/answer/16561738 ; https://support.google.com/googleplay/android-developer/answer/13628312 . Not documented: the exact German document list (expected: Personalausweis/Reisepass; Meldebescheinigung or a utility/bank statement; for a GmbH/UG a Handelsregisterauszug). This is ⚠ inference; the console shows the local list during sign-up.

### 15.3 Package-name registration and signing-key proof

1. In ADC (or Play Console → Android developer verification), choose **Register package name**, then enter the package name.
2. **Add key**: the SHA-256 fingerprint of the signing certificate. Status becomes *In review*.
3. **Proof of possession, only for package names that already have installs:** the console gives a snippet. Put it in `assets/adi-registration.properties`, build, sign with the private key, and upload the APK. You get an email when the status is *Registered*. A **brand-new package name needs only the fingerprint**, unless 50 or more installs appear before you register.
4. Several keys per package are allowed. A **lost key cannot be registered**. If several developers use a package name, the key with more than 50% of known installs wins; otherwise any key with 50 or more installs; otherwise first come, first served. Others must rename or appeal.
5. Automation: the **Developer ID Status API** checks registration in CI. The **Android Developer Console API** registers names and keys and supports OAuth delegation, so a store or repo can register on your behalf. Your own verified account is still required. Android Studio Panda 4+ shows the status when you sign a build.

Sources: https://developer.android.com/developer-verification/guides/android-developer-console ; https://developer.android.com/developer-verification/guides/faq .

**F-Droid and other channels** (Google's open-source registry guide, 2026-11: https://developer.android.com/developer-verification/guides/open-source-app-registration):

| Channel / signing | What the developer registers |
|---|---|
| GitHub Releases / Obtainium / own F-Droid repo, signed with **your** key | Your key. Done |
| f-droid.org with **reproducible builds** (F-Droid ships your signature) | Your key. "No further steps" |
| f-droid.org, **F-Droid re-signs** with its own per-app key | After F-Droid publishes, download its APK, extract the fingerprint and **Add key** to the same package. For an existing app with 50 or more known installs, also ship a release containing the `adi-registration.properties` snippet through F-Droid, then upload the F-Droid-built APK as proof |
| Play with Play App Signing | Google's key is auto-registered; add your own key for off-Play builds |
| Not registered at all | Every user on a certified device needs the advanced flow (15.4) |

Registration is optional from F-Droid's side; F-Droid itself does **not** register apps. As of 2026-10-02, F-Droid installs were unaffected anywhere (https://anoni.net/news/en/2026/10/fdroid-2-android-developer-verification/, secondary source).

### 15.4 What end users must do

- **Registered app:** nothing changes, from any source.
- **Unregistered app:** a one-time **advanced flow**: Developer options → "Allow apps from unverified developers" → screen-lock authentication → confirm nobody is coaching you → **restart** → **wait 24 hours** → confirm with biometrics or PIN → choose **7 days or indefinitely**. Each install afterwards still shows a warning with **"Install anyway"**. Developer options can be switched off afterwards. There is no ADB command to skip the wait. Switching the flow off has a reported 10-minute grace period, and **updates of unregistered apps fail while the flow is off** (FAQ; https://www.androidauthority.com/google-android-advanced-flow-sideloading-rollout-begins-3700073/).
- **ADB** installs and updates: exempt, no wait.
- **Limited distribution:** the user accepts the developer's invitation (QR or link) on the device.
- **Advanced Protection Mode** users cannot sideload at all, registered or not (§9).
- ⚠ Not documented: whether **unattended background updates** (F-Droid 2.0 auto-update, Obtainium) of *unregistered* apps still work, given the per-install "Install anyway" warning. Registered apps are not affected. Also undocumented: how verification behaves offline.

### 15.5 F-Droid, Obtainium, regulators (status 2026-12-10)

- **F-Droid:** will not "seize" package names by registering on developers' behalf (2025-09-29). It "unequivocally" advises developers against signing up, "now or ever" (open letter of 2026-02-24, ~70 signatory organisations, Obtainium among them). It calls ADC Terms clause 6.5 (termination for undefined "malware") arbitrary and notes that some of its developers register anyway (2026-07-01). F-Droid 2.0 shipped on 2026-09-24 and reached all users on 2026-11-16. **No F-Droid registration or Console-API integration has been announced** (https://f-droid.org/en/2025/09/29/google-developer-registration-decree.html ; https://f-droid.org/en/2026/02/24/open-letter-opposing-developer-verification.html ; https://f-droid.org/en/2026/07/01/adv-malware.html ; https://f-droid.org/en/2026/11/16/twif.html).
- **Obtainium:** it is only an installer. The source of an APK does not matter, only the developer's registration.
- **EU:** the Commission answered parliamentary questions on 2026-06-15 (E-001349/2026, joint answer). It said the September phase is "not including the EU based on publicly available information" and that the Commission "is actively engaged in a regulatory dialogue with Alphabet regarding Article 6(4) of the DMA". This is quoted via https://consumerrights.wiki/w/Android_Developer_Verification ; the europarl.europa.eu page refused automated access. Questions E-000971/2026 and E-001419/2026 raised DMA compatibility. **No formal DMA non-compliance proceeding was found.**
- **Others:** Aptoide filed a new antitrust suit against Google (2026-04, reported by Benzinga and listed on https://keepandroidopen.org/). As of 2026-06 the UK CMA had issued no specific response. Nothing was found from Brazil's CADE or Japan's JFTC. No regulator has stopped the rollout as of 2026-12-10.

### 15.6 Bottom line for a German private developer or a small German company

**Individual (personal, full distribution):**
1. Fix the final **package name** and create the long-lived **release signing key**, backed up offline. A lost key cannot be registered.
2. Use a Google account with 2-Step Verification, and a Google payments profile with your legal name and home address.
3. In ADC, choose Full distribution → Personal, accept the terms, and pay **US$25** by credit or debit card.
4. Upload a government photo ID (Personalausweis or Reisepass) and a proof of address; verify email and phone by OTP.
5. Register the package name with the **SHA-256 fingerprint** before the first public release. Then no APK proof is needed.
6. If f-droid.org re-signs, add F-Droid's fingerprint after the first F-Droid release. With reproducible builds, nothing more is needed.
7. Optionally, add a Status-API check to CI.

The cost is US$25 once. The active effort is under an hour, plus an unspecified review time. **Finish before about March 2027.**

**Small company (UG/GmbH):** request the **D-U-N-S number first** (free; up to ~30 days), verify the company website in Search Console, and have company documents ready (commercial-register extract, expected). Then follow the same steps. The fee is still US$25. If you also publish on Play, the company name, address, phone and email become public there.

**Pitfalls:**
- Do not ship publicly from a limited-distribution account: the 50-device cap applies, and every device needs an invitation handshake.
- Register **every** signing key that ships: yours, F-Droid's if it re-signs, and Play's.
- Changing the package name or key after launch means a new registration and possibly an ownership dispute.
- Play adds its own hurdles: personal accounts need 12 testers for 14 days, your name, country and email become public, and an `ACCESS_LOCAL_NETWORK` declaration applies from 2027-08-25.
- F-Droid's community may criticise registered apps, but f-droid.org has not refused to list them (none found).
- Not registering is viable only for power users and de-Googled phones. For family members on stock phones, the 24-hour advanced flow is a real barrier.

**Design decisions this forces:**
- Final package name and signing-key strategy before the first public build.
- Reproducible builds, so f-droid.org ships the developer signature and there is one key to register.
- One identity, personal or company, that will own the project long-term.
- A Status-API check in release CI.

---

## Verification pass (2026-12-10)

Counts for the 12 original markers: **✔ 3, ✘ 4, ⚠ 5**. A further 9 claims without markers were re-checked and are listed below the line.

| Claim | Before | Result | Source | Changes a design/distribution decision? |
|---|---|---|---|---|
| §2 spoofed `webDomain` / look-alike package gets credentials | UNVERIFIED on device | ⚠ still unverified (no device). Attack class documented by Aonzo et al. 2018 | https://www.eurecom.fr/publication/5637/download/sec-publi-5637.pdf | No. Caller verification was already planned (§13.2) |
| §2 no Bitwarden statement on AutoSpill | UNVERIFIED | ✘ an employee holding statement exists (2023-12-12); no follow-up | https://community.bitwarden.com/t/is-bitwarden-vulnerable-to-autospill/60989 | No |
| §3 CXF works without Play services | UNVERIFIED | ✘ It does not: Play-services backend in the `standard` flavor only, F-Droid flavor gets stubs; androidx has no framework fallback | `cxf/build.gradle.kts:81-83`; androidx `ProviderFactory.kt` | **Yes.** Offer file-based CXF import/export; do not promise system CXP on de-Googled devices |
| §6 ULA/Tailscale triggers the app's local-network prompt | UNVERIFIED on device | ⚠ still unverified on device; OS definition (VPN excluded, 100.64/10 included) verified | https://developer.android.com/privacy-and-security/local-network-definition | **Yes.** Decide "local" by interface (VPN vs Wi-Fi), not by address range |
| §8 Reddit and Play review themes | UNVERIFIED | ⚠ still unverified (Reddit blocked; Play review text not retrievable). Forum substitute added | §8 addendum | No |
| §9 which devices back Ed25519/X25519 in hardware | UNVERIFIED | ⚠ per device. Verified: needs KeyMint ≥ V2; Android 17 still accepts V1 HALs | AOSP `hardware/interfaces` android17-release | **Yes.** Keep a software (Rust) path; do not require hardware Curve25519 |
| §9 Play: password managers are not accessibility tools (English) | UNVERIFIED | ✔ verified, plus Google's AAPM statement (2026-10-01) | https://support.google.com/googleplay/android-developer/answer/10964491?hl=en ; https://blog.google/security/android-advanced-protection-updates/ | Confirms: no accessibility fallback in the design |
| §9 hybrid PQ TLS in platform Conscrypt | Conflicting / UNVERIFIED | ✘ Not default on stock Android 17 QPR2 (flag-gated, added 2026-10-15); bundled Conscrypt ≥ 2.7.0 and WebView are default-on | google/conscrypt `Platform.java`; immich#33889; GrapheneOS 2026120400; Chromium ed1a8b05 | **Yes.** For PQ TLS, use rustls + aws-lc-rs or bundle Conscrypt ≥ 2.7.0 |
| §10 NDK on f-droid.org | UNVERIFIED | ✔ `ndk:` build-metadata field (r10e+); Rustup prebuilts allowed | https://f-droid.org/en/docs/Build_Metadata_Reference/ | No |
| §10 Play rules for AutofillService / credential providers | UNVERIFIED | ⚠ none found (absence). Found instead: local-network declaration (2027-08-25), 12 testers × 14 days, public developer data | https://support.google.com/googleplay/android-developer/answer/16909972 ; …/14151465 ; …/13628312 | **Yes, for the Play path.** Plan the declaration and tester pool |
| §11 UniFFI JNI generator unreleased | UNVERIFIED | ✘ released as experimental `uniffi-bindgen-kotlin-jni` in v0.33.0 (2026-11-20) | https://github.com/mozilla/uniffi-rs/blob/main/CHANGELOG.md | **Yes (option).** A JNA-free path exists; evaluate it, but do not depend on it yet |
| §11 Gobley maintenance / AGP 9 | UNVERIFIED | ✔ stalled: last release 2025-10-08; AGP 9 issue open | https://github.com/gobley/gobley/issues/288 | No (avoid it) |
| — re-checked claims without markers — | | | | |
| §9/§10 developer-verification facts | Secondary sources, "global 2027", 50 devices | ✔ with dates refined: global from **2027-01** (7 stores), all sources **by 2027-03**; cap 20 → 50; 24-hour wait, ADB exemption and update failure now from the primary FAQ | §15 sources | **Yes.** Register before about March 2027; settle the package name and key now |
| §9 Keystore ML-DSA in Android 17 | Stated | ✔ API 37; ✘ refinement: needs KeyMint V5, so device-dependent | KeyProperties reference; AOSP | Minor. ML-DSA in Keystore is optional, never required |
| §9 Keystore ML-KEM not shipped | Stated | ✔ only in unfrozen KeyMint AIDL (17 QPR2 branch) | AOSP android17-qpr2-release | No |
| §9 StrongBox algorithm list | Stated | ✔ unchanged | https://developer.android.com/privacy-and-security/keystore | No |
| §9 Credential Manager 1.6.0 stable | Stated | ✔ 2026-04-08; providerevents 1.0.0-beta01 (2026-09-09) | androidx release pages | No |
| §9 Local network definition / VPN exemption | Stated | ✔ | local-network-definition (2026-03-06) | No |
| §9 Private DNS vs MagicDNS | Stated | ✔ #915 closed; three 2026 issues still open | GitHub tailscale/tailscale | No |
| §9 Advanced Protection blocks sideloading | Stated | ✔ | Android 17 features page | **Yes.** AAPM users cannot install from F-Droid, Obtainium or GitHub at all; document this |
