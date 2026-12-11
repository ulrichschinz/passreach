# 01 - Bitwarden server side as implemented (and how Vaultwarden differs)

Research date: 2026-12-10. Read-only analysis for the PassReach architecture work. Nothing here is copied code; behaviour is described in my own words with pointers to where it can be checked.

## 0. Sources, versions, conventions

| Repo (path prefix used below) | Commit / version | Date |
|---|---|---|
| `server/` (bitwarden/server) | `5bc44db1` | 2026-12-10 |
| `self-host/` (bitwarden/self-host) | `1a8eeb8d`, `version.json`: core 2026.11.0, web 2026.11.0, key-connector 2026.10.0 | 2026-12-09 |
| `vaultwarden/` (dani-garcia/vaultwarden) | `fa328d04`, reports itself as server `2026.6.0` to clients | 2026-12-09 |
| `contributing-docs/` | `7301c4b3` | 2026-12-09 |
| `clients/`, `sdk-internal/`, `android/` (used in the verification pass) | `1c96105`, `9bfc92f`, `b620cf4` | 2026-12-09/10 |

All paths are relative to `/private/tmp/claude-501/s/258708347706/scratchpad/repos/`. Clones are shallow, so there is no history: "new in 2025-2026" is inferred from migration dates, ADR dates, feature-flag names and comparison with what the older docs describe.

Evidence markers: a path means I read it. The verification pass of 2026-12-10 replaced every former **UNVERIFIED** marker in place with ✔ verified (source), ✘ corrected (what is true, source) or ⚠ still unverified (what was tried); the summary table is the last section. Where docs and code disagree I follow the code and say so (collected in section 12).

---

## 1. Component map

### 1.1 Deployable services

Ports are the in-container ports of the Lite image (`self-host/bitwarden-lite/hbs/nginx-config.hbs`). "Personal?" = needed for a single-user/family self-hosted vault.

| Service | Source | Public route | What it does | Called by | Personal? |
|---|---|---|---|---|---|
| **Identity** | `server/src/Identity` | `/identity` (5005) | Duende IdentityServer. `POST /connect/token` (all grants), prelogin, registration, WebAuthn assertion options, SSO glue. | every client | **Yes** |
| **Api** | `server/src/Api` | `/api` (5001) | Everything else: sync, ciphers, folders, sends, accounts, devices, 2FA, orgs, emergency access, billing, Secrets Manager, public API, push relay endpoints (cloud). 595 attribute routes in 84 files. | every client | **Yes** |
| **Notifications** | `server/src/Notifications` | `/notifications/hub`, `/notifications/anonymous-hub` (5006) | SignalR hubs (MessagePack). Receives notifications from Api via internal `POST /send` (self-host) or an Azure queue (cloud). | web, desktop, browser extension, CLI (non-mobile) | Optional. Without it: no live sync on non-mobile clients and no live answer to login-with-device. |
| **Icons** | `server/src/Icons` | `/icons/{host}/icon.png` (5004) | Fetches and caches favicons; also `change-password-uri`. | all clients (if icons enabled) | Optional, privacy-relevant (7.6) |
| **Admin** | `server/src/Admin` | `/admin` (5000) | Razor system-admin portal **and** the Quartz host for cleanup jobs (7.4). | operator's browser | Portal optional; the jobs are not (they purge Sends, trash, auth requests, grants). |
| **Events** | `server/src/Events` | `/events/collect` (5003) | Collects client-side organization events. | all clients | No (Lite default off) |
| **EventsProcessor** | `server/src/EventsProcessor` | none | Azure queue to Table storage. | cloud only | No |
| **Billing** | `server/src/Billing` | n/a | Stripe/PayPal/BitPay/App Store webhooks. | payment providers | No (cloud only) |
| **Sso** | `server/bitwarden_license/src/Sso` | `/sso` (5007) | SAML/OIDC broker for enterprise SSO. | browser during SSO | No (Bitwarden License) |
| **Scim** | `server/bitwarden_license/src/Scim` | `/scim` (5002) | Directory provisioning. | IdPs | No (Bitwarden License) |
| **Key Connector** | separate repo, not cloned | `/key-connector` | Holds master keys for SSO-only orgs. | clients of such orgs | No |
| Web vault | clients repo (`ghcr.io/bitwarden/web`) | `/` | Static SPA. | browser | Optional |
| nginx | `server/util/Nginx`, `server/util/Setup/Templates/NginxConfig.hbs` | 80/443 | TLS, path routing, CSP, static connector pages. | all | Yes (or any reverse proxy) |
| Database | MSSQL (`server/util/MsSql`) or EF provider | n/a | One shared database for all services. | services | Yes |
| Attachments | `server/util/Attachments` + `server/util/Server` | `/attachments` | Tiny Kestrel static file server (standard deployment only). | clients | Only standard deployment |

Shared code, not deployables: `server/src/Core` (domain + services), `server/src/SharedWeb` (startup helpers), `server/src/Infrastructure.Dapper` (MSSQL via stored procedures), `server/src/Infrastructure.EntityFramework` (Postgres/MySQL/SQLite), `server/src/Sql` (T-SQL project: 77 tables, 634 stored procedures), `server/src/Libraries/*` (new per-domain libraries), `server/src/HttpExtensions`, `server/src/Pam.Domain`.

Utilities: `server/util/Setup` (installer, 7.2), `server/util/Migrator` + `MsSqlMigratorUtility`, `server/util/{Postgres,MySql,Sqlite}Migrations`, `server/util/Seeder` + `SeederApi` + `SeederUtility` (test data), `server/util/RustSdk` (Rust FFI over `bitwarden-crypto` used only by the seeder), `server/AppHost` (.NET Aspire dev orchestration).

### 1.2 Standard ("traditional") deployment

`bitwarden.sh` + `server/util/Setup` generate a compose file with these containers: `mssql, web, attachments, api, identity, sso, admin, icons, notifications, events, nginx`, plus optional `key-connector` and `scim` (`server/util/Setup/Templates/DockerCompose.hbs:18-220`). MSSQL only. `self-host/CLAUDE.md` counts 14 published images.

### 1.3 Bitwarden Lite (the former "unified" image)

`self-host/bitwarden-lite/Dockerfile`: one Alpine image (`dotnet/aspnet:10.0-alpine3.24`) into which the published Admin, Api, Events, Icons, Identity, Notifications, Scim and Sso apps and the web vault are copied. `supervisord` starts each as its own process (`supervisord/*.ini`), plus nginx and a backup loop.

- Defaults (`settings.env`): Admin, Api, Icons, Identity, Notifications **on**; Events, Scim, Sso **off**. So "Lite" is still five .NET processes + nginx.
- DB: `BW_DB_PROVIDER` = `sqlserver | postgresql | mysql/mariadb | sqlite` (EF providers; SQLite is a file inside the volume).
- `BW_INSTALLATION_ID` / `BW_INSTALLATION_KEY` are listed as **required** settings; the server throws at startup if a self-hosted instance has an empty installation id (`server/src/Core/Platform/Push/PushServiceCollectionExtensions.cs:31-36`). ✔ verified 2026-12-10: `settings.env:16-19` ships the all-zero GUID as placeholder, which is `Guid.Empty`, so Api/Identity refuse to start until a real id is set. Nothing in the Lite image checks the id/key online: `entrypoint.sh:24-25` only exports them, and the only online check (`https://api.bitwarden.com/installations/` or `.eu`) is in the standard installer, `server/util/Setup/Program.cs:383-394`. A wrong id/key in Lite shows up only when the push relay's `client_credentials` request as `installation.<id>` fails.
- `entrypoint.sh` generates a self-signed RSA-4096 `identity.pfx` (100-year validity) for token signing, random `internalIdentityKey`, and optionally a self-signed TLS cert.
- Push relay defaults to `https://push.bitwarden.com` (`Dockerfile:45`), `globalSettings__liteDeployment=true` (`Dockerfile:44`). ✔ verified 2026-12-10; the relay engine is registered only when both `pushRelayBaseUri` and the installation key are set (`PushServiceCollectionExtensions.cs:38-46`).
- `BW_ICONS_PROXY_TO_CLOUD=true` turns `/icons/` into a proxy to `icons.bitwarden.net`.

---

## 2. Data model

One database, GUID (COMB) primary keys, `CreationDate`/`RevisionDate` on almost every row. Table definitions: `server/src/Sql/dbo/**/Tables/*.sql`; entities: `server/src/Core/**/Entities`.

| Table | Purpose | Notable columns (plain = server-readable) |
|---|---|---|
| `User` | account | plain: `Email`, `Name`, `EmailVerified`, `MasterPasswordHint`, `Culture`, `SecurityStamp`, `TwoFactorProviders` (JSON, incl. TOTP seed), `TwoFactorRecoveryCode`, `ApiKey`, `Kdf*`, `MasterPasswordSalt`, `AccountRevisionDate`, `FailedLoginCount`, `VerifyDevices`, `EquivalentDomains`, premium/billing fields, `PublicKey`, `SecurityVersion`, `UserKeyId`. Server hash: `MasterPassword`. Client ciphertext: `Key` (user key wrapped by master key), `PrivateKey`, `SignedPublicKey`, `SecurityState`, `V2UpgradeToken`. (`server/src/Core/Entities/User.cs`) |
| `UserSignatureKeyPair` | v2 account signing keys | `SignatureAlgorithm` (0 = Ed25519, 1 = ML-DSA-44), wrapped `SigningKey`, public `VerifyingKey` |
| `Cipher` | vault item | see 2.1 |
| `Folder` | personal folder | `UserId`, `Name` (EncString), dates |
| `Send` | Send | plain: `Type`, `AuthType`, `MaxAccessCount`, `AccessCount`, `ExpirationDate`, `DeletionDate`, `Disabled`, `HideEmail`, `CipherId`. Server hash: `Password`. `Emails` (OTP recipients, data-protected at rest). Ciphertext: `Data` JSON values, `Key` |
| `Device` | known device | plain: `Name`, `Type`, `Identifier`, `PushToken`, `Active`, `LastActivityDate`, `ClientVersion`. Ciphertext (trusted-device encryption): `EncryptedUserKey`, `EncryptedPublicKey`, `EncryptedPrivateKey` |
| `AuthRequest` | login-with-device / admin approval | plain: requester device id + type, `RequestIpAddress`, `RequestCountryName`, `AccessCode`, `PublicKey`, `Approved`, dates. Ciphertext: `Key` (user key encrypted to requester's public key), `MasterPasswordHash` |
| `EmergencyAccess` | emergency contact | plain: grantor, grantee, `Email`, `WaitTimeDays`, `Type` (View/Takeover), `Status`. Ciphertext: `KeyEncrypted` (grantor's user key RSA-encrypted to grantee) |
| `Grant` | IdentityServer persisted grants (refresh tokens, auth codes) | `Key`, `Type`, `SubjectId`, `ClientId`, `ExpirationDate`, `ConsumedDate`, `Data` |
| `TwoFactorRememberToken` | "remember this device" for 2FA | `UserId`, `DeviceId`, `Stamp`, `ExpirationDate` |
| `WebAuthnCredential` | login passkeys | plain: `Name`, `PublicKey`, `CredentialId`, `Counter`, `AaGuid`, `SupportsPrf`. Ciphertext (PRF unlock): `EncryptedUserKey`, `EncryptedPrivateKey`, `EncryptedPublicKey` |
| `Event` | audit log (self-host; cloud uses Azure Tables) | type, actor, object ids, `DeviceType`, `IpAddress`, `Date` |
| `Organization`, `OrganizationUser`, `Collection`, `CollectionCipher`, `CollectionUser`, `CollectionGroup`, `Group`, `GroupUser`, `Policy`, `SsoConfig`, `SsoUser`, `OrganizationApiKey`, `OrganizationDomain`, `Provider*`, ... | sharing / enterprise | org key is stored per member in `OrganizationUser.Key`, RSA-encrypted to the member |
| `Notification`, `NotificationStatus`, `SecurityTask` | in-app notification centre | plain `Title`/`Body` |
| `Installation` | self-host installations (cloud side) | `Email`, `Key` |
| `Cache` | SQL distributed cache | opaque |
| `Project`, `Secret`, `ServiceAccount`, `ApiKey`, ... | Secrets Manager | n/a |
| `Access*`, `Pam*` | PAM (new) | n/a |

### 2.1 Cipher: exactly what the server can see

Table: `server/src/Sql/dbo/Vault/Tables/Cipher.sql`. Columns: `Id, UserId, OrganizationId, Type, Data, Favorites, Folders, Attachments, CreationDate, RevisionDate, DeletedDate, Reprompt, Key, ArchivedDate, Archives`.

**Plaintext to the server**

- `Id`; owner (`UserId` **or** `OrganizationId`); collection membership (`CollectionCipher`).
- `Type`: Login 1, SecureNote 2, Card 3, Identity 4, SSHKey 5, BankAccount 6, DriversLicense 7, Passport 8 (`server/src/Core/Vault/Enums/CipherType.cs`).
- `CreationDate`, `RevisionDate`, `DeletedDate` (trash), archived date.
- `Reprompt` (0/1).
- Per-user favourite, folder and archive state. These are JSON maps keyed by user id inside the cipher row (`Favorites`, `Folders`, `Archives`), projected per caller by the SQL function `server/src/Sql/dbo/Vault/Functions/CipherDetails.sql`. So "which item is in which folder" is plaintext; only the folder *name* is encrypted.
- Attachment metadata (`Attachments` JSON, `server/src/Core/Vault/Models/Data/CipherAttachment.cs`): attachment id, **size in bytes**, `ContainerName`, `Validated`.
- In the classic field-level format, the **JSON structure** of `Data`: which keys exist and how many list entries there are. The server can therefore tell whether an item has a TOTP, how many URIs, custom fields and password-history entries it has, and whether it holds a passkey.
- Non-string values inside `Data`, which are not EncStrings: `PasswordRevisionDate`, `AutofillOnPageLoad`, `HttpAuthenticationEnabled`, URI `Match` type, custom-field `Type` and `LinkedId`, password-history `LastUsedDate`, secure-note `Type`, FIDO2 credential `CreationDate` (`server/src/Core/Vault/Models/Data/Cipher*Data.cs`, `server/src/Api/Vault/Models/Cipher*Model.cs`).
- Ciphertext lengths, `EncryptedByKeyId` (which key encrypted it), and of course request IP, device and time.

**Client-encrypted (EncString; the server only checks the format)**

- `Name`, `Notes`, every login field (`Username`, `Password`, `Totp`, each `Uri` and `UriChecksum`), all card/identity/SSH/bank/licence/passport string fields, custom-field `Name`/`Value`, password-history `Password`, every FIDO2 string (`RpId`, `UserHandle`, key material, even `Counter`).
- `Key`: optional per-item key wrapped by the user or org key.
- Attachment `FileName` and attachment `Key`; attachment bytes.

**New opaque format.** `Cipher.IsDataBlobEncrypted()` treats `Data` as an SDK-encrypted blob when the JSON has a top-level `format_version` key (`server/src/Core/Vault/Entities/Cipher.cs:36-41`). For such items the server skips shape validation, does not require `Name`, and returns `Data` untouched (`server/src/Api/Vault/Models/Request/CipherRequestModel.cs:91-108`). That removes the structural leak above. Code comments say organization items are never blob-encrypted yet.

---

## 3. Authentication as implemented

### 3.1 Prelogin

`POST /identity/accounts/prelogin/password` (and the obsolete alias `/prelogin`), anonymous, body = email. Returns KDF type, iterations, memory, parallelism **and the master-password salt** (`server/src/Identity/Controllers/AccountsController.cs:216-240`).

Unknown emails get a deterministic fake answer: an HMAC of the normalised email (key `globalSettings.KdfDefaultHashKey`) picks one of six plausible KDF configurations and one of two salt options (`:38-77`, `:258-280`). Anyone can still read the real KDF settings of any known email.

KDF limits enforced when KDF settings are set or changed (`server/src/Core/KeyManagement/Kdf/KdfConstants.cs`, `server/src/Core/Utilities/KdfSettingsValidator.cs`):

| KDF | Min | Max | Default |
|---|---|---|---|
| PBKDF2-SHA256 iterations | 600,000 | 2,000,000 | 600,000 |
| Argon2id iterations | 2 | 10 | 6 |
| Argon2id memory (MB) | 15 | 1024 | 32 |
| Argon2id parallelism | 1 | 16 | 4 |

Existing accounts below the minimum are not rejected at login. ✘ corrected 2026-12-10: they are not merely flagged. Since release 2026.2.1 the clients raise PBKDF2 accounts below 600,000 to 600,000 automatically at the next master-password login or unlock (`clients/libs/common/src/key-management/encrypted-migrator/migrations/minimum-kdf-migration.ts`, registered without a feature flag in `default-encrypted-migrator.ts:60-69`; release notes 2026.2.1; https://bitwarden.com/help/kdf-algorithms/). On the server, `User.NeedsKdfUpdate()` is read only by the Admin portal's user view (`server/src/Admin/Models/UserCryptoViewModel.cs:26`). The constant `pm-18021-force-update-kdf-settings` (`server/src/Core/Constants.cs:228`) has no other reference in `server/src`. The client still accepts down to 5,000 iterations at prelogin, so a malicious server can still lower them.

### 3.2 `POST /identity/connect/token`

Form-encoded OAuth2 token endpoint. Clients are static (`server/src/Identity/IdentityServer/StaticClientStore.cs`): `mobile, web, browser, desktop, cli, connector, send`. No client secret, PKCE required for the code flow.

| grant_type | Used for | Proof presented | Validator |
|---|---|---|---|
| `password` | master-password login **and** login-with-device | `username` = email; `password` = client-derived master password hash, or the auth request access code when `authRequest=<id>` is sent | `ResourceOwnerPasswordValidator.cs` |
| `refresh_token` | silent renewal | refresh token | IdentityServer + `ProfileService.IsActiveAsync` |
| `authorization_code` | SSO | code + PKCE verifier | `CustomTokenRequestValidator.cs` |
| `webauthn` | login with passkey | data-protected assertion-options `token` + `deviceResponse` | `WebAuthnGrantValidator.cs` |
| `client_credentials` | personal API key (`user.<id>`), org API key, SM access tokens, self-host installation, internal service, PAM connector | client secret | `ClientProviders/*.cs` |
| `send_access` | recipient opening a Send | send id + password hash or email OTP | `RequestValidators/SendAccess/*` |

Every interactive request also carries `deviceType`, `deviceName`, `deviceIdentifier`, optionally `devicePushToken`, `twoFactorToken`, `twoFactorProvider`, `twoFactorRemember`, `newDeviceOtp`.

**Password proof.** The client derives the master key with the KDF, then sends PBKDF2(master key, salt = password, 1 iteration) as a base64 string (`contributing-docs/docs/architecture/cryptography/crypto-guide.md`, "Authenticating with a password"). The server never sees the password or master key, but the hash is password-equivalent for login.

**Validation order** (`BaseRequestValidator.cs:140-185`): grant-specific check, client-version check, SSO-required check, 2FA, new-device verification, legacy-user block, mark auth request used. Any failure of the first step increments `FailedLoginCount`, logs an event and sleeps **2 seconds** (`:504`, `:536`; line refs updated in the 2026-12-10 pass).

**Success response**: `access_token`, `refresh_token`, `expires_in`, plus custom fields `Key` and `PrivateKey` (both marked deprecated in comments), `AccountKeys`, `Kdf*`, `MasterPasswordPolicy`, `ForcePasswordReset`, `UserDecryptionOptions` (`HasMasterPassword`, `MasterPasswordUnlock`, `WebAuthnPrfOption`, `TrustedDeviceOption`, `KeyConnectorOption`) and optionally `TwoFactorToken` (`BaseRequestValidator.cs:626-665`).

### 3.3 Tokens

| Item | Value | Evidence |
|---|---|---|
| Access token | JWT, type `at+jwt`, signed **RS256** with the X.509 key in `identity.pfx`. ✔ verified 2026-12-10: `AddSigningCredential(certificate)` is called without an algorithm argument (`SharedWeb/Utilities/ServiceCollectionExtensions.cs:503-510`); Duende's overload defaults to `SecurityAlgorithms.RsaSha256` (https://github.com/DuendeSoftware/products/blob/main/identity-server/src/IdentityServer/Configuration/DependencyInjection/BuilderExtensions/Crypto.cs, read on `main`; Bitwarden pins Duende.IdentityServer 7.4.6, `Core/Core.csproj:59`); automatic key management is switched off (`Identity/Utilities/ServiceCollectionExtensions.cs:53`), so this certificate is the only signing key | `SharedWeb/Utilities/ServiceCollectionExtensions.cs:473-481`, `:503-510` |
| Access token lifetime | 3600 s for web/mobile/browser/desktop/cli (override `identityServer.accessTokenLifetimeSeconds`); 24 h for the directory connector; Send token 5 min | `StaticClientStore.cs:29-36`, `GlobalSettings.cs:118` |
| Claims | `sub`, `email`, `email_verified`, `name`, `premium`, `sstamp`, `device`, `devicetype`, org/provider membership claims | `ApiResources.cs`, `ProfileService.cs` |
| Refresh token | opaque handle persisted in `Grant` (or Cosmos in cloud); **sliding** lifetime 60 days mobile, 7 days web, 30 days browser/desktop/cli; no absolute cap by default; `TokenUsage.ReUse` (the handle is not rotated). At rest: ✔ verified 2026-12-10 — Bitwarden's `PersistedGrantStore` passes Duende's values through unchanged and sets no `PersistentGrants` option, so Duende's defaults apply: `Key` is a SHA-256 hash of the handle plus grant type, `Data` is the serialized grant protected with ASP.NET Data Protection (https://docs.duendesoftware.com/identityserver/reference/v7/stores/persisted-grant-store/; `Identity/IdentityServer/PersistedGrantStore.cs`, `Identity/Utilities/ServiceCollectionExtensions.cs:83-94`) | `ApiClient.cs:13-19`, `StaticClientStore.cs:29-34` |
| API validation | stateless JWT bearer against the Identity authority; audience not validated | `ServiceCollectionExtensions.cs:468-490` |
| Disabled endpoints | introspection, revocation, end-session, userinfo, check-session, PAR | `Identity/Utilities/ServiceCollectionExtensions.cs:41-47` |

**Revocation.** The only server-side check of the security stamp is on refresh: `ProfileService.IsActiveAsync` compares the stamp stored in the grant with the user's current stamp (`ProfileService.cs:96-121`). I found no per-request stamp check in the Api (a grep for the `sstamp` claim finds only claim construction and that method). So after a password change or "deauthorize sessions", existing access tokens stay valid until they expire (up to one hour); other devices are told to log out through a `LogOut` push (`UserService.cs:297,487,676,703,724`). ✔ verified 2026-12-10: the only reader of the `sstamp` claim in `server/src` is `ProfileService.cs:96-121`; the Api's JWT-bearer setup has no `OnTokenValidated` hook (`SharedWeb/Utilities/ServiceCollectionExtensions.cs:468-490`); ASP.NET Identity's `SecurityStampValidator` is registered but only validates cookie sessions (Admin portal). Additionally the official clients compare the stamp in `/sync` with the one in their own token and log out on mismatch (`clients/libs/common/src/platform/sync/default-sync.service.ts`, `syncProfile`), so honest clients stop at their next sync; a stolen access token keeps working until it expires.

### 3.4 Devices and new-device verification

- A device is `(UserId, Identifier)`, unique (`Device.sql`). It is created on the first successful login with that identifier (`DeviceValidator.cs:108-114`).
- `GET /api/devices/knowndevice` (anonymous; headers `X-Request-Email`, `X-Device-Identifier`) tells a client whether login-with-device may be offered.
- New-device verification applies only to the plain password grant, only when no 2FA and no SSO is required, and only if `globalSettings.EnableNewDeviceVerification` is on and the user has `VerifyDevices = true`. Then an email OTP (`newDeviceOtp`) is required. Exempt: accounts younger than 24 h, accounts with no devices yet, and an admin-set one-time exception (`DeviceValidator.cs:92-190`).
- Otherwise a "new device logged in" email is sent unless `DisableEmailNewDevice`.

### 3.5 Two-factor

Providers (`server/src/Core/Auth/Enums/TwoFactorProviderType.cs`): Authenticator 0, Email 1, Duo 2, YubiKey 3, U2f 4 (obsolete), Remember 5, OrganizationDuo 6, WebAuthn 7, RecoveryCode 8.

Flow: the first token request fails with HTTP 400 `invalid_grant` "Two factor required." and a body listing `TwoFactorProviders2`; the client repeats the request with `twoFactorToken` + `twoFactorProvider`. "Remember" is now a DB row per device with a stamp (30 days by default) and cannot renew itself (`BaseRequestValidator.cs:365-378`). API-key and passkey logins skip 2FA (`TwoFactorAuthenticationValidator.cs:55-62`). Provider secrets live in `User.TwoFactorProviders` as server-readable JSON. YubiKey and Duo are premium features (`TwoFactorController.cs:541`).

### 3.6 Login with device (auth requests)

1. New device: `POST /api/auth-requests` (anonymous) with email, device identifier, an ephemeral public key and an access code; type `AuthenticateAndUnlock` (`AuthRequestsController.cs:78-89`).
2. Server pushes `AuthRequest` (type 15) to the user's devices. The setting default is known devices only (`PasswordlessAuthSettings.KnownDevicesOnly = true`).
3. Approving device: `PUT /api/auth-requests/{id}` with the user key encrypted to that public key.
4. Requester learns of it through the **anonymous** SignalR hub (joined by a token in the query string, `AnonymousNotificationsHub.cs`) or by polling `GET /api/auth-requests/{id}/response?code=`.
5. Requester calls `/connect/token` with `grant_type=password`, `password=<access code>`, `authRequest=<id>`. Valid if approved, unexpired (15 minutes), unused, same user, constant-time code match (`AuthRequest.cs:50-60`). Unknown devices are refused (`DeviceValidator.cs:80-88`).

### 3.7 Passkey login, SSO, trusted devices, Key Connector (summary)

- **Passkey login**: `GET /identity/accounts/webauthn/assertion-options` returns options plus a data-protected token; `grant_type=webauthn` verifies the assertion. Vault unlock without a master password uses the PRF extension: `WebAuthnCredential.EncryptedUserKey/EncryptedPrivateKey` are returned as `WebAuthnPrfOption`. Limits: 5 credentials, 10 with premium (`GlobalSettings.cs:733-734`).
- **SSO**: Identity redirects to the separately licensed Sso service; the client finishes with `authorization_code` + PKCE. SSO only authenticates; decryption still needs the master password, a trusted device or Key Connector.
- **Trusted device encryption**: each device holds a device key; the server stores the user key encrypted for the device (`Device.Encrypted*`). New devices are approved by another device or an admin (`AuthRequestType.AdminApproval`, 7-day expiry).
- **Key Connector**: an org-run service stores the master key. Bitwarden's own docs list it as an explicit exception to zero knowledge (`contributing-docs/docs/architecture/security/principles/01-servers-are-zero-knowledge.mdx`).

---

## 4. Sync model

### 4.1 `/sync` is a full snapshot

`GET /api/sync?excludeDomains=` (`server/src/Api/Vault/Controllers/SyncController.cs:86-150`) returns one object (`SyncResponseModel.cs`):

```
profile          user, account keys, org/provider memberships
folders[]
collections[]
ciphers[]        every cipher the user can read, with collectionIds
domains          equivalent domains
policies[] , policiesNew[]
sends[]
userDecryption   masterPasswordUnlock {kdf, masterKeyEncryptedUserKey, salt, containedKeyId},
                 webAuthnPrfOptions[], v2UpgradeToken, userKeyId
```

There is no delta, cursor or "changed since" parameter. The server also drops cipher types an old client cannot render (`FilterCiphersUnsupportedByClient`).

### 4.2 How clients notice changes

- `GET /api/accounts/revision-date` returns `User.AccountRevisionDate` as epoch milliseconds (`AccountsController.cs:542-554`). That column is bumped by any change affecting the user's sync data (`User.cs:42-47`). A client compares it with its last sync time and, if newer, does a full sync. ✔ verified 2026-12-10 (cadence): there is no short polling loop. Browser extension and desktop run a 5-minute timer, but it calls `fullSync(false)` (revision-date check, then full sync only if newer) only when the last sync is at least **6 hours** old (`clients/apps/browser/src/background/main.background.ts:1994-1996, 2285-2297`, `libs/platform/src/background-sync/background-sync.service.ts:7`; `apps/desktop/src/main/messaging.main.ts:13, 83-96`, `apps/desktop/src/app/app.component.ts:80, 371-385`); further checks run at startup, after unlock and after some UI actions; the client-side comparison is `default-sync.service.ts:255-275`. Android checks when the vault screen, login/unlock or autofill asks and the last sync is at least **30 minutes** old (`android/app/.../data/vault/manager/VaultSyncManagerImpl.kt:80, 269-281, 313-340`). Between those points freshness depends on push.
- Push messages (4.4) carry ids and revision dates. For a single cipher or folder the client can fetch just that object (`GET /ciphers/{id}`), otherwise it re-syncs.

### 4.3 Optimistic concurrency

Cipher writes accept `lastKnownRevisionDate`. If it is present and differs from the stored `RevisionDate` by more than **one second**, the server answers 400 "The item cannot be saved because it is out of date..." (`CipherService.cs:1022-1035`). If the field is absent there is no check: last writer wins. Folders have no such check. There is no merge logic on the server.

### 4.4 Live notifications

One enum, `PushType` (`server/src/Core/Platform/Push/PushType.cs`), 30 values. Relevant to a personal vault: `SyncCipherUpdate 0, SyncCipherCreate 1, SyncLoginDelete 2, SyncFolderDelete 3, SyncCiphers 4, SyncVault 5, SyncOrgKeys 6, SyncFolderCreate 7, SyncFolderUpdate 8, SyncCipherDelete 9, SyncSettings 10, LogOut 11, SyncSend{Create,Update,Delete} 12-14, AuthRequest 15, AuthRequestResponse 16`. Payloads are ids + user id + revision date, never content.

Transports (`PushServiceCollectionExtensions.cs:23-82`, `Push/README.md`); notifications are fanned out to every registered engine and are not awaited in release builds:

| Deployment | Non-mobile clients | Mobile clients |
|---|---|---|
| Cloud | Api -> Azure queue -> Notifications -> SignalR | Api -> Azure Notification Hub -> FCM/APNs (also Web Push for the Chrome extension) |
| Self-host | Api -> `POST {internalNotifications}/send` (client-credentials token, scope `internal`) -> SignalR | Api -> `POST https://push.bitwarden.com/push/send` as `installation.<id>` -> Bitwarden's Notification Hub -> FCM/APNs |

SignalR details (`server/src/Notifications`): hub `/hub`, JWT via `Authorization` header or `access_token` query parameter, MessagePack protocol, groups per user+client type, per organization and per installation; server-to-client methods `ReceiveMessage`, `AuthRequestResponseRecieved` (sic) and a `Heartbeat`. `/config` tells clients whether to use SignalR or Web Push (`ConfigResponseModel.cs`, `PushSettings`).

**Self-host mobile push.** Store-distributed mobile apps can only be reached through Bitwarden's own FCM/APNs credentials, so self-hosted servers register device tokens (`/push/register`) and send through Bitwarden's relay, authenticated with the installation id/key (`RelayPushEngine.cs`, `contributing-docs/docs/architecture/deep-dives/push-notifications/mobile.md`). Bitwarden's cloud therefore sees user ids, device ids, push tokens, notification types and timing for a self-hosted instance. If the relay is not configured the relay engine is simply not registered: mobile gets no live sync and no login-request prompts. How the mobile apps then fall back: ✔ verified 2026-12-10 for Android: no timer; `syncIfNecessary` (revision-date check if the last sync is ≥ 30 min old) when the vault screen opens, after login/unlock and from the autofill assistant (`VaultViewModel.kt:209`, `AuthRepositoryImpl.kt:529, 1766`, `FillAssistManagerImpl.kt:83-87`, `VaultSyncManagerImpl.kt:269-281`), plus pull-to-refresh if the user enabled it (setting `syncOnRefresh`, `SettingsDiskSourceImpl.kt:23, 653`). ⚠ still unverified for iOS: no iOS repository was cloned or read.

---

## 5. API surface

### 5.1 Size

| Project | Attribute routes | Controller files |
|---|---|---|
| Api | 595 (+ a few minimal-API maps) | 84 |
| Admin | 60 | 13 |
| Scim | 18 | 4 |
| Identity | 13 (+ IdentityServer endpoints) | 4 |
| Sso | 8 | 3 |
| Billing | 7 | 6 |
| Icons | 6 | 3 |
| Events | 3 | 2 |
| Notifications | 3 minimal-API maps + 2 hubs | n/a |

Largest Api controllers: Ciphers 69, OrganizationUsers 38, Accounts 31, TwoFactor 25, Devices 21, Organizations 20, EmergencyAccess 17, Sends 13. Roughly 60% of the Api surface is organizations, providers, billing, Secrets Manager, reports and public API. Many routes exist twice (`PUT x` and `POST x`, `DELETE x` and `POST x/delete`) for old clients. Vaultwarden covers what the clients need in about 320 routes.

### 5.2 Inventory by controller (password-manager clients)

| Area | Base | Routes (abridged) | MVP? |
|---|---|---|---|
| Token | `identity/connect/token` | `password`, `refresh_token` (+ `webauthn`) | Yes |
| Prelogin / register | `identity/accounts` | `prelogin/password`, `register/send-verification-email`, `register/verification-email-clicked`, `register/finish`, `webauthn/assertion-options` | Yes |
| Config | `api/config` | version, environment URLs, feature states, push technology, server settings; clients gate features on the version | Yes |
| Sync | `api/sync` | full snapshot | Yes |
| Accounts | `api/accounts` | `profile` GET/PUT, `revision-date`, `keys`, `password`, `kdf`, `security-stamp`, `verify-password`, `email-token` + `email`, `verify-email*`, `password-hint`, `api-key`, `rotate-api-key`, `request-otp`/`verify-otp`, `verify-devices`, `avatar`, `DELETE`, `delete-recover*` | Core subset |
| Key management | `api/accounts/key-management/*`, `api/users/{id}/public-key`, `/keys` | `rotate-user-account-keys`, `regenerate-keys`, `user-key-id`, `key-rotation-data`; Key Connector routes | Rotation: later |
| Ciphers | `api/ciphers` | CRUD, `create` (with collections), `{id}/partial` (favourite/folder), soft delete `PUT {id}/delete`, `restore`, bulk `delete`/`restore`/`move`, `archive`/`unarchive`, `purge`, `import`; `share` and `collections*`/`shared-folders*` for orgs; `*-admin` variants | CRUD, partial, trash, move, import |
| Attachments | `api/ciphers/{id}/attachment*` | `attachment/v2` (reserve), `attachment/{aid}` POST (upload, self-host only), `.../renew`, GET (download URL), DELETE, `attachment/download?token=` | Optional |
| Folders | `api/folders` | CRUD, bulk delete | Yes |
| Sends | `api/sends` | list/get/create/update/delete, `file/v2`, `{id}/file/{fileId}`, `access`, `access/file/{fileId}`, `remove-password`, `remove-auth` | Optional |
| Devices | `api/devices` | list, get by identifier, `knowndevice`, `identifier/{id}/token` (push token), `clear-token`, `web-push-auth`, `{identifier}/keys` + `untrust`/`lost-trust` (TDE), deactivate | Subset |
| Two-factor | `api/two-factor` | list; get/put/delete for authenticator, email, yubikey, duo, webauthn; `send-email-login`; `get-recover` | Authenticator + WebAuthn |
| Auth requests | `api/auth-requests` | create, list, `pending`, `{id}`, `{id}/response`, approve (`PUT`), `admin-request` | Optional |
| Passkey login | `api/webauthn` | list, attestation/assertion options, create, update PRF keys, delete | Optional |
| Emergency access | `api/emergency-access` | 17 routes: invite, accept, confirm, initiate, approve, reject, view, takeover, password | No |
| Settings | `api/settings/domains` | equivalent domains | Optional |
| HIBP | `api/hibp/breach` | proxy to HIBP breach API using the server's key (the k-anonymity password check goes directly from the client to `api.pwnedpasswords.com`, see the Lite CSP) | No |
| Notifications centre | `api/notifications` | list, mark read/deleted | No |
| Events | `events/collect` | client event upload | No |
| Icons | `icons/{host}/icon.png` | favicon | Optional |
| Hubs | `notifications/hub`, `notifications/anonymous-hub` | SignalR | Optional |
| Orgs / collections / groups / policies | `api/organizations/...`, `api/collections` | about 150 routes | No (or later) |

**Minimum viable set for a personal vault**: roughly 30-35 routes: token (password + refresh), prelogin, register, config, sync, accounts (profile, revision-date, keys, password, kdf, security-stamp, verify-password), ciphers (CRUD, partial, soft delete/restore, bulk delete/move, import, purge), folders (CRUD), devices (known device, push token), two-factor (authenticator, recovery code), and one notification channel.

---

## 6. Attachments and Send

### 6.1 Attachments

- **Encryption**: file bytes are encrypted client-side with an attachment key, which is wrapped by the cipher key or user key; the file name is an EncString. The server sees the size and stores opaque bytes. The seeder README documents the three historical schemes v0/v1/v2 (`server/util/Seeder/README.md`).
- **Upload** (`CiphersController.cs:1583-1660`):
  1. `POST /ciphers/{id}/attachment/v2` with `{key, fileName, fileSize, lastKnownRevisionDate}`. The server reserves an attachment id, writes metadata with `Validated=false` and returns `{attachmentId, url, fileUploadType}`.
  2. `fileUploadType = Azure (1)`: the client PUTs straight to a short-lived blob SAS URL and Azure Event Grid triggers validation (`attachment/validate/azure`). `Direct (0)` (self-host): multipart `POST /ciphers/{id}/attachment/{attachmentId}`.
  3. The server compares the real size with the declared size, with 1 MB leeway (`CipherService.cs:41`).
  - A legacy single-step multipart upload (`POST /ciphers/{id}/attachment`) still exists.
- **Limits**: 500 MB per file (request limit 501 MB) (`CipherService.cs:26-27`, `Constants.cs:22-24`). Personal attachments require **premium** (`CipherService.cs:1102-1104`); a self-hosted premium user gets a 10,240 GB quota (`Constants.SelfHostedMaxStorageGb`).
- **Storage**: Azure Blob (cloud) or local directory `<attachment base>/<cipherId>/<attachmentId>` (`LocalAttachmentStorageService.cs`).
- **Download**: `GET /ciphers/{id}/attachment/{attachmentId}` returns a URL. Self-host: `/api/ciphers/attachment/download?token=...`, where the token is a data-protected `cipherId|attachmentId` valid for one minute (`LocalAttachmentStorageService.cs:11`, `:26-34`); the endpoint is anonymous and the token is the capability (`CiphersController.cs:1784-1811`). The Lite nginx now returns 404 for `/attachments/` except `/attachments/send/`.

### 6.2 Send

- Types: Text 0, File 1, Item 2 (new, behind `pm-34203-temporary-item-sharing`). Auth types: Email OTP 0, Password 1, None 2.
- **Encryption**: the client makes a random Send secret, derives the Send key from it, encrypts name/notes/text/file with it and stores the secret wrapped by the user key in `Send.Key`. The secret travels in the URL fragment and never reaches the server. ✔ verified 2026-12-10 against the SDK: a 16-byte random secret; Send key = HKDF-Expand(PRK = HMAC-SHA256(key = "bitwarden-send", secret), info = "send", 64 B) = AES-256-CBC + HMAC-SHA256 key; the secret itself is stored encrypted under the user key in `Key` (`sdk-internal/crates/bitwarden-send/src/send.rs:502-508, 745-770`, `access.rs:29`, `bitwarden-crypto/src/keys/shareable_key.rs:15-30`). Link format `<vault>/#/send/<accessId>/<base64url secret>` (`clients/libs/common/src/platform/services/default-environment.service.ts:450-459`).
- Server-readable: type, access counters, expiry and deletion dates, disabled flag, hide-email flag, file size, password hash, recipient emails.
- Password: the client sends a derived hash and the server stores a server-side hash of it, using the same hasher as the master password hash (`server/src/Core/KeyManagement/Sends/SendPasswordHasher.cs`). ✔ verified 2026-12-10: the client value is PBKDF2-HMAC-SHA256(password, salt = Send secret, 100,000 iterations) (`send.rs:28, 274, 778`).
- **Access** is now token-based: the recipient gets a 5-minute JWT from Identity (`grant_type=send_access`, client `send`, no refresh) and calls `POST /api/sends/access` and `/access/file/{fileId}` under the `Send` policy (`SendsController.cs:148-243`, `SendClientBuilder.cs`).
- File Sends: max 500 MB, premium only, same two-step upload. On self-host the files are served by nginx as static files under `/attachments/send/<sendId>/<fileId>`, with no token (`LocalSendStorageService.cs:62-66`, Lite nginx template); the path is unguessable and the content is ciphertext.
- Cleanup: `DeleteSendsJob` every five minutes, hosted in **Admin** (`server/src/Admin/Jobs/JobsHostedService.cs`).

---

## 7. Admin and operations

### 7.1 Admin portal (`server/src/Admin`)

- Login by emailed magic link for addresses in `adminSettings__admins`, or SSO (`Auth/Controllers/LoginController.cs`). SMTP is therefore needed to use it.
- Self-hosted capabilities: list/view/delete users, toggle a new-device-verification exception, view/delete organizations, see installed vs latest version. User editing, billing tools, provider management, "promote admin" and licence generation are cloud-only (`[SelfHosted(NotSelfHostedOnly = true)]` in `UsersController.cs`, `ToolsController.cs`).
- It cannot read vault contents.

### 7.2 Setup utility (`server/util/Setup`)

Run by `bitwarden.sh install|update|rebuild`. Asks for domain, Let's Encrypt, database name, installation id/key and region; validates the installation against `https://api.bitwarden.com/installations/` (or `.eu`) (`Program.cs:313-394`); generates the identity certificate, the env files, `docker-compose.yml`, nginx config and `app-id.json`; runs MSSQL migrations. The default nginx config offers the hybrid post-quantum TLS group `X25519MLKEM768` next to X25519 (`NginxConfigBuilder.cs:136-143`). The Lite nginx template defaults to `TLSv1.2` only.

### 7.3 Configuration and databases

- All settings are in one `GlobalSettings` class (967 lines, `server/src/Core/Settings/GlobalSettings.cs`), bound from `globalSettings__*` environment variables: `selfHosted`, `baseServiceUri.*`, `installation.*`, `sqlServer|postgreSql|mySql|sqlite.connectionString`, `databaseProvider`, `mail.smtp.*`, `attachment`/`send` directories, `identityServer.*`, `dataProtection.directory`, `pushRelayBaseUri`, `internalIdentityKey`, `disableUserRegistration`, `enableNewDeviceVerification`, `hibpApiKey`, `yubico.*`, `duo.aKey`, `passwordlessAuth.*`, `launchDarkly.flagValues` (local feature-flag overrides), and more.
- **MSSQL**: Dapper + stored procedures (`Infrastructure.Dapper`, `src/Sql`), migrated by `util/Migrator`. The only database of the standard deployment and of the cloud.
- **PostgreSQL / MySQL / MariaDB / SQLite**: EF Core repositories and per-provider migrations. Selection: `AddDatabaseRepositories` (`SharedWeb/Utilities/ServiceCollectionExtensions.cs:94-120`). Every data-access feature is implemented twice.
- Cloud-only stores: Azure Table storage (events, installation devices), Cosmos (grants), Azure Blob, Azure queues/Service Bus, Redis.

### 7.4 Background jobs (Quartz)

| Host | Job | Schedule |
|---|---|---|
| Admin | `DeleteSendsJob` | every 5 min |
| Admin | `DeleteAuthRequestsJob` | every 15 min |
| Admin | `DeleteCiphersJob` (purge trash) | daily 00:00 UTC |
| Admin | `DatabaseExpiredGrantsJob` | Friday 22:00 |
| Admin | `DeleteExpiredTwoFactorRememberTokensJob` | Saturday 04:30 |
| Admin | index rebuild / statistics (MSSQL) | weekend |
| Admin | sponsorship, domain, org-delete, invite-reminder jobs | various |
| Api | `EmergencyAccessNotificationJob`, `EmergencyAccessTimeoutJob` | hourly |
| Api | `ValidateUsersJob` (premium licences) | every 6 h |
| Api | `ValidateOrganizationsJob`, domain validation, subscription sync, SM trash, PAM sweeps | various |

Evidence: `server/src/Admin/Jobs/JobsHostedService.cs`, `server/src/Api/Jobs/JobsHostedService.cs`. Disabling Admin in Lite disables the first group.

### 7.5 Event logging

Server-side events (login, failed login, cipher changes, ...) go straight to `IEventService`; client-side events (autofill, view password) are uploaded to `/events/collect` about every 60 s. Self-host writes to the `Event` table, cloud to Azure. Events are only shown to organizations (`contributing-docs/docs/architecture/deep-dives/event-logs/index.md`). The table has no content, only ids, type, device type, IP and time.

### 7.6 Icons service and who learns what

`GET /icons/{hostname}/icon.png` (`server/src/Icons/Controllers/IconsController.cs`). The hostname is taken in plaintext from the decrypted login URI on the client.

- **Client -> icon server**: the icon server learns the host names in the user's vault, with client IP and timing. With cloud icons (`icons.bitwarden.net`, or Lite with `BW_ICONS_PROXY_TO_CLOUD=true`) that party is Bitwarden. Bitwarden lists this as an explicit zero-knowledge exception (`01-servers-are-zero-knowledge.mdx`, "Icons service").
- **Icon server -> world**: a self-hosted Icons service fetches the site's HTML and favicon itself, so each site (and DNS) sees a request from the home server's IP. If `IconsSettings.GoogleFaviconEnabled` is set it first asks `https://www.google.com/s2/favicons?domain=...` (`IconFetchingService.cs:33-66`), so Google learns the domains.
- It is an unauthenticated server-side fetcher, i.e. an SSRF surface; Bitwarden has a dedicated `server/src/Libraries/SsrfProtection` library, and Vaultwarden has had repeated icon SSRF advisories (9.5).
- In-memory cache only; icons over 50 KB are not cached.

---

## 8. Server-side security controls

| Control | Reality in the code |
|---|---|
| Rate limiting | `AspNetCoreRateLimit` middleware is registered **only when not self-hosted** (`Api/Startup.cs:79-113,287-290`, `Identity/Startup.cs:42-78,194-197`). Cloud rules: Identity 60/min and 5/s per IP, `/connect/token` 10/min; Api 60/min for writes, 200/min for reads, tighter per-endpoint rules (`appsettings.json`). The self-host nginx templates contain no `limit_req`. ✔ verified 2026-12-10 (`Api/Startup.cs:79-113, 287-290`, `Identity/Startup.cs:42-78, 194-197`; rules in `Api/appsettings.json` and `Identity/appsettings.json` `IpRateLimitOptions`; no `limit_req`/`limit_conn` anywhere in `server/util` or `self-host`; no ASP.NET Core `AddRateLimiter` in `server/src`). |
| Brute-force delay | fixed 2 s sleep on failed login (`BaseRequestValidator.cs:504,536`). `FailedLoginCount`/`LastFailedLoginDate` are written but nothing reads them for lockout. ✔ verified 2026-12-10 (line refs updated; the only reader resets the counter on success, `:561-580`). |
| Captcha | removed; the only remaining mentions are old EF migrations and static `captcha-connector.html` nginx locations. |
| IP blocking | no application-level IP block service found. Self-host logs failed logins with the IP for fail2ban-style tooling (`BaseRequestValidator.cs:497-501, 516-533`). |
| Failed-2FA email | sent on each bad 2FA token (`:351`). |
| Security stamp | rotated on password/KDF/key/email change and "deauthorize"; checked only at refresh (3.3). ✔ verified 2026-12-10 (`ProfileService.cs:96-121` is the only server-side check). |
| Token revocation | no revocation endpoint; logout is client-side token disposal. |
| KDF minimums | enforced on set/change (3.1); old accounts are not blocked, but the client upgrades them automatically at the next master-password unlock (✘ corrected 2026-12-10, see 3.1). |
| Server-side hash of the master password hash | ASP.NET Identity V3 format: **PBKDF2-HMAC-SHA512, 100,000 iterations, 128-bit salt, 256-bit subkey**, via NuGet `Bitwarden.Server.Sdk.PasswordHashing` 0.1.0 (`Core.csproj:57`, `KeyManagement/PasswordHashing/UserPasswordHasher.cs`, test `UserPasswordHasherTests.cs`, https://www.nuget.org/packages/Bitwarden.Server.Sdk.PasswordHashing). Older hashes with fewer iterations are re-hashed on login. ✔ verified 2026-12-10: the package README states exactly this V3 format and that host `PasswordHasherOptions` do not change it; 0.1.0 (16 Nov 2026) is the only release, GPL-3.0-only, source `bitwarden/dotnet-extensions`; tests show a V3/100k hash verifying as `Success` and V3/25k as `SuccessRehashNeeded` (`test/Core.Test/KeyManagement/PasswordHashing/UserPasswordHasherTests.cs:24-41`); the rehash happens in `UserService.CheckPasswordAsync` (`UserService.cs:918-931`). |
| Field protection at rest | `User.MasterPassword`, `User.Key` and `Send.Emails` are additionally wrapped with ASP.NET Data Protection and stored with a `P|` prefix (`Infrastructure.Dapper/Repositories/UserRepository.cs:590-614`, `Core/Utilities/DatabaseFieldProtectionHelper.cs`, EF `DataProtectionConverter`). |
| Data-protection keys | Self-host: XML key files in `globalSettings.dataProtection.directory` with **no key encryption** configured (`DataProtectionServiceCollectionExtensions.cs:21-24`); the Lite backup archive contains them in plaintext (`settings.env` comment). Cloud: Azure Blob + certificate. The same keys protect invite/verification tokens, the 2FA remember token, WebAuthn option tokens, attachment download tokens and the `Data` of persisted refresh-token grants (Duende default, 3.3). ✔ verified 2026-12-10: self-host branch is only `PersistKeysToFileSystem`, no `ProtectKeysWith*`; certificate protection exists only in the cloud branch (`SharedWeb/Utilities/DataProtectionServiceCollectionExtensions.cs:19-60`); Lite: `settings.env:85` ("The archive holds the plaintext data-protection keys"), `bitwarden-lite/backup/README.md:24-37`, `backup/backup-db.sh:3, 305-321`. |
| Token signing key | `identity.pfx` on disk, password in env. |
| Enumeration protection | fake prelogin answers (3.1); registration does not reveal duplicates; the client-version check runs after the credential check. `knowndevice` still answers per email + device id. |
| Input validation | `[EncryptedString]` checks that fields look like EncStrings; cipher `Data` max 500,000 chars; name 1,000; notes 10,000 (`CipherRequestModel.cs`). |
| CORS / CSP | CSP set by nginx; includes `wasm-unsafe-eval` and outbound hosts for HIBP, 2fa.directory, SimpleLogin. |

### 8.1 What a full database dump gives an attacker

Without the data-protection keys (database only):

- All metadata from section 2: emails, names, password hints, device names/types/push tokens, IPs in events and auth requests, org structure, cipher types, timestamps, folder and favourite mapping, attachment sizes, JSON field structure.
- **2FA secrets in clear** (TOTP seeds, recovery code, YubiKey ids, Duo keys), personal API keys, security stamps. With these an attacker who later gets the password passes 2FA.
- All ciphertext: cipher data, folder names, wrapped private keys, and the RSA-wrapped copies of user and org keys (`EmergencyAccess.KeyEncrypted`, `OrganizationUser.Key`, `AuthRequest.Key`). Those RSA-2048-OAEP wraps are the "harvest now, decrypt later" targets for a quantum attacker.
- KDF parameters and salt.
- **Not** directly: the `P|`-wrapped server hash and the master-key-wrapped user key.
- **No usable refresh tokens**: the `Grant` table stores only SHA-256 hashes of the handles (Duende default, 3.3), so a dump, with or without the data-protection keys, does not yield tokens that can be replayed. (Added 2026-12-10.)

With the keys directory as well (same host, same backup, i.e. the realistic self-host breach):

- The PBKDF2-SHA512 hash-of-hash and the wrapped user key become available. Both allow **offline guessing of the master password**; the cost per guess is dominated by the user's client KDF (600k PBKDF2-SHA256 or Argon2id). The wrapped user key is the cheaper oracle, so the server-side hash adds little once it leaks.
- Ability to forge data-protected tokens; with `identity.pfx`, to mint access tokens. That gives API access and ciphertext, not plaintext.

Not available in any case: master password, master key, user key, item contents.

---

## 9. Vaultwarden

### 9.1 Architecture

- One Rust binary, about 44,000 lines in `vaultwarden/src` (edition 2024). Rocket 0.5 for HTTP, `rocket_ws` for WebSockets, Diesel 2 for SQLite (default, WAL), MySQL/MariaDB and PostgreSQL with per-backend migrations (`migrations/{sqlite,mysql,postgresql}`), `ring`/`rustls`, `jsonwebtoken` (RS256), `webauthn-rs`, `lettre` (SMTP), `governor` (rate limits), OpenDAL for file or S3 storage, `openidconnect` for SSO (`Cargo.toml`).
- Everything that Bitwarden splits into services is one process and one port: `/api`, `/identity`, `/notifications`, `/icons`, `/events`, `/admin`, plus the bundled (patched) web vault (`src/api/mod.rs`, `src/api/web.rs`).
- **Notifications**: its own implementation of the SignalR wire protocol (JSON handshake, `0x1e` record separator, MessagePack frames, target `ReceiveMessage`) over a plain WebSocket, including the anonymous hub (`src/api/notifications.rs`). Mobile push uses the **same Bitwarden relay** with an installation id/key (`src/api/push.rs`, defaults in `src/config.rs:585-587`).
- **Admin page** `/admin`: protected by `ADMIN_TOKEN` (Argon2 PHC string recommended), own rate limit; users (invite, delete, disable, deauthorize, remove 2FA), organizations, diagnostics, live config editing, DB backup (`src/api/admin.rs`).
- Background jobs are in-process (`job_scheduler_ng`): purge sends, trash, auth requests, incomplete 2FA, emergency access timers, event cleanup.

### 9.2 Data model differences

- About 30 tables (`src/db/schema.rs`). Cipher columns are split (`name`, `notes`, `fields`, `data`, `password_history`) instead of one JSON blob; favourites, folder mapping and archives are separate join tables; attachments are a table.
- No `Grant` table: the refresh token is a random value in `devices.refresh_token`, wrapped in a JWT (`src/auth.rs:1482-1590`).
- Server-side password hash: PBKDF2-HMAC-SHA256, 600,000 iterations by default, per-user salt, upgraded on login (`src/crypto.rs`, `src/config.rs:704`, `src/db/models/user.rs:210-253`). No extra at-rest wrapping.
- Tokens: RS256 with an RSA-2048 key generated on first start; access token 2 h; refresh 30 days (90 on mobile) (`src/auth.rs:45-52`, `:94`).
- **The security stamp is checked on every authenticated request** (`src/auth.rs:717-724`), with narrow "stamp exceptions" for flows such as key rotation. This is stricter than upstream. ✔ verified 2026-12-10 (code, and described the same way in advisory GHSA-6j4w-g4jh-xjfx).
- Rate limits are built in and on by default: login 10-burst per 60 s per IP, unauthenticated 50 per 60 s, admin 3 per 300 s; in-memory, reset on restart (`src/ratelimit.rs`, `src/config.rs:853-865`).

### 9.3 Implemented vs omitted

Implemented (README, routes): personal vault, Send (incl. email OTP), attachments, icons, personal API key, organizations with collections, groups, policies, event logs, account recovery, directory-connector import, 2FA (authenticator, email, WebAuthn, YubiKey, Duo), emergency access, login with device, passkey login (`src/api/core/webauthn_login.rs`), SSO via OIDC (`src/sso.rs`), archive, v2 account keys (`user_signature_key_pairs`, `signed_public_key`, `security_state`, `v2_upgrade_token`), trusted-device key columns.

Omitted or stubbed (`src/db/models/organization.rs:420-431,832-864`, `src/api/notifications.rs:697-729`): SCIM, Secrets Manager, Key Connector, providers, PAM, risk insights, organization domains, billing and licences (every user gets all premium features), Web Push, some notification types, the notification centre and security tasks.

### 9.4 How it stays compatible

- Mirrors upstream paths and JSON shapes by hand; `/api/config` reports a recent upstream version string because clients gate behaviour on it (`src/api/core/mod.rs:203-256`: "the clients use this version to handle backwards compatibility concerns").
- Keeps an allow-list of client feature flags the operator may enable (`SUPPORTED_FEATURE_FLAGS`, `src/config.rs:1569+`).
- Ships its own patched web vault build (`bw_web_builds`).
- Migration history shows the treadmill: between 2026-09 and 2026-12 alone there are migrations for key ids, crypto v2, v2 upgrade token, passkey credentials, organization key id (`migrations/sqlite`).

Known limitations: always behind upstream; client updates can break it; no official support; mobile push still depends on Bitwarden's relay; rate limits and WebSocket state are per process, so no horizontal scaling; enterprise features absent.

### 9.5 Security posture

- **Audits** (https://github.com/dani-garcia/vaultwarden/wiki/Audits): BSI "CAOS 3.0" code analysis by MGM Security Partners on v1.30.3 (2024), which led to CVE-2024-39924 (emergency access), CVE-2024-39925 (no org key rotation on offboarding) and CVE-2024-39926, fixed in 1.32.0 (https://heise.de/-9982432); ERNW penetration test in October 2024 with three findings including an authentication bypass, fixed in 1.32.5 (https://insinuator.net/2024/11/vulnerability-disclosure-authentication-bypass-in-vaultwarden-versions-1-32-5/). No audit of the whole code base has been published.
- **Advisories** (https://github.com/dani-garcia/vaultwarden/security/advisories; read through the GitHub security-advisories API on 2026-12-10: 37 published entries, 2024-12-20 to 2026-10-28; versions below are the advisories' own "patched versions"):
  - 2024-12 / 2025-01: group update/delete by UUID (CVE-2024-56335, High, **fixed in 1.32.7**); privilege escalation through variable confusion in the org-headers guard (CVE-2025-24365); admin-panel RCE (CVE-2025-24364); admin-panel CSRF (no CVE). The last three fixed in 1.33.0. ✘ corrected 2026-12-10: the earlier text put all four at 1.33.0.
  - 2026-02 to 2026-05 (15 entries): cipher enumeration ignoring collection permissions (CVE-2026-26012, 1.35.3); 2FA bypass on protected actions (CVE-2026-27801, 1.35.0); manager collection operations without `manage` and bulk-permission escalation (CVE-2026-27803, CVE-2026-27802), partial update of another user's cipher (CVE-2026-27898) and brute-force protection bypass through the unthrottled `/api/two-factor/send-email-login` endpoint (CVE-2026-43914, High), all 1.35.4; WebAuthn assertion processed before signature verification (CVE-2026-31835), refresh tokens not invalidated on stamp rotation (CVE-2026-43911), cross-org group binding (CVE-2026-43912), unconfirmed owner can purge the organization vault (CVE-2026-43913), manager access to collection details (CVE-2026-33420), all 1.35.5; SSO CSRF (CVE-2026-47158), SSO email auto-link account takeover (CVE-2026-47164), SSO discovery organization enumeration (CVE-2026-47159), icon SSRF via decimal/hex/octal IPs (CVE-2026-47160), all 1.36.0.
  - 2026-10 (18 entries: 11 published 10-03, fixed in 1.37.0; 7 published 10-28, fixed in 1.37.4): mostly revoked/unconfirmed members keeping access, cross-organization access, org-import IDOR and ownership confusion, Send access-count races and missing limits on the new Send access endpoints, icon SSRF bypasses (one with CVE-2026-116678), anonymous WebSocket flooding, attachment-size panic, 2FA remember token surviving 2FA removal. Only one of the 18 carries a CVE id.
  - ✔ verified 2026-12-10: CVE ids and fixed versions above are taken from the advisory records themselves, no longer from secondary trackers.
- Pattern: **about half** (19 of 37 by title; ✔ recounted 2026-12-10) of the advisories are organization/collection/group authorization bugs. The rest cluster in SSO, the admin panel, the icon fetcher (SSRF), rate limiting/2FA and Send limits. None breaks the end-to-end encryption itself.
- The project now ships a `THREAT_MODEL.md` (actors, in/out of scope, severity rubric) and a strict `SECURITY.md`. One maintainer is a Bitwarden employee contributing privately (README disclaimer).

### 9.6 Lessons for a from-scratch Rust server

1. A single binary with SQLite is enough for family scale; the client contract is about 300 routes, the personal-vault core about 35.
2. The risk is in authorization, not in crypto. Leaving out organizations, SSO, a web admin panel and a server-side icon fetcher removes the areas where nearly all Vaultwarden advisories occurred.
3. Check the security stamp (or a session id) on every request, and rate-limit in-process by default; both are cheap and upstream self-host does neither.
4. Treat every outbound request (icons, webhooks, push) as SSRF surface: resolve, then filter, then connect to the resolved address.
5. Declared sizes, counters and limits must be enforced atomically (attachment size, Send access count).
6. Compatibility with official Bitwarden clients is a permanent chase (version string, feature flags, new key formats). An own-client design avoids it; a compatible design inherits it.
7. Write the threat model first; Vaultwarden added one after two years of advisories.
8. Mobile push through someone else's relay leaks metadata and is a dependency; own apps can use their own channel.

---

## 10. Licensing

| Code | Licence | Evidence |
|---|---|---|
| `server/` except `bitwarden_license/` | **AGPL-3.0** | `server/LICENSE.txt`, `LICENSE_AGPL.txt` |
| `server/bitwarden_license/**` (Sso, Scim, Commercial.Core, Commercial.Infrastructure.EntityFramework, Services/Pam) | **Bitwarden License v1** (source-available): use only for internal development and testing in non-production; no distribution; section 2.3(iii) forbids using the commercial modules "to create a competing product or service" | `server/LICENSE_BITWARDEN.txt:27-42`, `LICENSE_FAQ.md` |
| Default Api build | links Commercial.Core unless built with `/p:DefineConstants="OSS"` | `LICENSE_FAQ.md` |
| `self-host/` | **GPL-3.0** (not AGPL) | `self-host/LICENSE` |
| `vaultwarden/` | **AGPL-3.0-only** | `vaultwarden/LICENSE.txt`, `Cargo.toml:4` |
| `contributing-docs/docs` | **CC BY-NC-ND 4.0**; other files GPL-3.0 | `contributing-docs/LICENSE.txt` |
| Bitwarden clients | GPL-3.0 by default; `clients/bitwarden_license/` under Bitwarden License v1.0. ✔ verified 2026-12-10 | `clients/LICENSE.txt` |
| `sdk-internal` | recipient's choice of GPL-3.0 **or** Bitwarden SDK License v2.0; anything under a `bitwarden_license/` directory is SDK License only. ✔ verified 2026-12-10 (details in `02-crypto.md` §10) | `sdk-internal/LICENSE` |
| NuGet `Bitwarden.Server.Sdk.PasswordHashing` | GPL-3.0-only | nuget.org page |
| Trademarks | no grant; "Bitwarden" may be used only to refer truthfully to their product, never in a product name | `server/TRADEMARK_GUIDELINES.md`, `LICENSE_FAQ.md` |

Runtime dependency worth knowing: the server embeds a Duende IdentityServer commercial licence key issued to Bitwarden (`GlobalSettings.cs`, `IdentityServerSettings.LicenseKey`). A new project cannot reuse that; it needs its own token service.

**Implications for PassReach** (engineering view, not legal advice):

- Copyright covers the code's expression, not the behaviour, protocol, endpoint names or data-model ideas. Reading AGPL code to learn how it works and then writing an independent implementation does not make the new code a derivative work. Copying or closely translating code, SQL, test fixtures or data files (for example the global equivalent-domains list) does.
- Practical discipline: design from behaviour notes like this file, not side by side with the source; no copy-paste and no line-by-line ports; record which files were consulted.
- Do **not** base any PassReach feature on `bitwarden_license/` code. That licence is accepted by "copying or using" the modules and contains the competing-product clause. Vaultwarden draws the same line (its comments mark SCIM, Secrets Manager and risk insights as "Not AGPLv3 Licensed"). For this report I only listed directory names and routing facts from there.
- If PassReach itself is released under AGPL-3.0, reusing AGPL code from `server/` or `vaultwarden/` becomes legally possible with attribution, and the network-use clause (section 13) then applies to anyone who runs a modified PassReach for others. A permissive licence (MIT/Apache) rules such reuse out.
- The architecture docs are CC BY-NC-ND: they can be cited, not adapted or redistributed in modified form.
- Naming: "PassReach" is fine; do not use "Bitwarden" or "Vaultwarden" in names, logos or domains. A statement such as "inspired by Bitwarden" is descriptive use.

---

## 11. New or surprising in 2025-2026

| What | Where | Note |
|---|---|---|
| **PAM (privileged access management)**: credential leasing, access requests/approvals, rotation connectors | `server/src/Pam.Domain` (AGPL), `server/bitwarden_license/src/Services/Pam`, `server/src/Sql/dbo/Pam`, `server/src/Api/Pam`, tables `AccessLease`, `AccessRequest`, `PamRotation*` | Changes the cipher API: a "partial" cipher shape (`PartialData`: name + URIs only) is returned unless a `FullCipherAccess` witness authorizes the item (`CipherResponseModel.cs`, `PartialCipherData.cs`, `ICipherLeaseGate` in `SyncController.cs`). New push types 28, 29 and a new token scope. |
| **Opaque blob-encrypted ciphers** (`format_version`) | `Core/Vault/Entities/Cipher.cs:36-41` | Whole-item encryption by the SDK; the server can no longer see structure. |
| **Account encryption v2**: signature key pairs (Ed25519, **ML-DSA-44**), signed public key, signed "security state" + `SecurityVersion`, `UserKeyId`, `V2UpgradeToken`, COSE EncString type 7 | `Core/KeyManagement/**`, `UserSignatureKeyPair.sql`, `User.cs:60-70,105-125`, `Core/Enums/EncryptionType.cs`; endpoints `accounts/key-management/{rotate-user-account-keys,regenerate-keys,user-key-id,key-rotation-data}` | Flags: `pm-27278-v2-password-registration`, `force-upgrade-v2-encryption`, `enroll-aead-on-key-rotation`. |
| **Post-quantum, as far as it goes** | flags `post-quantum-ssh-keys`, `ml-dsa-passkeys` (`Core/Constants.cs:241-243`); `X25519MLKEM768` in the default nginx TLS groups | No ML-KEM (or any PQ KEM) for wrapping vault or sharing keys anywhere in `server/` or `vaultwarden/` (grep). Asymmetric wrapping is still RSA-2048-OAEP-SHA1 (`EncryptionType.Rsa2048_OaepSha1_B64`). |
| **Master-password salt decoupled from email** | `User.MasterPasswordSalt`, prelogin returns the salt, `MasterPasswordUnlockData` / `MasterPasswordAuthenticationData` | `Key`/`PrivateKey` in the token response are marked deprecated. |
| **Server password hasher moved to a package**, PBKDF2-SHA512 100k | `Core/KeyManagement/PasswordHashing` | section 8 |
| **Send access tokens** (`send_access` grant), email-OTP Sends, Send type `Item` | `Identity/IdentityServer/RequestValidators/SendAccess`, `Send.sql` (`Emails`, `AuthType`, `CipherId`) | |
| **Attachment download through a signed API token** instead of static files | `LocalAttachmentStorageService.cs`, Lite nginx | Closes unauthenticated static access to attachment ciphertext. |
| **2FA remember token as a DB row** with stamp, non-renewing | `TwoFactorRememberToken.sql` | |
| **Archive**, new item types (BankAccount, DriversLicense, Passport), SSH keys | `Cipher.sql` (`Archives`), `CipherType.cs` | |
| **Captcha and IP-block code gone** | grep | section 8 |
| **Web Push** for the browser extension | ADR 0019, `devices/identifier/{id}/web-push-auth`, `/config` `push` | cloud only (VAPID) |
| **SSO cookie vendor / communication bootstrap** | `Api/Platform/SsoCookieVendor`, `/config` `communication` | for deployments behind an authenticating proxy |
| **Architecture direction**: break up `Core` into libraries, minimal APIs, service-oriented architecture with per-service stores | ADR 0031, 0032, 0035 (accepted 2026-09-22), `src/Libraries/LIBRARY.md` | The docs themselves call today's server "one monolithic application over one monolithic database". |
| **Dev tooling**: Aspire `AppHost`, `Seeder`/`SeederApi`, `util/RustSdk` (Rust FFI to `bitwarden-crypto` from sdk-internal) | `server/AppHost`, `server/util/*` | Server code otherwise never does vault crypto. |
| **.NET 10**, "Lite" naming (was "unified"), built-in DB backup loop | `self-host/bitwarden-lite` | |
| **Reverse premium trial**, device `LastActivityDate`/`ClientVersion`, notification centre | `User.cs`, `Device.sql`, `Notification.sql` | |

---

## 12. Docs vs code, and open points

**Where the docs are behind the code** (code followed):

- `deep-dives/authentication/index.md` describes `Key`/`PrivateKey` as the decryption payload and lists an `orgmanager` claim. Code: both fields are deprecated in favour of `UserDecryptionOptions.MasterPasswordUnlock` and `AccountKeys`; there is no manager claim in `ApiResources.cs`; `webauthn` and `send_access` grants are not mentioned.
- `server/apis/optimistic-concurrency.md` prescribes a `version` string field and HTTP 409. The cipher API uses `lastKnownRevisionDate` with one-second tolerance and HTTP 400.
- Push docs link to the archived Xamarin mobile repo and to `IPushNotificationService` implementations that are now `IPushEngine`s.
- Event-log doc is still accurate for self-host.

**Formerly UNVERIFIED, resolved in the verification pass of 2026-12-10:**

- Signing algorithm of access tokens: ✔ RS256 (Duende default of `AddSigningCredential(X509Certificate2)`, no algorithm passed; automatic key management off). Refresh-token grants at rest: ✔ SHA-256-hashed key, data-protected `Data` (Duende defaults, not overridden). See 3.3.
- Client polling interval for `accounts/revision-date`: ✔ browser/desktop about once every 6 h (5-min timer gated on 6 h since last sync), Android on use after 30 min; see 4.2. Mobile behaviour without push: ✔ Android (no timer; on-use check, optional pull-to-refresh); ⚠ iOS still unverified (no iOS repository read).
- Send key derivation: ✔ HMAC-SHA256 with key "bitwarden-send" over a 16-byte secret, then HKDF-Expand "send" to a 64-byte AES-CBC-HMAC key (SDK); see 6.2.
- Whether the Lite image validates the installation id online: ✔ it does not; only the standard `Setup` installer calls the installations endpoint. Lite only refuses an all-zero id at startup; a wrong id/key surfaces when the push relay token request fails. See 1.3.
- Vaultwarden CVE ids and fixed versions for the 2026 advisories: ✔ taken from the advisory records; one ✘ correction (CVE-2024-56335 fixed in 1.32.7, not 1.33.0). See 9.5.
- Licence of the Bitwarden clients and of `sdk-internal`: ✘ corrected: both repositories are cloned and were read; clients GPL-3.0 (+ Bitwarden License v1 for `bitwarden_license/`), sdk-internal GPL-3.0 or SDK License v2 (SDK License only for `bitwarden_license/`). See section 10.

---

## Verification pass (2026-12-10)

Method: code-level checks in the clones listed in section 0 (read only, nothing executed), Duende source and docs, nuget.org, and the GitHub security-advisories API for Vaultwarden. Count: **17 ✔, 3 ✘, 1 ⚠** (the third ✘, on KDF migration, was added from the clients code and the 2026.2.1 release notes).

| Claim | Before | Result | Source | Changes a design lesson/conclusion? |
|---|---|---|---|---|
| Access tokens are signed RS256 | UNVERIFIED | ✔ | `server/src/SharedWeb/Utilities/ServiceCollectionExtensions.cs:503-510`; `Identity/Utilities/ServiceCollectionExtensions.cs:53`; Duende `BuilderExtensions/Crypto.cs` (default `RsaSha256`) | no |
| Refresh-token grants at rest (hashed key, protected data) | UNVERIFIED (§12) | ✔ | https://docs.duendesoftware.com/identityserver/reference/v7/stores/persisted-grant-store/; `Identity/IdentityServer/PersistedGrantStore.cs` | no; adds to 8.1 that a DB dump yields no replayable refresh tokens |
| Security stamp is checked only at refresh, not per request | unmarked, flagged by caller | ✔ | `Identity/IdentityServer/ProfileService.cs:96-121`; JWT setup `SharedWeb/.../ServiceCollectionExtensions.cs:468-490`; client logout on stamp mismatch in `clients/libs/common/src/platform/sync/default-sync.service.ts` | no; 9.6 lesson 3 stands (stolen access tokens live up to 1 h) |
| Client polling cadence of `accounts/revision-date` | UNVERIFIED | ✔ | `clients/apps/browser/src/background/main.background.ts:2285-2297`; `libs/platform/src/background-sync/background-sync.service.ts:7`; `apps/desktop/src/main/messaging.main.ts:13`; `apps/desktop/src/app/app.component.ts:80`; `android/.../VaultSyncManagerImpl.kt:80` | yes (minor): without push, browser/desktop can be ~6 h stale and Android ~30 min, so a self-hosted design needs its own push channel or a shorter poll for multi-device freshness |
| Mobile fallback without push: Android | UNVERIFIED | ✔ | `android/.../VaultSyncManagerImpl.kt:269-281`, `VaultViewModel.kt:209`, `SettingsDiskSourceImpl.kt:23` | no |
| Mobile fallback without push: iOS | UNVERIFIED | ⚠ | no iOS repository cloned or read | no |
| Send key derivation | UNVERIFIED | ✔ | `sdk-internal/crates/bitwarden-send/src/send.rs:502-508, 745-770`; `bitwarden-crypto/src/keys/shareable_key.rs:15-30`; link format in `clients/libs/common/src/platform/services/default-environment.service.ts:450-459` | no |
| Send password: client sends PBKDF2-SHA256(password, Send secret, 100k) | unmarked | ✔ | `send.rs:28, 274, 778` | no |
| Rate limiting only when not self-hosted; no `limit_req` | unmarked, flagged | ✔ | `Api/Startup.cs:79-113, 287-290`; `Identity/Startup.cs:42-78, 194-197`; appsettings; grep of `server/util`, `self-host` | no; 9.6 lesson 3 stands |
| 2 s brute-force delay, no lockout | unmarked | ✔ (line refs updated to `:504, :536`) | `Identity/IdentityServer/RequestValidators/BaseRequestValidator.cs:497-580` | no |
| Data-protection keys unencrypted on self-host, plaintext in Lite backup | unmarked, flagged | ✔ | `SharedWeb/Utilities/DataProtectionServiceCollectionExtensions.cs:19-60`; `self-host/bitwarden-lite/settings.env:85`; `bitwarden-lite/backup/README.md:24-37` | no; reinforces 8.1 |
| Server-side hash: ASP.NET Identity V3, PBKDF2-SHA512, 100k, rehash on login | unmarked, flagged | ✔ | https://www.nuget.org/packages/Bitwarden.Server.Sdk.PasswordHashing (README, 0.1.0, 16 Nov 2026); `UserPasswordHasherTests.cs:24-41`; `UserService.cs:918-931` | no |
| Lite push relay default `push.bitwarden.com`; engine needs URI + installation key | unmarked, flagged | ✔ | `self-host/bitwarden-lite/Dockerfile:44-45`; `PushServiceCollectionExtensions.cs:38-46`; `RelayPushEngine.cs` | no |
| Lite requires an installation id (startup throws on empty) | unmarked, flagged | ✔ | `PushServiceCollectionExtensions.cs:31-36`; `settings.env:16-19` (all-zero placeholder) | no |
| Lite validates the installation id online | UNVERIFIED (§12) | ✔ (it does not) | `bitwarden-lite/entrypoint.sh:24-25`; only `server/util/Setup/Program.cs:383-394` calls the installations endpoint | no |
| Vaultwarden group update/delete advisory fixed in 1.33.0 | stated | ✘ corrected: CVE-2024-56335, fixed in 1.32.7 | GitHub security-advisories API, `dani-garcia/vaultwarden` | no |
| Vaultwarden 2026 CVE ids and fixed versions | UNVERIFIED | ✔ (now from the advisory records; three more 2026 CVEs listed: 43913, 33420, 47159) | GitHub security-advisories API | no |
| Vaultwarden advisory counts (37 total, 18 in 2026-10, 19 org/collection authorization) | stated | ✔ ("four pages" dropped: not checkable via the API and irrelevant) | GitHub security-advisories API | no; 9.6 lesson 2 stands |
| Vaultwarden checks the stamp on every request | stated | ✔ | `vaultwarden/src/auth.rs:717-724`; GHSA-6j4w-g4jh-xjfx | no |
| Licence of clients and sdk-internal "not cloned here" | UNVERIFIED (§12) | ✘ corrected: both cloned; clients GPL-3.0 (+ Bitwarden License v1 in `bitwarden_license/`); sdk-internal GPL-3.0 or SDK License v2 (SDK License only in `bitwarden_license/`) | `clients/LICENSE.txt`; `sdk-internal/LICENSE` | no; consistent with `02-crypto.md` §10 |
| Old low-KDF accounts are only flagged (`NeedsKdfUpdate`, pm-18021) | stated | ✘ corrected: clients auto-upgrade PBKDF2 < 600,000 to 600,000 at the next master-password unlock (release 2026.2.1); the server-side flag is only shown in Admin | `clients/.../minimum-kdf-migration.ts`; `default-encrypted-migrator.ts:60-69`; `server/src/Admin/Models/UserCryptoViewModel.cs:26`; https://bitwarden.com/help/kdf-algorithms/ | no: the prelogin floor is still 5,000, so a malicious server can still downgrade; the lesson to authenticate KDF parameters stands |
