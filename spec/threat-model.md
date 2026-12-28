# PassReach threat model

Status: **frozen** at checkpoint G0 on 2026-12-28 (F-02). English version of `docs/02-bedrohungsmodell.md`, updated to the
binding protocol decisions of `docs/08-protokoll-praezisierung.md` and `spec/protocol.md`.
Where this text differs from `02`, the difference is marked “(updated)” and explained.
Licence: CC-BY-4.0.

This document states **what** PassReach protects against. Every security decision in the
protocol and every security-relevant work package refers to the IDs here (A = attacker,
G = asset, Z = goal, N = non-goal). As an open-source project, it is maintained publicly
and updated with every protocol change.

## 1. Assets

| ID | Asset | Protection need |
|---|---|---|
| G1 | Vault content: passwords, notes, TOTP seeds, passkey private keys, attachments | Confidentiality + integrity, **for decades** (harvest now, decrypt later) |
| G2 | Vault metadata: item types, count, names, domains, times | Confidentiality + integrity |
| G3 | Master password, Account Secret Key, recovery code | Confidentiality |
| G4 | Key material: vault, item, identity and device keys | Confidentiality, authenticity |
| G5 | Availability of the vault (also offline, also when the server fails) | High |
| G6 | Integrity of shipped software (releases, extension updates, APKs) | High |
| G7 | Server configuration, account list, device list | Integrity |

## 2. Attackers

| ID | Attacker | Capabilities | Example |
|---|---|---|---|
| A1 | **Malicious or compromised server** | Full control of database, API responses and timing; can deliver arbitrary data, withhold, reorder, replay old states | Break-in at the home server, stolen disk or backup, malicious operator when hosted by others |
| A2 | **Network attacker recording today, with a quantum computer later** (HNDL) | Records all traffic and backups; can break RSA/ECC in the future | State actor, capture at the ISP or a DERP relay |
| A3 | **Tailscale control plane / overlay operator** | Can add nodes to the tailnet, change ACLs, obtain TLS certificates under `ts.net` | Compromised Tailscale account, Headscale VPS |
| A4 | **Malicious website** | Arbitrary JavaScript/DOM, iframes, popovers, clickjacking, phishing domains, XSS on a subdomain | Tóth clickjacking, Flashpoint iframe |
| A5 | **Malicious app on the Android device** | Impersonates another app/browser, reads the clipboard, overlays the UI (tapjacking), uses accessibility | AutoSpill, overlay phishing |
| A6 | **Other browser extension** | Reads the DOM, injects scripts, impersonates PassReach | SquareX “Polymorphic Extensions” |
| A7 | **Thief of a locked device** | Physical access, memory image, offline attack on local data | Lost phone |
| A8 | **Supply-chain attacker** | Compromises dependencies, CI, store accounts, signing keys | Cyberhaven, Shai-Hulud, Bitwarden CLI 2026.4.0 |
| A9 | **Malicious contributor** (open source) | Submits subtly flawed code | xz-utils pattern |
| A10 | **Family member / co-user with own account** | Legitimate access to shared vaults, tries to get more | Access to items that were not shared |
| A11 | **Automation in the unlocked client** | AI browser agent or script operates the unlocked extension | 1Password advisory, Jan 2026 |

## 3. Security goals

| ID | Goal | Against |
|---|---|---|
| Z1 | The server learns **no** content (G1) and as little metadata (G2) as possible: only account id, device ids, vault ids, record ids, padded sizes, upload times | A1 |
| Z2 | A malicious server **cannot unnoticed change, swap, inject, delete or roll back** content | A1 (ETH BW04–06, BW08–12) |
| Z3 | A malicious server **cannot substitute keys**: no own public keys, no new devices, no memberships | A1, A3 (ETH BW01–03, BW08/09) |
| Z4 | A malicious server **cannot weaken password derivation** (KDF downgrade) and gets **no offline password oracle** usable without the Account Secret Key | A1 (ETH BW07) |
| Z5 | Everything that lives longer than a session is protected **hybrid post-quantum** (classical + PQ, not weaker than either component) | A2 |
| Z6 | Network access to the server (tailnet) **never** replaces authentication; server authenticity is checked independently of TLS (server identity key) | A3 |
| Z7 | Credentials are released **only** to the correct origin: browser frame origin or verified app signature; every fill requires a user action in trusted UI | A4, A5, A6, A11 |
| Z8 | A locked device reveals nothing without password/biometrics/PIN; PIN attempts are limited, hardware-backed where the platform offers it | A7 |
| Z9 | Releases are signed, reproducible and verifiable; no single compromised CI token can publish a release | A8, A9 |
| Z10 | Shared vaults are separated **cryptographically** (one key per shared vault), not only by server ACL | A10 (ETH issue 10) |
| Z11 | The vault stays readable if the server fails or disappears (local replica, export, emergency kit) | G5 |
| Z12 | Crypto agility: algorithms are versioned and replaceable without re-encrypting all data (re-wrap) | Future cryptanalysis |

## 4. Non-goals (deliberately excluded, documented)

| ID | Non-goal | Reason |
|---|---|---|
| N1 | Protection on a fully compromised **unlocked** device (root malware, keylogger) | Not achievable by any software password manager; we only minimise time windows (auto-lock, memory hygiene) |
| N2 | Hiding **that** someone uses PassReach, and access times, from the server | Tailscale hides it from third parties, not from one's own server |
| N3 | Protection against coercion | Out of scope |
| N4 | Protection of a weak master password **if** the attacker also has the Account Secret Key | Then only Argon2id strength counts. (updated) This includes a **stolen locked device**: the ASK must be stored on the device without the URK (`protocol.md` §4.5). In the browser extension it lies in `storage.local`, readable from the disk of a stolen device (F-03g found no platform protection; SCR-06, SCR-08); the thief then attacks the master password offline against the copied envelope with Argon2id cost only |
| N5 | Availability against denial of service by the server itself | A malicious server can always refuse; Z11 limits the damage |
| N6 | Micro-architectural side channels in the browser (Spectre) beyond what browser isolation provides, including operand-dependent instruction timing of the CPU (Arm DIT and Intel DOITM are not available to web content; §7 item 19) | Platform limit |

## 5. Trust boundaries

```
┌──────────────── User device (trusted while unlocked) ─────────────────┐
│  Rust core (keys, crypto, vault logic)  ◄── only place with plaintext keys
│      ▲ handles/ids, no raw keys                                        │
│  UI layer (Kotlin/TS)                                                  │
│      ▲ only after user action, only matching origin                    │
│ ─────┼────────── Boundary B1: website / foreign app (A4, A5, A6) ───── │
└──────┼─────────────────────────────────────────────────────────────────┘
       │ TLS 1.3 hybrid (X25519MLKEM768) + inside: end-to-end ciphertext + signatures
 ──────┼────────── Boundary B2: network / tailnet (A2, A3) ──────────────
       ▼
┌──────────── Server (NOT trusted for content, A1) ───────────────────────┐
│ stores: ciphertext, signed logs, public keys, sessions                    │
│ may: authenticate, report conflicts, manage storage                       │
│ may not: anything the client takes over without signature verification   │
└──────────────────────────────────────────────────────────────────────────┘
 ──────────── Boundary B3: build/release chain (A8, A9) ──────────────
```

## 6. Mapping: ETH attacks → PassReach countermeasure

The ETH Zürich analysis of Bitwarden (`docs/01`) lists the attacks below. The last column
names where the countermeasure is specified; the security critique of F-02 checks each row.

| ETH | Attack (Bitwarden) | PassReach countermeasure | Goal | Specified in |
|---|---|---|---|---|
| BW01 | Organisation auto-enrolment with a server key | No escrow without explicit consent bound to a verified key; no server policies that trigger cryptography | Z3 | `03` §7, §9; protocol §5 (only chain-listed keys), §12 |
| BW02 | Key substitution during rotation | Recipient keys only from the locally pinned, signed contact list or the verified own chain. Rotation is one atomic step: `rotation_begin` (which itself revokes every unlisted device) and `identity_rotate` are appended together, so no half-open window exists (ADR 0118). Grants are accepted only if the URK opens the chain-anchored key envelope and the epoch is the latest (ADR 0111, 0113). The identity login that could enrol a helper needs the recovery code, not only the current `IK_sig` that a revoked device still holds (ADR 0118). Devices left off `remaining` lose all signing power (ADR 0113) | Z3 | `03` §8; protocol §4.4, §5.3, §5.6, §8, §12 |
| BW03 | Key Connector redirection | Does not exist; no server-side key storage | Z3 | — |
| BW04 | Unauthenticated metadata | All metadata inside the AEAD object; the server sees only ids, epoch, kind and padded size | Z1, Z2 | `03` §5; protocol §6.1, §3.7 |
| BW05 | Field swapping | One AEAD object per item; the AAD binds suite, vault id, item id, revision, kind, epoch; key and body seals have distinct AAD types (updated: ADR 0103); record hash in the signed commit | Z2 | `03` §5; protocol §6.1, §6.2 |
| BW06 | Icon leak through field swapping | Normative: no network request is ever made from a decrypted field and no icon is fetched from third parties; sigils are computed locally | Z1 | `03` §5, `04` §6; protocol §2.7 |
| BW07 | KDF downgrade | KDF parameters in the authenticated password envelope + fixed client lower bound + envelope hash anchored in the signed account chain; the ASK makes the oracle worthless without a device. (updated: `08` §3.1 replaces `02`'s “highest seen value” with the chain anchor; ADR 0112) | Z4 | `03` §3; protocol §4.1, §4.2 |
| BW08/09 | Organisation injection / overwrite | Memberships only with the signature of the inviting member over their pinned identity key; vault keys sender-authenticated (signed `VaultKeyGrant`; `seal_to` info bound to signed fields, ADR 0111) | Z3, Z10 | `03` §8; protocol §12 |
| BW10 | Server reports old version → feature off | No server-controlled crypto flags: `version`, `min_client` and `capabilities` never change cryptographic behaviour; the security level is only the signed `security_state` in the account chain | Z2 | `03` §10; protocol §2.7, §5.2 |
| BW11/12 | CBC downgrade, type-0 forgery | Exactly one suite per version; no legacy decryptors; suite id in every AAD and signed message | Z2, Z12 | `03` §2; protocol §1.3, §3.2 |
| Issue 10 | Collections only by server ACL | One key per shared vault | Z10 | `03` §8; protocol §6.6, §12 |

Additional protocol-level countermeasures for A1 that `02` §6 does not list separately:
rollback, fork, omission and injection of commits are detected by the signed commit chain
and `state_root` (protocol §6.4); chain and commit hash links exclude signatures so that
signature malleability cannot create alternative histories (ADR 0101); server responses are
signed against a pinned key (protocol §10.2, Z6).

(updated, SCR-03 fix round 2) Countermeasures for A3 and A4 that `02` does not list:
- **Lock-out by a tailnet member (A3, G5):** login (`auth/*`) and restore are rate-limited
  **only** per (device or account, source) pair, never per source, so another member
  behind the same address (subnet router, same host, reverse proxy) cannot lock a device
  out without knowing its `device_id` or the `account_id` (residual risk 16 below);
  failed token authentications fill a separate per-source bucket that refuses only
  requests whose token fails, never a request with a valid token, and a client whose
  token was dropped early authenticates again on such a `429` (`api.md` §1.6,
  protocol §10.3).
- **Save prompt as a password oracle (A4, also a network attacker who controls a plain-`http` page; Z7)**
  (updated, SCR-03 fix round 3, option B): a save or update prompt never opens
  automatically; after a login submission the extension only sets its toolbar badge, the
  same whatever was submitted, whatever the vault holds and whether it is locked (no badge
  only for the values PassReach filled in the same login flow, checked against an
  in-memory fill record, and for "never for this site" origins). Stored passwords are
  compared only when the user opens the popup, and nothing page-observable — and no
  storage write, sync, audit event or counter — depends on the result (rule "no
  stored-password oracle", protocol §13). The reuse warning (the password of another
  site's item submitted here) names that item and has no default action (Z7).

## 7. Residual risks (deliberately accepted, publicly documented)

1. **Young PQ implementations:** no independently audited Rust implementation of
   ML-KEM/ML-DSA (December 2026). Mitigation: hybrid construction, differential tests
   against a second implementation, abstraction for quick replacement.
2. **Classical component possibly weaker than assumed:**
   - The joint ONCD/NSA/CISA statement of 2 December 2026 mentions findings of US “SI
     (super intelligence)” companies but names no algorithm.
   - OpenAI and Anthropic (5 December) place the weakness in the “underlying mathematics”
     and say NIST PQC is not affected.
   - Mozilla and rustls 0.23.48 now rank P-384 above X25519/P-256.
   - Mitigation: P-384 instead of X25519/Ed25519 as the classical leg, PQ leg at level 5.
3. **First contact (TOFU):** when pairing with the server and adding family members, the
   user must compare fingerprints/QR codes. Skipping this leaves first contact open to
   A1/A3.
4. **Browser platform:** an extension cannot protect itself against another extension
   with full permissions (A6) or against a compromised browser.
5. **Android distribution:** from 2027 Google requires developer registration, without
   which installation is harder. An availability risk, not a confidentiality risk.
6. **Metadata towards one's own server:** number of records, padded sizes, times and
   device ids stay visible.
7. **Tailnet PQ protection depends on the control plane:** whether two peers negotiate
   hybrid (ML-KEM-768) is co-controlled by Tailscale; the control plane, Tailnet Lock and
   `ts.net` certificates are classical. Irrelevant for vault confidentiality (end to end),
   relevant for metadata. PQ status is monitored.
8. **New device without a second device:** an emergency-kit login has no local state
   against which a rollback could be detected. The device trusts the server on first sync
   and says so. (updated) Because every rotation changes the ASK (ADR 0113), a current kit
   cannot be rolled back to a chain prefix before the latest `identity_rotate`: the old
   envelopes do not open with the new ASK. Within one ASK generation, a server can still
   withhold newer chain entries and vault commits from such a device. An old kit must be
   destroyed after a rotation; whoever keeps it keeps the old exposure.
9. **Revoked device without rotation (“revoke only”):** a revoked device can no longer
   extend chain or vaults, but it knows the URK, the ASK and the current `IK_sig`. Together
   with a malicious server it can read new data, and with a password it once saw it can log
   in with the kit. “Revoke only” therefore does **not** stop a device that knows the URK;
   the UI says so. Only rotation (default in the revocation assistant) protects future
   data. In that default, `rotation_begin` itself is the revocation (ADR 0118), so the
   revoked device gets no window to enrol a helper; the identity login additionally needs
   the recovery code. With “revoke only”, a revoked device that knows `recovery_auth` (the
   user once entered the recovery code on it) and `IK_sig` can enrol a helper through the
   identity login **even of an honest server**; “revoke only” therefore also offers
   `recovery_revoke` and a new code, and the next rotation leaves out every device added
   after that revocation unless the user confirms it. **(updated, SCR-23, ADR 0836)** While it
   is active, a device can also store a `k_auth` of its own choice: the server cannot check it.
   The emergency kit then opens nothing, and the device could sign in with that value after
   "revoke only" without knowing the password. So a client sets the right value again whenever
   it shows the kit and right after such a removal; if that is cut off, at the next master
   password on any device. Until then the value of the removed device counts. The same window
   opens if the server is restored from a backup that holds such a value: the removal comes
   back with the devices, the value stays until the master password is typed on a device that
   was connected during the restore phase, or until any device shows the kit. An `enroll_token`
   that a device fetched before its removal is good for one helper for up to five minutes.
   (SCR-25 covers these windows.) A device that is still active can break the kit login again
   at any time.
10. **Session token not bound to the TLS channel:** whoever breaks TLS with a valid
    certificate can fetch ciphertext, but neither decrypt nor forge.
11. **(updated) Recovery code and rotation** (ADR 0116, 0118): after a rotation the honest
    server drops the old recovery envelope, so a user who skips creating a new code and then
    forgets the password loses the account (data-loss risk, shown in the UI). Against a
    **malicious server** the old code still works: the server can serve a chain prefix that
    ends before the rotation together with the old envelope, which opens to the old URK.
    The assistant therefore tells the user to destroy the old recovery code and the old
    kit after every rotation.
12. **Formats before the audit:** until the external audit the draft suite 0 applies;
    migration is guaranteed, a second copy of the data is recommended.
13. **(updated) Composite signatures are not strongly unforgeable** (ADR 0302): signature
    bytes are malleable. Mitigated by never hashing or identifying by signatures
    (ADR 0101).
14. **(updated) `seal_to` is unauthenticated and not key-committing** (ADR 0303): mitigated
    by authenticating every grant through the chain or a signature (ADR 0111). A new use of
    `seal_to` must name its authentication.
15. **(updated) Self-written glue code** for the composite signature, the AEAD commitment
    (ADR 0305) and the hybrid KEM use has no published proof for its exact composition and
    needs external review before suite 1.
16. **(updated, SCR-03 fix round 3) Login lock-out by someone who shares the source and
    knows an id (A3, G5):** the per-pair limits of `auth/*` and restore are keyed by the
    `device_id` or `account_id` of the body. Whoever sends from the same source (subnet
    router, same host, reverse proxy) and knows that id can keep the pair over its limit
    and lock that device's login, or with the `account_id` the account's kit and identity
    login and restore, out for up to 15 minutes at a time while they keep sending. Device
    ids are in the account chain, which bootstrap serves to anyone who knows the
    `account_id`. Devices with a valid session token keep working. Mitigation: the
    attacker needs network access to the server from that source and the id.
17. **(updated, SCR-03 fix round 3) Signing budget exhausted (G5):** every response is
    signed, also every `429`, so only a global signing budget bounds the server's signing
    load (`api.md` §1.3). Anyone who can reach the server can exhaust it; while it is, every
    unauthenticated request — also every login — gets `503`, and a device whose session
    token expires cannot log in again until the load stops. A request answered with the
    unsigned `503` or a closed connection creates and advances no pair entry of the
    limiter table; while that table is full of entries that carry a lock-out, it refuses
    new pairs (new logins) with `429` (`api.md` §1.6; SCR-03 round 4). Vault content and
    integrity are unaffected; the local replica stays usable (Z11).
18. **(updated, SCR-03 fix round 3) Snapshot after a long offline time (A1):** a client
    whose last pull that reached the server head of a vault is at least 89 days old
    accepts the head of a snapshot after `SnapshotRequired` on trust if its counter is
    above the client's known head: without the commits in between it cannot check that
    the head descends from its own. A server that has hidden a fork from that client for
    so long can join it to the other branch at that point. This is not first-use trust
    (item 8): the client had a head that the fork contradicts. Within 89 days
    `SnapshotRequired` is treated as an attack (`SnapshotUnexpected`, protocol §6.7); the
    error is re-checked at every sync and clears by itself once the last pull that reached
    the head is at least 89 days old, so an honest server is not distrusted for good. The
    89 days are measured by the client's clock: one that runs behind, or ran ahead at the
    last pull, delays an honest snapshot by the error; one that runs ahead lets a server
    join a fork that much earlier. A client without a recorded last-pull time treats it as
    at least 89 days old (SCR-03 round 4).
19. **(new, SCR-08 / SCR-07 item 7) CPU timing of secret operands:** Arm cores (Armv8.4
    and later) and recent Intel cores guarantee data-independent instruction timing only
    with a mode bit set (Arm DIT, Intel DOITM); other x86 cores give no such guarantee. No
    browser and no WASM engine sets it, web content cannot switch it on, and native
    processes do not set it by default. PassReach's cryptographic code is written and
    reviewed to have no secret-dependent branches or memory accesses (comparisons and
    selections through `subtle`; ML-KEM through libcrux's portable backend, ADR 0301 and
    0542, whose secret independence is a best-effort check, not a proof), and the timing
    tests (ADR 0545) found none above their detection floor on the CPUs they ran on. Tests
    cannot show that no such branch exists, and PassReach cannot rule out operand-dependent
    instruction timing of the CPU below that floor, in the browser in particular. **No such
    effect is confirmed in PassReach's code:** the effect seen in an earlier run on an
    Apple M4 was traced to a bias of the test harness rather than the CPU, and an earlier
    report of about 1 ns on an Apple M5 is unconfirmed (SCR-07 item 7 and ADR 0545,
    amendment 2026-12-14). Exploiting such timing would need an attacker who times the
    victim's own operations on the same core with sub-nanosecond resolution and many
    repetitions on a key the attacker cannot choose; browsers coarsen timers for web content. Accepted for
    v1. Native clients may set DIT around unlock and decryption (C-07 decides).
20. **(new, SCR-22) An active device of the account that turns hostile:** it can damage records
    (named, and repaired from the last readable revision) but reaches no vault key through any
    record: keys come from the URK and the anchored key envelope (`protocol.md` §4.3). By
    rotating the keys itself it can shut the other devices out of the account, by listing only
    itself or by making envelopes and grants nobody can open (`protocol.md` §5.6). The others
    keep, read and export their data and need a new account; the client says so. Old roots it
    leaves out or falsifies are noticed and never handed on. It can also anchor a password
    envelope under a password only it knows, alone or with new keys. Every device with a store
    then still opens with the password known there, names the device that did it, and can
    remove it (`protocol.md` §5.6, ADR 0808). The price: **after an honest change the old
    password opens each device until the new one was typed there once.** A copy of a device
    made before that opens with the old password for good, with what was on it. **In a
    browser the files of the profile open with the old password also afterwards:** the
    browser leaves replaced data in them, the old password envelope and the old sealed copy of
    the device keys among it. A renewal of the keys does not cure that, because the device
    keeps its device keys and these open the present vault keys; it only keeps later changes
    from an earlier copy of the device that renewed (ADR 0830). Against somebody who knows
    the old password and gets the profile, only an encrypted disk helps, or removing that
    browser with new keys and setting it up again in a new profile. The interfaces ask at a
    password change whether somebody else may know the old one, and then renew the keys. Not
    helped are a client without a store after its lock, and a new device or a kit
    login until the password was set again.
21. **(new, SCR-24) Memory that reaches the disk (A7):** `passreach`, `passreach-admin` and
    `passreachd` never leave a core file, and on Linux other programs without root rights
    cannot read their memory (ADR 0825). Not covered are a crash dump of the browser, which can
    hold what the extension has in memory, and swap and hibernation, which write memory to the
    disk. Only an encrypted disk helps, swap included.
