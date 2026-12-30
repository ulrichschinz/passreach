# Status

Working log of the implementation of `docs/05-implementierungsplan.md` (Wave A, target: checkpoints G2A and G3).
If your context starts fresh: read "Current state" first; the sections below it are the history.

States: `open` · `building` · `in critique` · `done`. Dates are ISO.

## Current state (2026-12-28): getting ready for real passwords

The release candidate is on `main` since 2026-12-27; every CI job is green. Nothing is released. The last
independent check (2026-12-26) found no blocker and nothing major: fit for a trial with real passwords next to
the old password manager. Long fuzzing (33 targets, one hour each) and the 24-hour soak are clean.
The owner declared G0 on 2026-12-28 and accepted the proposals. What is left: a trial import of one real
Bitwarden export, the installation, a restore trial, and four weeks of daily use next to the old password manager.
Clients and server must be updated together.

- **Client storage and sync:** an acknowledged change is on disk before it is reported, and survives a lost answer, a key rotation elsewhere, a second process and a cut at any point (ADR 0720 to 0722). The device opens its own copy whatever the server does (ADR 0725, 0726). A new login never replaces a stored device (ADR 0727); password proofs are checked after a sync (ADR 0728).
- **Restore phase** (spec §6.9, SCR-18, ADR 0765): server and client are done. After `passreachd restore` an account waits until every active device has stated its heads and the server holds them all. The restored server ends the sessions of the backup, so that every device signs in and states its heads.
- **End of the restore phase** (SCR-20): a person can end it, and a late device brings its changes over (ADR 0776, 0777). A removed device closes only with proof (ADR 0796); a removal comes back with its commits (ADR 0797). A paired device that only the lost entries know brings everything back by itself (ADR 0798), and a removed device says so (ADR 0799).
- **Vault keys** (SCR-22, replaces SCR-19): they come from the URK, earlier roots travel in the key envelope (ADR 0800 to 0804). ADR 0770, 0785, 0790 and 0795 are superseded in the parts their status lines name.
- **A hostile device of the account** (ADR 0805, 0808, 0809): the password known on a device opens it until the new one was entered there once, also after a rotation by another device, and is enough to remove the device that did it. An envelope counts only if its URK opens the key envelope (ADR 0816), so a false key under the right password locks nobody out. An open rotation is resumed only if no device has left since it began, and the reminder of the new kit stays until then (ADR 0817). What remains is in `spec/protocol.md` §5.6: any active device may rotate the keys, and with useless grants or a list of its own it can shut the others out of the account, not out of their data.
- **Locking, settings, "ask again", conflicts:** ADR 0710 to 0714, 0730, 0731. Open: the never-save list and the equivalent domains need a sealed place on disk (an SCR).
- **Account:** SCR-14, SCR-15, SCR-16, ADR 0740 to 0744.
- **Server:** durable answers, backups of any size, limits before sign-in (SCR-13, ADR 0735 to 0739). Deleting old history stays off until the client can load a snapshot.
- **Edge:** SCR-10, SCR-11, SCR-12, SCR-17; import and export (ADR 0745), filling (ADR 0715 to 0719), crash tests (ADR 0750).
- **T-01** (`just attack-test`): 192 tests pass, none is ignored. The reproducers of the reviews are part of it.
- **T-02** (ADR 0761): the ten scenarios pass, T02-1 to T02-7 are fixed, and the random run has no known exceptions any more.
- **SEC-01** (ADR 0760): the five product bugs found by fuzzing are fixed, no exemption is left.

**Final review, step one (`integ/live-7`, 2026-12-24)**

- **Single checks:** the checks the review could remove unnoticed (10 on the server, 12 and 2 undecided in the extension) have a test each, or a proof that a second check covers them (server 16 and 45). The answer verification of `pr-sync` and the rate limits were mutated in the same way (34 and 47 mutants); one survivor in `pr-sync` is redundant. This found one server bug, now fixed: a kept commit with a wrong signature blocked the right one. The gap table in `docs/architecture/security-model.md` was checked against the code.
- **Secrets:** a password change asks whether somebody may know the old password and then renews the keys (ADR 0830); the CLI passes no secret through the buffers of `std` (ADR 0831). **Known limit** (accepted 2026-12-28, see below): replaced envelopes and device keys stay in the files of a browser profile and open the present data with the old password, also after new keys. A cure needs a change of the store or of the protocol.
- **CLI and import:** closed pipes and core files (ADR 0825), CSV with backslashes, KeePass codes and silent losses (ADR 0826), a session that reads the store before every command (ADR 0827). At the join: all output goes through one writer that follows both ADR 0825 and 0831, and a session ends when another process on the device has renewed the keys; before, it went on with the old ones and refused changes.
- **Extension:** every way in asks for the server (ADR 0822), a pause of the server is not "offline" (ADR 0823), more logins are offered (ADR 0824). The first day runs with the real client and `passreachd` on the normal build in both browsers (`just ext-first-day`). Not covered: the browser's own prompt and its refusal. Capture gaps are listed in handbook chapter 6.
- **A flaky test:** the tests of `passreachd` took a port the system had just handed out and closed; another program could take it first, and the daemon ended at once ("no invite printed" after 0.03 s). They now take ports outside that range and keep them (`crates/pr-server/tests/ports`). The extension's specs and `tools/soak` still pick ports the old way.
- **Open:** Importing a KeePass file again that an older version imported gives a second item where the settings of a code differ (ADR 0826).

**Final review, step two (`integ/live-7`, 2026-12-24)**

- **Emergency kit** (SCR-23, ADR 0818): the check value of the kit login names the password envelope it belongs to, and server and client refuse another one. Every kit that is shown sets the kit login anew, and so does every removal without new keys (ADR 0836). If the server has not confirmed it, the kit says so and does not count as handed over. A hostile device that is still active can break the kit login again until it is removed. The spec has 149 structures, 267 valid and 1202 invalid vectors. A device that has forked may set the value as well: client and server check the envelope (test `a_blocked_device_shows_a_kit_that_works`).
- **Restore:** a device without the account's newest keys is told to export (ADR 0819), and a restore upload never ends within a key rotation.
- **Unlock time** (ADR 0828): signatures are checked once per device. About 0.2 s per 1000 changes ever made remain, because the stored history is still read in full; compaction is open. The first unlock after signing in, after new keys, and once for new changes checks their signatures (about 4 ms each in the extension).
- **Popup time**, measured on a quiet machine, before and after the fixes alike: Chromium 116 to 122 ms and Firefox 141 to 144 ms warm (budget 150), 216 to 282 ms after a restart of the background (budget 600).
- **Pairs of lanes:** `restored_server.rs` and `final_loss.rs` check that the note of verified changes hides nothing after a joined branch, a restore, new keys and beside a second process, and that the kit login holds for a password change with new keys right after it. This found one bug, now fixed: the reminder of ADR 0830 was lost after a renewal elsewhere.
- **The local store** (ADR 0832): a process writes pages only if its own history contains the stored head; otherwise the disk wins, and a disk damaged that way repairs itself at the next sync. A device that never got the newest keys says that only the export is left (ADR 0833).
- **Random run:** `crates/pr-server/tests/final_loss.rs` has no known alarm; the seeds that had one (40055, 42006, 42023, 51042, 51061, 61025) pass. If a disk is damaged and the server lacks its head as well, "bring changes over" is offered and then refused; the export works.

- **Checked:** formatting, clippy (native and wasm32), the repository checks, `cargo deny`, `cargo audit` and `cargo vet`; the whole Rust workspace with all features, the attack tests, the doc tests, and the server as it is released; the vectors (native, Node, Chromium, Firefox), the browser store and the wasm builds; the extension's unit and page tests, all extension specs on the demo (normal and with access to the test sites) and on the real client in both browsers, and the first day; 96 fresh seeds of `final_loss.rs` with restored servers, 66 of them with new keys after every password change; five minutes of fuzzing for each target of the changed crates, and the planted bugs. Not run on this tree: the soak test, long fuzzing, coverage, the timing gates of `pr-crypto` (this join does not touch the crate; against `main` it has new labels and limits). The specs that need the demo vault do not run on the real client.
- **Two tests that failed under load only:** `a_lock_during_an_unlock_wins` had a race of its own, now fixed; `growth.spec.ts` and `timing.spec.ts` measure times and pass on a quieter machine (600 changes added 0.11 s to an unlock in Chromium and 0.15 s in Firefox).

**Checks of the release candidate (2026-12-26)**

- **Two restores** (ADR 0838): a line the others have given up sends nothing to a restored server. Before, it could block the account for every device. Open: SCR-26, a way out in the app for accounts that are already stuck; until then restore once more and open the newest device first (handbook, chapter 3). The note of a given-up line goes as soon as a sync has found the device in order. While a restored server waits, a device always states what it really has. So it stays on the list of the others as "not complete yet" as long as the server lacks something of it, also if it is connected, and it says itself that it may be holding something back. Two such devices name each other; the user goes on without one of them, and both are in order afterwards. If two different backups are restored one after the other with new keys in between, only the one after which the keys were renewed leads out (handbook, chapter 3). Known limits: a server set back without a restore phase, or one that denies it, gets the commits of a device the others went on without; after new keys and the final loss of the newest device the way on is export and a new sign-in.
- **Password history** (ADR 0834): rounds 7 and 9 of the 24-hour soak found a full history cut by position, not by time; fixed. The soak model now checks the times of history entries. Open: the 21st newest password still goes without a message.
- **Healing** (ADR 0835): it asks for both vaults before it takes the server's history over, and unsent work keeps the base it was made on. The central rule of ADR 0832 has a test. Known limit: if a user undoes a change of another device that the server has lost, and that device joins later, its change counts as new again, without a conflict entry (ADR 0832).
- **Kit login** (ADR 0836): see "Emergency kit" above. Open: SCR-25, a removal that ends open enroll tokens and carries the new kit login in one step; until then an enroll token fetched before a "revoke only" still adds a device for up to five minutes. Remove devices with new keys. After a restore of a backup made before a "revoke only", the kit login value of the removed device counts until the master password is typed on a device that was connected in the restore phase, or a device shows the kit.
- **Extension** (ADR 0837): what the user typed stays after a fill, only what the user typed or had generated counts for a script's button, and one address asks for one server. The capture checks that could be removed unnoticed have tests. A page that rewrites a password in another way than shortening it, and sends it from a script's button, gets no save offer (handbook, chapter 6).
- **Ninth and tenth live check:** one major and five minor findings, all fixed, then four minor ones in texts, handbook and CI, fixed too. The tenth ran 1728 orders of three devices over one and two restores: every device that alone held an acknowledged change was named, and every case ended with nothing lost. `final_loss` with 64 fresh seeds and 300 dense ones is clean.
- **CI:** the coverage job leaves out the attack tests and `real_lock_steps`; both run in the four test parts, and every coverage limit holds without them.

**Last runs on the release candidate (2026-12-27)**

- **24-hour soak** (`just soak`, commit `3c109c2a`, seed 1798324259): 24 of 24 rounds without a finding or an interruption; 341 547 changes, 106 711 commits, 24 069 kills of a client, 5 288 of the server, 15 174 pushes whose answer was lost. `main` differs from that commit only in the extension's background (below), tests and documents; the soak does not run the extension.
- **After the last independent check**, not reviewed by anyone else: a lock no longer lengthens the pause of the live sync or clears its busy mark, and a login that waits for the save offer reports only once that it has expired. CI found both; both have tests that fail without the fix.
- **Popup time** on the quiet machine, 1982 items, five runs of 20 openings each: the median is 114 to 130 ms in Chromium and 141 to 143 ms in Firefox (budget 150), and 215 to 248 ms and 268 to 274 ms after a restart of the background (budget 600). Single openings took longer than 150 ms: up to 193 ms in Chromium, 168 ms in Firefox.
- **A server test corrected:** `refused_requests_do_not_write_and_are_rate_limited` could count the first state, which `passreachd` stores just after it opens its port, as a write of a refused request.

**Checked on `integ/live-6` (2026-12-24):** all Rust tests and the attack tests, clippy (native and
wasm32), the vectors (native, Node, Chromium, Firefox), the wasm builds, the extension's unit tests and
its browser tests in Chromium and Firefox on the demo and on the real client, `cargo deny` and
the table of fuzz targets. Not run on this tree: the soak test, long fuzzing, the planted bugs, coverage.

**Nightly fuzzing (2026-12-29)**

- `pr-vault/merge` stopped at an item whose `conflicts` is an empty list on the wire. The merge was right: it writes defaults as absent (`spec/protocol.md` §7.1, SCR-08). The check in the target compared bytes; it now compares values and also demands that the result does not depend on how the three bodies spell their defaults, in both directions. The input is kept as `keep-fixed-merge-empty-conflicts`, and the planted bug `merge-empty-list` shows that the check still finds the real fault.
- Two places of the product did not follow the same rule, both fixed with a test. A deletion compared the other side with the base as written, so a side that had only written out or dropped a default counted as changed and the item stayed (`merge_content`). And removing the last attachment stored an empty list instead of none. Neither could lose a value. Open: `Template::instantiate` of `pr-vault`, which only tests use, still writes an empty `uris`.

**Decisions of the owner (2026-12-28)**

- G0 is declared: specification and contracts are frozen ([G0-freeze.md](G0-freeze.md)).
- Accepted: SCR-01, SCR-07 to SCR-09, SCR-13 to SCR-16, SCR-18, SCR-20 to SCR-24, and the ADRs that still read "proposed".
- SCR-25 and SCR-26 are accepted and will be built after the start. Until then devices are removed with new keys, and handbook chapter 3 has the way out of a stuck account.
- An old master password together with a copy of the browser profile still opens the data (ADR 0830): accepted for now; the disks are to be encrypted.
- The password history keeps 20 entries (ADR 0834).
- `unicode-normalization`, `tinyvec`, `rustix` and `linux-raw-sys` stay cargo-vet exemptions, not audited.

**Rehearsal of the first day (2026-12-30, on `a420369c`, invented data only)**

- **Docker, handbook chapter 12:** the image builds, and the commands of sections 4 and 5 and of "If the server is lost" ran with other directories, ports and tag: backup, restore into a trial directory, `accounts reopen`, trial server, login with the edited kit link, all 2001 items there. Not run: `install.sh` beyond `--help`, the Tailscale container, the SSH tunnel.
- **Import:** a synthetic password-protected Bitwarden export of 2000 items, its format checked against Bitwarden's source: nothing lost, each loss in the report, nothing twice on a second import, the same after an export into a fresh account. KeePass XML and the CSV files of Bitwarden, Chrome and Firefox on a small scale. Bitwarden leaves attachments, the trash and items of an organization out of the file without a word, so the report cannot name them; the handbook now says so.
- **Extension:** the normal build in Chromium, Google Chrome 159 and Brave 159, loaded through the browser's debugging interface: account, import, lock, unlock, fill. Found and fixed: with 2000 items opening the vault page took about 30 s of processor time (on a loaded machine; now about 3 s), because every row had an SVG image of its own; now only the rows in sight have one; the import button of the setup said it was not built; a used invitation only said "that did not work". Not run: the browser's own permission prompt, loading the folder by hand.
- **`spec/tools/validate.py`** ran in a throwaway container with `cddl` 0.10.7: 149 structures, 267 valid examples accepted, 1202 invalid ones refused.

**Open besides the above**

- `restore_revision` has no base: a change that a sync brings between looking at the history and pressing "restore" is replaced without a conflict entry. It stays in the item's history. The API is frozen, so this needs an SCR.
- A history split by a copied data directory cannot be repaired in the app; the way out is in handbook chapter 3.
- A device joined with the kit after the backup asks for the password of the time of the backup if that was changed since. If the keys were changed too, it cannot come back; the way out is an export (ADR 0798).
- Without the confirmation window, saving a guessed password for an "ask again" item shows whether the guess was right. It needs an unlocked client.
- A client that keeps its unlocked state offline accepts a password changed elsewhere until its next sync (ADR 0728).
- Attachments newer than a backup do not come back after a restore.
- Not run: `deploy/docker/install.sh` with Tailscale, one real Bitwarden and one real KeePass export.

## Checkpoints

| Checkpoint | State | Date |
|---|---|---|
| G0 | declared by the owner | 2026-12-28 |
| G1 | open | |
| G2A | open | |
| G3 | open | |

## Packages

| Package | State | Critique rounds | Open findings | Date |
|---|---|---|---|---|
| F-00 Tools | done | – | Toolchain reproduced on a second machine on 2026-12-13 (`just setup`, `just ci` green). `PR_EXT_PORT` makes the extension tests runnable in parallel checkouts | 2026-12-13 |
| F-01 Repo and CI | done (merged) | 3 | Round-3 Major (third-party licence globs) fixed by the coordinator and verified with the critic's test. Open: push, first CI run, branch protection, DCO (owner); `vectors`/`soak` placeholders | 2026-12-12 |
| F-02 Spec draft | done (merged) | 4 + 4 | 134 structures, 204 valid / 1029 invalid vectors; SCR-01, SCR-02 and SCR-03 applied (SCR-03 after four critique rounds of its own). Not yet frozen (G0): a second spec job collects SCR-04/05/06 and the C-01/C-02 spec points | 2026-12-12 |
| F-03a ML-KEM primary | done (merged) | 2 | libcrux-ml-kem primary, portable-only on native (NEON gate in `spikes/f03a/ci/`); ml-kem oracle. Open: x86_64/Android builds, KeyGen timing, T1 follow-up before any fallback A (ADR 0301) | 2026-12-12 |
| F-03b Composite signature | done (merged) | 2 | Coverage of the spike glue 82.99 % (C-01 must reach 90 %); C-01 requirements in ADR 0302 | 2026-12-11 |
| F-03c seal_to | done (merged) | 3 | HPKE variant A on an own `hpke::Kem` over libcrux; gates 1 and 3 for that `Kem` are C-01 obligations (ADR 0303) | 2026-12-11 |
| F-03d Argon2id timings | done (merged) | 2 | m = 256 MiB, t = 3, p = 1 (≤ 0.48 s p95 on the slowest target). KDF in a separate discarded WASM instance with stack clearing (security requirement for C-01/E-01); Android gate before Wave B (ADR 0304) | 2026-12-12 |
| F-03e AEAD key commitment | done (merged) | 2 | Minor: WASM harness cannot check `rejected_at` (covered by Rust and Python). Spec change to 08 §2 and AAD fixes pending as SCR before G0 (ADR 0305) | 2026-12-11 |
| F-03f Deterministic CBOR | done (merged) | 2 | Own strict codec (no deps, no_std); 0 disagreements with 1181 spec vectors and 200 000 mutated inputs vs the reference decoder. C-02 must run the 1-hour fuzz (incl. `structured`) and the vectors on wasm32 | 2026-12-12 |
| F-03g Extension key holding | done (merged) | 4 | Critique 3: idle/system-lock event lost when the Chrome worker was stopped (fixed) and a start race in which any extension page obtains the URK (no mitigation found; measured residual risk, ADR 0310 revision 3 withdraws E-01.5 to E-01.7). Critique 4 passed, pre-merge verification passed. Owner questions: PIN policy, and whether the extension PIN is acceptable against Z8 (SCR-06 open point 2) | 2026-12-14 |
| F-03h Field mark → popup | done (merged) | 4 | Critique 3: cross-origin frame filled without naming the host, lock could be outlasted (fixed); critique 4: a double click filled after the lock (fixed: multi-clicks ignored, keyboard needs a fresh press). Coordinator decision after the round cap, confirmed by the pre-merge verifier (harness 0 failures in Chromium). Firefox popup input rules are not drivable by the harness (documented). SCR-04 for the spec job | 2026-12-14 |
| F-03i Passkey PRF unlock | on hold (owner) | 2 | Fix round 2 done (14 of 14 mutants caught; deleted slot shown to linger on disk; setup refuses authenticators that give the same PRF output without user verification). Result of the spike: PRF unlock would need a hardware security key on every platform, could not be offered in Firefox without a sealed slot on disk, and revoking it means deleting the passkey, which for a non-resident credential means resetting the key. Coordinator recommendation: drop PRF unlock from Wave A, keep ADR 0312 and SCR-05 as the record. No further critique round until the owner decides | 2026-12-12 |
| F-04 Client contract + fake | done (merged) | 4 + targeted fix | SCR-03 list applied. Critique 3: fmt gate red, old emergency kit valid after rotation, late pairing rejection (fixed); critique 4: a PIN/passkey proof could create a recovery code (fixed). Pre-merge verifier: a PIN session could still approve a pairing of an attacker device (fixed: master password required for pairing approval, `set_pin`, `register_platform_key`; independent re-check found no remaining path; 8/8 mutants caught). API change: `Devices::revoke`, `confirm_pairing`, `set_pin`, `register_platform_key` take a proof. Spec points: pairing reject call, stricter-than-08 §7.1 pairing proof, emergency-kit log entry | 2026-12-14 |
| F-05 Server contract + mock | done (merged) | 4 | Aligned to SCR-03 (19 items). Critique 2: pairing payload did not check the caller, nine request checks untested; critique 3: author_account_id rule untested (all fixed); critique 4 passed; pre-merge verification passed (277 tests). Merged with crypto-timing excluded as a gate (see C-01) | 2026-12-14 |
| F-06 Vector harness | done (merged) | 1 | `just vectors`: one checker, native and wasm32-wasip1 in Node, Chromium, Firefox, byte-identical reports, negative control on every target; pinned spec inventory (134 structures, 199 valid, 1014 invalid: change `spec_manifest::PINNED` with SCR-03); registration check for every vector file; external harnesses in `tools/vectors/external.json` (C-01 registers `crypto-vectors` there; C-02 moves onto the harness at merge). Suites must be deterministic (no randomness, clock, HashMap). Not yet run in hosted CI | 2026-12-12 |
| D-01 Design tokens + pattern book | done (merged) | 4 | 113 tokens, pattern book with all popup states, 193 Playwright tests per browser, axe clean. After round 4 the coordinator merged with one targeted fix, checked with the critic's probe (201 hostname cases, 0 readable forms that UTS 46 forbids). Written requirements in ADR 0447 for C-08/E-03: UTS 46 round trip in the core, skeleton check against saved hosts and top domains (valid look-alikes such as `gọọgle` are still shown readable), waiting state on guarded buttons, confirmation layout at 200 %. No fold on locking (ADR 0445) | 2026-12-12 |
| D-02 pr-sigil | done (merged) | 1 | 99.3 % coverage; vectors native+WASM (WASM not yet in CI, F-06). Tile-colour bias accepted as specified (ADR 0405) | 2026-12-12 |
| I-01 Languages | done (merged) | 2 | 198 messages de/en (150 + 48 component texts from D-01), one source for Rust and TS (golden file), wording check incl. Du-form, terms, Duden ellipsis. Still to add: 19+ texts listed by F-04 (`crates/pr-client/pending-messages.md` on its branch) | 2026-12-12 |
| T-03 Test sites | done (merged) | 3 + 3 | 81 form + 20 attack pages on `.test` hosts. Expectation format 2 (SCR-03 T-03 decision) merged 2026-12-14 after three critique rounds; `just no-heldback` guards main against held-back pages. ADR 0201: a fill-only username does not require prompt.username (accepted deviation). Open for T-04: `trigger` key, loot-script check, Firefox pass in `check.mjs`; the checker is not a CI gate yet | 2026-12-14 |

| C-01 pr-crypto | done (merged) | 2 | Critique 1: construction sound, ADR 0303 gate 3 passed; fix round 1 (fuzz recipe fails closed, timing decision rule, DIT control, plan-card items, typed labels, residue scan). Critique 2 passed, pre-merge verification passed (19 mutants killed). After the merge `crypto-timing` failed repeatedly on the M4: cause is a harness bias (class selected by a branch inside the timed region), not the CPU; follow-up package `c01-timing-harness` fixes the harness and corrects ADR 0545/0547 and SCR-07. Until it merges, crypto-timing is no merge gate for branches that do not touch pr-crypto | 2026-12-14 |
| C-02 pr-format | done (merged) | 3 | SCR-03 applied (new rules, checks, vectors 134/204/1029). Critique 2: one-hour fuzz criterion not met for the merged code (fixed: 471 M runs, 8 targets, no finding); critique 3 passed; pre-merge verification passed (coverage 96.8 %). Spec points in ADR 0528. Follow-ups: minimise and commit the fuzz corpus; `structured` target throughput | 2026-12-14 |
| T-03b Held-back pages | done (not merged, on purpose) | 2 | 22 form + 5 attack pages on branch `t03b-heldback-pages`; it must never reach main. Round 2 passed. Open minors for T-04: reason for the Mehlwerk e-mail classification, less common hiding methods, a CI path guard against `tests/sites-heldback/` on main | 2026-12-12 |

Later packages are added when their batch starts (plan §10).

## Needs the home server / owner

- **Save prompt (SCR-03), decision:** to keep the save prompt from revealing stored passwords to a page, either (A) it opens automatically on every detected login, including typed logins to sites already saved ("already saved"), or (B) it never opens automatically: toolbar badge only, the popup compares when the user opens it. B is written into the spec as the default (recommended by the critique and the coordinator); A is documented in SCR-03.
- **PIN policy (F-03g), decision:** in Firefox and in the Chrome fallback the PIN slot has no extra secret, so script that gets into an extension page could guess a 6-digit PIN offline in about 1.2-2.3 core-days (8 digits: about 115-230 core-days; "one word", which the spec allows, is weaker than 6 digits). Options: keep 6 digits; require at least 8 digits or a passphrase (proposed); do not offer PIN unlock there.
- **Extension PIN against Z8 (F-03g), decision:** the measured start race lets script in any extension page obtain the URK, and Z8 asks for protection of a locked device's memory image with hardware-limited PIN attempts, which the extension cannot provide. Options: accept the extension PIN as a documented deviation from Z8 (with the PIN policy above), or offer no PIN unlock in the extension (master password only). Recorded in SCR-06 open point 2 and ADR 0310.
- **F-03i, decision 0 (first):** keep passkey PRF unlock in Wave A at all? See the F-03i row; recommendation: drop it (PIN and master password unlock remain). Decisions 1 and 2 below only matter if it stays.
- **F-03i, decision:** PRF unlock with synced passkeys or over hybrid transport is protected only by classical cryptography on the provider's side (deviation from goal Z5). Default until decided: device-bound passkeys only, no hybrid transport. Alternative: allow synced passkeys with a notice.
- **F-03i, decision 2:** PRF unlock stores a sealed slot on disk, and a deleted slot stays readable in the profile files. In Firefox this contradicts the decision that nothing key-related is on disk (ADR 0310). Default until decided: PRF unlock is off in Firefox.
- **F-03i, manual test:** before PRF unlock is enabled, the checklist `spikes/f03i/MANUAL.md` (branch spike/f03i-passkey-prf; about 45 minutes per Mac for both browsers) must be run with real authenticators, after critique round 2 has confirmed it.

## Spec change package SCR-01 (applied)

`docs/scr/SCR-01-spike-and-spec-results.md` is applied to `08`, `02` and the C-03 card. Earlier notes below are kept for history.

## Spec change package (SCR) to prepare before G0 (history)

Collects every change to `08` coming from the spikes: ADR 0302 (signature-free hashes, low-S, context "passreach/v1", label prefix of `server-response`), ADR 0303 (32-byte KEM seed, grant authentication, `info` rules), ADR 0305 (AEAD HKDF info with nonce and AAD digest, AAD struct types).

Cross-document amendments still to apply (from the F-03c critique round 2): ADR 0111 / `spec/protocol.md` §8.2 must require that a rotation grant's epoch is the latest `identity_rotate` in the verified chain and higher than the device's current epoch; ADR 0301 now states the 32-byte hybrid seed (done).

## Spec change packages SCR-02 and SCR-03 (applied, merged 2026-12-12)

- `docs/scr/SCR-02-matching-and-fill-rules.md` (ADRs 0202-0207) is applied to `04`, `07`, `08` and mirrored in `spec/protocol.md` §13.
- `docs/scr/SCR-03-api-edge-cases.md` with ADR 0123: 17 API edge cases plus the findings of four critique rounds (retry rules, signed event-stream errors, blob authorization, rate limits per device and source with a failure bucket and a signing budget, consistent reads, snapshot rules incl. `SnapshotUnexpected`, fresh item id on re-creation, save prompt rule `prompt-no-oracle`). After four rounds the coordinator merged with the round-4 wording fixes, each checked against the requested text. Vectors: 134 structures, 204 valid, 1029 invalid; the bytes of all vectors with genesis commits changed.
- SCR-03 ends with change lists that are now work items: F-05 (19 items), S-xx, F-04, C-03/C-06, C-02, C-12, T-01, E-03, E-06, C-08, T-03/T-03b/T-04 (expectation format version 2; nine cases change).
- Owner decision pending: save prompt option A or B (B is in the spec).

## Spec proposals not yet applied (on spike branches)

SCR-04 field mark and popup (F-03h), SCR-05 passkey PRF unlock (F-03i, on hold), SCR-06 extension key holding (F-03g). Further spec points for a second spec job before G0: from C-01 (KDF memory 256 MiB in §4.1, AAD length cap, CDDL caps of `SealedTo.sealed` and `AeadSealed.ct`, prefix rule, signature length wording, DIT finding for the threat model) and from C-02 (ADR 0528: response byte limits, id-map limit, `rule_id` on every rule vector, one rule per rule vector, cddl tool defects, writer guidance), plus F-04's two protocol questions (pairing reject message; device id on recovery login).

## Batch 1 finished (2026-12-14)

Resumed on a second machine on 2026-12-13. C-01, C-02, F-03g, F-03h, F-04, F-05 and the test-site expectation format 2 went through build, independent critique and fix rounds, an independent pre-merge verification, and were rebased onto main one by one (shared files such as `Cargo.lock` and the supply-chain exemptions merged as unions; eight vet exemptions raised from safe-to-run to safe-to-deploy because F-04 ships tokio's stack in pr-wasm: to review in the supply-chain pass before G3). Running: C-01 follow-up `c01-timing-harness`. Next: second spec job before G0 (SCR-04 to SCR-07, ADR 0528 points, F-04/F-05 protocol questions), then batch 2 per plan §10.

## Alpha sprint (2026-12-14, owner decision)

The owner chose a usable alpha first and tests afterwards. Merged onto main without critique rounds (each marked "critique pending"): F-04/F-05/C-02 follow-ups of SCR-08, C-05 pr-store, C-03 pr-account, C-04 pr-vault (incl. fix-round-1 work), E-00 extension shell, and the six sprint packages: passreachd (real response signatures, SQLite, real client-signature checks, built on the F-05 mock), pr-account completion, sync and RealClient, CLI `passreach`, extension with the real core, basic fill. End-to-end smoke with test data passed (two CLI instances sync; the extension signs in, lists items and fills a T-03 page in Chromium). How to start: `docs/START.md`.
Known alpha gaps and deviations (to fix before real data): vault replicas not persisted (extension forgets the account on restart; unsynced edits lost), one-shot CLI commands log in every time (server needs `--no-rate-limits`), client does not check server response signatures, WASM runs Argon2id in the core instance (deviates from ADR 0544), Account Secret Key as a 0600 file instead of the keychain, server key unencrypted, pairing/blobs not persisted, Firefox not re-tested. Deferred: just ci on main, critique and security critique of every sprint-merged package, G0 phase critique, T-01, soak, fuzz, x86 bring-up (branch fix-test-dit-x86).

## H round 2026-12-14

Merged into `main` (no push), in the order H-6, H-1, H-5, H-4b, H-4a, H-2, H-3, plus integration fixes by the integrator.

- **H-6 format stability**: versioned SQLite migrations (pr-store, passreachd) with fixtures, G0 freeze list and guard (`just g0-freeze`, CI job). Integrator fixed both review majors in part: CI checks out the PR head, merges are diffed with `--cc`, and the frozen list is read from the base (guard over 1ec85c57..HEAD: 33 commits ok; self-test ok; the CI job itself not run on GitHub). Open: the guard script and list are not yet in the frozen list themselves (needs re-recorded G0 hashes); no self-test case for merges or list edits; push events to main check nothing. Minors: pr-store v0-with-app-id no longer refused as corrupt; alpha fixture is not WAL.
- **H-1 local persistence, step 1**: verified commit pages kept in `client.sqlite3` and replayed on unlock, fail closed. Integrator fixed the review major "own pushed commits not stored" (cache was dropped after every write). Open: outbox, offline unlock (E2E: unlock with the server down fails with `Offline`), extension not wired (E2E: browser restart gives `noAccount`, the account is forgotten), unlock breaks after a server restore below the stored head (ServerBehind, review major), cache errors block unlock, keys not per account.
- **H-5 CLI session agent**: `passreach unlock` / `lock`, read commands without a new sign-in, default rate limits on. Integrator fixed "lock fails open". Open (majors): idle timer ignores system sleep; `--fake` and real share one socket (backend mixing). Writes still sign in per command; agent is unix-only.
- **H-4b key storage**: wrapped server seed (`--seed-key`, systemd credential), macOS keychain for the CLI ASK. Integrator fixed "older passreachd on a migrated data dir silently creates a new identity" (one-byte tombstone, older binaries now fail closed; not tested against an actual older binary). Open (majors): credential mode check likely refuses systemd ACL credentials; keychain entry is bound to the data-dir path (moving or restoring the dir loses the ASK, docs do not say so); item (a) extension KDF isolation deferred (ADR 0696, blocks primary extension use).
- **H-4a client trust**: client verifies `PassReach-Server-Sig` on every response; fill refuses foreign/http form targets. E2E: the real Chromium extension build signs in, syncs and fills against passreachd, so the header is readable there. Open: Firefox not run; mock-based smokes (`wasm-real-smoke`, manual integration script against the mock) need a real signer; no confirmation UI for foreign targets.
- **H-2 import**: Bitwarden JSON import (plain and password-protected). Both review blockers fixed before merge: URI match rules kept (unknown -> Never) and field roles come from the source, not the field name. Also fixed: reprompt and favourite carried as flags, cards/identities imported as notes until a typed template mapping exists, partial failure reports k of N, and (found in the E2E) `import` now syncs before exit (imported items were lost). Open: encrypted PassReach export/import not built (ADR 0685 proposed, needs a registered AAD type, i.e. an SCR); serde `Value` trees not zeroized; no real Bitwarden fixture.
- **H-3 server ops**: `passreachd backup-key|backup|restore`, systemd units. Integrator made backup/restore work with a wrapped seed (`--seed-key`), and the handbook now warns that a restore rolls the server back (review major). Open: restore TOCTOU/chmod of an existing dir, stray plaintext copies after a killed backup, AAD purpose `server-backup` unregistered, units never run on a real host.
- **H-5b session fixes** (part 2, `h5b-session-fixes`): idle timer also counts wall-clock time, so system sleep counts and a backwards clock locks (fail closed); separate sockets `agent-fake.sock` / `agent.sock`; wire buffers and the password line zeroized; `PASSREACH_AGENT_IDLE_SECS` capped at 8 h. Builder: `cargo nextest run -p pr-cli --all-features` 21 passed, 1 skipped. Open: strings passed on by the agent are not zeroized; no real sleep test; pre-existing pr-client/pr-cli clippy errors.
- **H-1b extension keeps the account** (part 2, `h1b-ext-keep-account`): `WasmClient.realPersistent` (IdbStore + browser slots); after a browser restart the account comes back locked and unlocks with the master password. Builder: Playwright `real.spec.ts` on ext-chromium against passreachd 3 passed. Open: unlock after restart still needs the server; Chromium only (Firefox not run); ASK in storage.local unprotected (SCR-06 no. 7, ADR 0696 open); one IndexedDB name for all accounts, sign-out clearing not checked.
- **H docs sync** (part 2, `h-docs-sync`): README (en/de), SECURITY, ROADMAP, CHANGELOG [Unreleased], building-and-testing and handbook usage lines match main after the H round; quick start no longer uses `--no-rate-limits`. Open: `passreachd backup|backup-key|restore --help` exits 2 (code); claims not checked by a live E2E run.

Checks run by the integrator on merged `main`: `cargo build --workspace`, `PR_DEV_HOSTS=1 just ext-build-alpha`, `cargo fmt --all --check`, `cargo test -p pr-cli -p pr-server -p pr-import -p pr-sync -p pr-store`, `cargo test --release -p pr-client --features real --test real_smoke` (4/4, after the fixes). E2E (throwaway data, default rate limits): init, agent unlock, Bitwarden import, add/edit, restart of agent and server, backup and restore into a second server, a second CLI instance (copy of the data dir, file slots) lists all 4 items; extension sign-in, sync and T-03 fill pass, browser restart keeps the account FAILS (expected, H-1 not wired). Not run: full `just ci`, `just lint`, coverage, Firefox, Playwright suites.

Part 2 (h5b-session-fixes, h1b-ext-keep-account, h-docs-sync merged in that order): integrator ran `cargo build --workspace` after each merge and `just ext-build` after the extension merge (all exit 0). Not run by the integrator: full `just ci`, lint, tests, Playwright.

## Feature hour 2026-12-14 evening

Owner asked for one hour of features (hardening and tests later). Seven lanes built on their own branches; the integrator merged all seven into `main` (no push), in the order f-offline, f-export, f-gen-totp, f-ext-core, f-pairing, f-save-prompt, f-admin-ops. None was reverted.

Integration fixes: merge conflicts resolved keeping both sides (CLI tests and help text, real_smoke tests, i18n texts, extension background/fill/detect, handbook chapter 06). pr-wasm: the `dev-inproc-kdf` feature (removed by f-ext-core) was still used by f-export's `exportFile`; export in the extension now fails closed with `Unsupported` on wasm32 until the export KDF runs in the isolated instance. Pairing and device revoke checked the master password with in-process Argon2id, which does not compile on wasm32 any more; both now use `derive_password` (platform KDF). Pairing ignores the new boot pages (an online unlock stores them). Duplicate `ago` in pr-cli renamed `seen_ago`. The vault editor keeps the pr-gen Generator (f-gen-totp); f-save-prompt's simple local generator is no longer used there.

What works now (checked by the integrator on merged `main`, throwaway data, all deleted afterwards):

- **Offline and outbox** (f-offline): changes are stored in a persistent outbox before a write call returns; a CLI `add` with the server stopped exits 0 with a note, `status` says "offline, changes will be sent later", and after a server restart the next `sync` reported "1 sent" and the item is on the server. Offline load and unlock from stored, re-verified chain pages. Plain-words sync status in CLI and extension.
- **Export/import** (f-export): `passreach export --out` (PRX1, mode 0600) and `import --passreach` round trip worked (2 items exported, 2 imported); CSV import with `--map` (including a TOTP column) worked; KeePass XML import is built (unit tests only). Extension Settings → Data: import Bitwarden/CSV; export only in native builds (see above).
- **Generator and TOTP** (f-gen-totp): `passreach generate` (password, `--words` passphrase, `--user`), `add --generate`; `passreach totp <item>` and `get` show the code with seconds left; extension generator panel and editor button; OTP fill on code pages.
- **Extension core** (f-ext-core): Argon2id in an isolated, discarded KDF instance; Firefox works with the real client; lock on system screen lock with lock-reason texts.
- **Pairing and devices** (f-pairing): `passreach pair start|join`, `devices`, `devices revoke`. `just pair-e2e` passed on merged main ("OK: both devices see all items", "OK: revoked device lost access").
- **Save prompt** (f-save-prompt): badge-only save/update offer after a login submit (SCR-03 option B), editable username, "never for this site"; editor match modes, trash/restore/delete for good.
- **Server ops** (f-admin-ops): `passreach-admin` (invites, accounts, info, backup) with a data-dir lock; `deploy/install.sh`, systemd credentials, Tailscale serve notes; TLS (rustls, webpki roots) in the native client, http only to loopback.

Integrator checks: `cargo build --workspace` after each merge (exit 0, only the known pr-client dead-field warnings); `cargo check -p pr-wasm --target wasm32-unknown-unknown --features real`; `just ext-build-alpha` (exit 0); CLI smoke against `passreachd` (init, generate x3, add --generate, CSV import with TOTP, totp, get, export, import --passreach, offline add, server restart, sync, status); `just pair-e2e` (pass); Playwright ext-chromium `real.spec.ts` against `passreachd --test-control` with the `PR_DEV_HOSTS=1` real build: 5 passed (sign-in, restart keeps account, kit login on a second device, offline unlock, T-03 fill); chromium `save-capture.spec.ts` + `fill-detect.spec.ts`: 296 passed; fake build (`just ext-build`) ext-chromium `save.spec.ts`, `editing.spec.ts`, `generator.spec.ts`: 6 passed. Afterwards `just ext-build-alpha` was run again, so `apps/extension/dist` and `target/extension-chromium` hold the real (alpha) build.

Second round (same evening, integrator merged into `main`, no push, none reverted; order f2-misc, f2-ext-export, f2-ext-pairing; no merge conflicts):

- **SCR renumbering, last-sync time, conflict count** (f2-misc): the device-rename proposal is now SCR-10 (`docs/scr/SCR-10-device-rename.md`); the last successful sync time is stored (pr-store Meta key `last-sync`) and survives a restart; `sync` counts merge conflicts (`SyncReport.new_conflicts`, `Status.conflicts`) instead of a fixed 0. Still per session, not the number of items with open conflicts.
- **Extension export** (f2-ext-export): `exportFile` in pr-wasm derives the key through the host's isolated KDF instance and seals with the new `pr-import` `seal_derived`; the core never sees the password. Import of PRX1 files in the extension is not routed yet.
- **Extension pairing UI** (f2-ext-pairing): Devices → "Add a device" shows the one-time link (text, no QR), waits for the new device, shows its name and safety number, confirms with the master password; setup has "Join with a pairing code" with the safety-number check. Checked by typecheck, eslint and `just i18n` only; no browser run.

Integrator checks for the second round: `cargo build --workspace` (exit 0) and `just ext-build-alpha` (exit 0) on merged `main`. Not run: tests, lint, Playwright, full `just ci`.

Open (feature-level, hardening deferred by the owner):
- Not run: full `just ci`, `just lint` (known pr-client clippy errors from before), coverage, vectors, crypto tier-2 gates (pr-crypto changed: one AAD type and a .d.mts), fuzz for the new CSV/XML parsers, Firefox suites, the critique rounds of every lane.
- Extension export needs the export KDF in the isolated instance; extension pairing UI (no QR code); device rename needs SCR-10 (device-rename proposal, renumbered from a duplicate SCR-09); revoke with key rotation; conflict count is per session (merge conflicts since the last start, not the number of items with open conflicts); boot pages not refreshed on sync; outbox misses locked records and account-vault writes; password history not restored on import; second import duplicates; generator history; save-capture gaps (masked boxes, frames, some sign-up forms); `tailscale serve` round trip not run; `install.sh` not run as root on a real host.
- Earlier save-prompt finding: `tests/ext/save.spec.ts` "already" step is flaky; axe 200 % test on the vault panel fails (also before).

## Product push 2026-12-14 night (w1)

Owner asked for two more hours of features so the product can be used in full right away (tests and hardening follow). Eight lanes built on their own branches; the integrator merged all eight into `main` (no push), in the order p-passkeys-w1, p-fill-w1, p-server-w1, p-vault-w1, p-types-w1, p-account-w1, p-setup-w1, p-cli-w1. None was reverted.

Integration fixes: conflicts resolved keeping both sides (real_smoke tests from four lanes, CLI tests and help text, handbook chapters 05/06/10, i18n popup/setup texts, extension handlers/Editor/Items/Setup/Settings). Where two lanes built the same thing, one was kept: the vault editor keeps p-vault's Type choice and `vault.templates` (p-types' `templates.list` channel entry stays, unused by the UI); the setup kit step keeps p-setup's print/save (with the "kept" hint); the CLI keeps p-types' `attach` and p-account's `passwd`/`kit`/`recovery-code` (p-cli's duplicates in `extra.rs` are dead code marked `allow(dead_code)`, to be removed). `passreach add` takes both `--type/--field` (p-types) and `--note/--totp/--reprompt` (p-cli). The session agent's two `forward_words` functions clashed; the gate is now `may_forward` (no `--watch`, no `history restore`). `match` passes the new `print_list` argument. Duplicate `Template` import in protocol.ts removed.

What is in `main` now:

- **Autofill matching** (p-fill, C-08/E-05): bundled Public Suffix List, all match modes (domain, host, prefix, exact, regex, never), equivalent domains (related only), `passreach match <url>`; real client answers `classify`/`candidates`. Extension fills in open/closed shadow roots and same-origin frames, asks before a cross-origin frame (host named), carries the item across multi-step logins, default shortcut Alt+Shift+L.
- **Vault UI** (p-vault, E-04/C-13): views incl. Passkeys and Archive, tag chips and folders, empty states, New with all 11 types, tags and reprompt in the editor, bulk select (archive, tag, untag, trash), empty trash, duplicate, open address, previous passwords. Shared search module: all terms, prefixes, one typo from 5 chars, ranking, `#tag type: is:fav is:totp is:passkey`.
- **Attachments and item types** (p-types, C-12): encrypted chunked attachments with resumable upload/ranged download, blobs stored by passreachd (schema 2, quota), `passreach attach`, extension Attach/Download/Remove (40 MiB). Bitwarden cards/identities import as typed items; `passreach add --type T --field L=v`.
- **Passkeys core** (p-passkeys, C-11): ES256 and Ed25519 signing in pr-crypto, authenticator in pr-vault, real client Passkeys list/create/get; `get` lists passkeys. No browser bridge yet (E-09).
- **Account** (p-account, R-01): recovery code create/replace/remove, recover on a new or locked device (CLI and extension "Forgot the master password?"), change master password, emergency kit (CLI `kit`, extension Settings with print/save).
- **Server** (p-server, S-07): live sync over `/v1/events` (extension loop, `passreach sync --watch`, max 5 streams per device); SIGTERM graceful shutdown, request log without identifiers, expired-entry sweep, enroll tokens survive restart, security headers.
- **Setup and Firefox** (p-setup, E-02/E-11): kit print/save in the wizard, strength meter, passphrase suggestion, Strict/Comfort step, language setting, account/device IDs; Firefox sidebar command and lock icon.
- **CLI** (p-cli, L-02): restore, empty-trash, archive, fav, duplicate, tags, history (+restore), health, run --env, conflicts (+resolve), doctor, security-log, settings, config, `--json` on most commands, exit codes, completions and man page (`just cli-docs`), Bitwarden protected export, `pick`, line editor with history and Tab completion in `passreach shell`.

Integrator checks on merged `main`: `cargo build --workspace` (exit 0); `just i18n` ("447 messages in 6 files, identical in de and en; all rules pass"); `just ext-build-alpha` (exit 0); `tsc --noEmit` and `eslint --max-warnings 0 src` clean; `cargo nextest run -p pr-cli -p pr-client -p pr-match -p pr-import -p pr-mock-server -p pr-server -p pr-sync --all-features --locked`: 314 passed, 3 skipped; Playwright unit project: 76 passed; `just recovery-e2e` (real CLI against real passreachd): "OK: recovery code create, recover (new and locked device), replace, remove, passwd, kit".

Open:
- Not run: full `just ci`, `just lint` (known pr-client/pr-cli clippy findings from before), coverage, vectors, crypto tier-2 gates (pr-crypto gained webauthn signing with direct p256/curve25519-dalek deps: crypto-diff, cargo deny/vet needed), ext-chromium/ext-firefox suites on merged main, Firefox Playwright (driver missing on the Mac).
- Known failures from lanes: pr-vault `a_cutoff_ahead_pins_the_chain` (also on main before); axe target-size and 200 % width on the vault panel; ext-firefox save "already" step.
- Gaps: passkey browser bridge (E-09) and EdDSA/exclude list through the client API; 300-pair match vector file; content script does not use pr-match field rules yet; user equivalent-domain groups and remember-site in the real client; cross-origin frame fill needs host permission; backups over 64 MiB fail once attachments are large; blob retention; CLI duplicates in `extra.rs` to remove; p-cli's `recovery-code --json` and its attach syntax were dropped in favour of the kept versions; CLI texts not in the I-01 catalogue; recovery on a revoked locked device; no QR code for invitations or the kit.

## Product push w2, lane cli: end-to-end usability pass (2026-12-14, branch p-cli-w2)

Walked handbook chapters 4 (first account) and 5 (daily use) literally with the real CLI against a fresh passreachd (init, status, add, unlock, ls/get/search/match, add/edit/fav/duplicate/rm/restore/archive, attach add/ls/get, import --csv, kit, login on a second device, health). Fixed on the branch:

- A rate-limited `GET /v1/server` was reported as `ServerIdentityMismatch … server key not yet verified` (scary and wrong); pr-sync now reports `RateLimited` (still fails closed, nothing learned from the response; test `rate_limit_before_the_key_is_known_is_not_a_mismatch`).
- `passreach unlock` session now also runs non-interactive changes (fav/unfav, archive/unarchive, rm to trash, restore, duplicate, edit without secrets, add --generate/--note) and the read forms of devices, security-log, recovery-code status, settings, attach ls. Before, every change asked for the password and five changes a minute hit the sign-in limit (ADR 0697 follow-up).
- `passreach health` failed with `Unsupported: Health::report` on the real client; implemented on the device (same rules as the fake client).
- Clear messages: no input at a prompt, rate limit, unsupported function, `totp` on an item without code, empty never-save list; `kit` asks once when locked; `login`/`recover --kit-file` read the file from `kit --out`; `login` asks for the kit link and explains a bare key; init no longer claims the vault stays unlocked and points to `passreach kit`; help shows `--device-name` and `add --type`, no longer says the real client is missing.
- passreachd prints a `fingerprint` line (base32, as users see it at init); `import`/`export` say "item(s)"; `run --env` uses the session.
- Handbook 03/04/05 (en, de) updated; help block in chapter 5 regenerated from the binary. i18n golden file regenerated (it was stale on main).

Bigger rough edges found (not fixed):
- Real client stubs still `Unsupported`: `history` (Vault::history), `conflicts` (+resolve), `doctor` (Diagnostics::check_server), generator history, import plans. Help, handbook and the w1 STATUS list them as available; `status` shows "Conflicts: none" although the list is not implemented.
- Every CLI process without a session fetches `GET /v1/server` and signs in; about five commands per minute hit the server's rate limit (also `GET /v1/server`). Caching the verified server key in the store and a less strict limit for `/v1/server` would fix most of it.
- `attach add/get`, `import`, `export` do not use the session (their files are relative to the caller). `run --env` now takes its values from the session (command runs in the caller).
- `security-log` shows "(no events)" right after account creation and device joins.
- CLI texts are mostly English literals outside the I-01 catalogue (only the new messages are catalogued); messages switch to German with a German system locale while prompts stay English.
- `import` says "Imported 1 items."; status prints full IDs while the handbook shows shortened ones.
- Extension walk-through (chapter 6) not done in this pass (no browser run); chapter 4 still says an extension-created account cannot be signed in again after a browser restart.

## Product push 2026-12-14 night (w2)

### Merged into main
All eight lane branches, in this order: p-vault-w2, p-types-w2, p-account-w2, p-server-w2, p-cli-w2, p-setup-w2, p-fill-w2, p-passkeys-w2. Conflicts were resolved keeping both sides. Integration fixes:
- Both CLI health implementations existed (vault: `crate::health`, cli: `real/health.rs`); the vault one is kept (it also has the TOTP-offered and no-address sections), the cli copy was removed.
- Generator: both 07 §4.4 buttons are kept: types' **Fill and save** (fills the sign-up form's new-password fields and saves with the typed user name) and fill's **Save for this site and fill** (`gen.save`). Two buttons for nearly the same job is a UX point to settle.
- `tests/unit/menus.spec.ts` adapted to the new `manifest(browser, {manifest, name})` signature (E-12); `tests/unit/app.spec.ts` text-id scan now accepts the capitalised `seclog-<Kind>` ids (the i18n checker already did).

### Works (checked after the merge)
- `cargo build --workspace`, `just i18n` (533 messages, all rules pass), `just fmt-check`, `just ext-build`, `just ext-build-alpha`, extension `tsc --noEmit`.
- Extension tests on the fake build: all 89 unit tests; ext-chromium popup-e03, generator, passkeys, sprint (100 passed with the unit tests, 2 skipped); chromium fill-field and fill-generate (8 passed).
- Real build (PR_DEV_HOSTS=1) against a throwaway `passreachd --test-control`: tests/ext/real.spec.ts passes in Chromium.
- CLI smoke against a throwaway passreachd: init, add --generate, unlock session, edit --generate, history (device + what changed, UTC times), restore --revision, health (new TOTP-offered and no-address sections), log, security-log through the session, doctor (step list, "No problems found"), type --dry-run (German plan text). passreach-admin doctor and accounts list (quota and "for" columns) against the running server.
- Lane features now on main: clipboard clearing after the set time (offscreen document / background page), quick view Open/Edit, sync and add-device commands, fill-and-remember, QR one-time code setup, row buttons; context menu, keyboard field commands and `pr` address-bar keyword (E-05); health report on the real client (C-10/E-10) with offline strength estimate; item history and restore on the real client; generator history, user-name generator, Fill and save (E-07); CLI ssh-add, ssh-key, open, wifi-qr, add --key-file; passkeys on websites (E-09); key rotation on the real client and in CLI/extension (rotate, revoke with rotation, kit confirm); security log on the real client, CLI `log`, extension Settings; connection check on the real client, rewritten `passreach doctor`, new `passreach-admin doctor`; admin invite --for, accounts quota/delete/export; version 0.2.0-alpha.1, release packaging (`ext-package`, `release-native`), install.sh and Homebrew draft; `passreach type` (auto-type); the cli lane's session-agent forwarding and error-message fixes.

### Open (found in this integration; plus each lane's own "not done" list)
- Not run: full `just ci`, workspace `just lint` after the merge, Firefox suites (no local Playwright Firefox), the full ext-chromium suite, coverage.
- tests/ext/passkeys.spec.ts "create and get" fails on the real (PR_DEV_HOSTS) build: the dialog never appears (the lane tested on the fake build only). Passkeys on the real client are therefore unverified in a browser.
- CLI: `passreach log` is not forwarded through the unlock session (asks for the master password), while its alias `security-log` is.
- CLI: `restore --revision 1` says "it is now revision 2" while `history` then shows it as revision 3.
- CLI: without a session, a few commands in a row still hit the server's sign-in rate limit (`rotate status`, `add --key-file` failed with RateLimited in the smoke); the message is clear now.
- `real/health.rs` from the cli lane was dropped in favour of the vault lane's shared report; check the cli lane's "health weak-password rule" test still covers what it meant.
- Handbook chapter 5 help block: the version from the account/server lanes was kept; it should be regenerated from `passreach help` (type, ssh-*, open, wifi-qr, restore lines are described in their own sections).

### Follow-up round p3 (merged into main 2026-12-14, 23:15)
Merged: p3-cli-fixes (f2bdda2d), p3-passkey-real (2622aed1), p3-firefox-real (0ec855e3); no conflicts. After the merge: `cargo build --workspace`, `just i18n` (533 messages, all rules pass) and `just ext-build-alpha` pass. Nothing else was run by the integrator (no `just ci`, no lint, no test suites).
- CLI (fixes three points above): `passreach log` now goes through the unlock session; `restore --revision` syncs and reports the revision read back (or says it gets its number at the next sync); `rotate status`, `add --type T --key-file PATH` (path made absolute; refused with --totp/--generate/--note) and `wifi-qr` are forwarded. Behaviour change: `add --key-file` no longer prompts for missing fields. pr-cli: 71 tests passed (fake backend), clippy clean.
- Passkeys on the real build: the spec failed because `demo.reset` does nothing on the real client (vault stayed at noAccount, so the ceremony returned `use:'browser'`). No product bug; the spec now creates a real account from a `--test-control` invitation. Real build Chromium 2 passed, fake build 2 passed.
- Firefox on the real core: sign-in, second device, restart stays locked (H-1b), unlock and list, fill on a T-03 page and the generator pass (real.spec.ts 5 passed, 1 skipped); new generator test added. No Firefox-specific bug found.
- Still open from p3: real-client one-passkey-per-item replacement (saving a second passkey replaces the first) needs a product decision, and the fake client may need to match; restore revision fix checked only on the fake backend; no live session-agent run of `log`/`rotate status`/`add --key-file`; whether `open` may be forwarded; save prompt on the real core in Firefox not verified (needs trusted input); generator.spec.ts/save.spec.ts depend on demo-only calls and fail on the real build; restart test flaked once in Firefox ("did not open its setup tab"); reruns against the same passreachd hit RateLimited on setup.create; `tsc --noEmit` in a fresh worktree shows existing errors (missing wasm-pkg-fake, two implicit-any in tests/unit/saving.spec.ts); real.spec.ts addition not prettier-checked.

## Test phase (owner decision 2026-12-16)

The project owner tests PassReach in daily use first (guide: `docs/TESTING.md`). Until the test results are in:
- the open owner decisions stay open with their defaults (save prompt B, no extension PIN, PRF unlock not offered, SCR-04 as proposed, one passkey per item on the real client, the popup's two-step list drawing, `motion.guard` as a design token);
- the hardening round (critiques of the sprint packages, T-01, T-02, fuzzing, the open H-list majors) and G0 are postponed, not dropped;
- bugs and test findings are collected first, then fixed together with the hardening.
- Test server (2026-12-16): the owner's Linux machine runs passreachd with `deploy/docker/` (own Tailscale node `passreach.<tailnet>.ts.net`, `tailscale serve`, wrapped seed key, daily backup timer). Checked there: HTTPS round trip through `tailscale serve` with a valid certificate (`GET /v1/server` 200 with `PassReach-Server-Sig`), `passreach-admin doctor` "No problems found", backup through the timer, restart of the stack without the auth key keeps node and server identity. Owner test on 2026-12-22 with the alpha extension in Chrome on a Mac, over the tailnet address: account in use, a login filled on a real site, changes sent to the server. Not yet: a restore from a backup.
- Owner test round 1 passed (2026-12-22): the account survives a browser restart, a new login is offered and saved, an edit reaches the server. The owner then had the test server removed (with its data and keys); development goes on for one round, then it is installed again with `deploy/docker/install.sh`.
- Installer (2026-12-22): `deploy/docker/install.sh` sets up the Docker deployment in one run. Tested on a fresh Debian 13 system (systemd and Docker in a disposable container) with Headscale in place of Tailscale: hidden key prompt, refused and invalid keys, tailnet without HTTPS certificates, sign-in, nightly backup, doctor, first invitation, second run after a stop (keys and node kept, no new invitation); the auth key stays neither on the terminal, on disk nor in the container settings. For Headscale the test copy did without `--advertise-tags`, and the certificate check was bypassed to reach the invitation. Not yet: the installer against the real Tailscale service, and on arm64. `deploy/install.sh` and `deploy/docker/install.sh` refuse to run on a machine that has the other variant.

### Findings of the test phase (all three fixed on 2026-12-22)

Fixed: 1 by `mislabelledLogin` in `detect.ts` (checked on copies of such forms, not again on the live site); 2 by ADR 0700, which also fixed a false "server not trusted" when two syncs ran at the same time; 3 by a hint in the popup and the editor and a button that adds the current page. The original findings:

1. **Login not detected when the password field says `new-password`** (2026-12-22, `all-inkl.com/login`): the login forms carry `autocomplete="new-password"`, `isNewPassword` believes the token and `detect` (`apps/extension/src/fill/detect.ts`) treats the page as a sign-up, so nothing is filled ("no login field"). Tried on a copy: accept such a field when it is the only password field of its form, has a username field before it, the form has sign-in words and no sign-up words, and the field's own name and label do not say "new" or "repeat". That fills the page and changes the fill result on none of the 68 T-03 pages compared (`x-clobbering` could not be compared). `captureLogin` uses the same classification; check it with the fix. The page also shows four login forms (four services); only the first would be filled.
2. **The extension does not send changes after a save** (2026-12-22): they stay "N pending" until `> sync` or a lock, although the CLI syncs after every change and the extension already receives changes live. Not a security measure. Until sent, a change exists only in that browser and in no server backup. Wanted: send after every save, retry when offline, and a visible sync control (the owner looked for a button several times).
3. **A login can be saved without a web address, without a hint** (2026-12-22): such an item never matches a page. The popup then only says that the page does not safely match the item; it should say that the address is missing and offer to add it.

## CI green on x86_64 (2026-12-15)

Full `just ci`, recipe by recipe, on the x86_64 Linux build machine: all 35 recipes pass on main (the last one, design-lint, after 6b8caf41). Fixes merged for this: pr-i18n file lists and golden file (fix-ci-i18n); pr-vault `build_commit` PinAhead off by one, a fork of a pinned chain was possible, ADR 0627 item 4 (fix-ci-vault, security); test-dit on x86, fuzz lock files and cargo-vet, simd-gate exact on x86 and wider on NEON (fix-ci-lint); design tokens, security limits moved to `apps/extension/src/shared/limits.ts`, axe fixes (fix-ci-design); pr-client coverage 88.96 % to 92.86 % with tests only (fix-ci-cov); extension test driver hides the host screen lock, save offer handed over one capture at a time, popup draws 40 recent rows first (fix-ci-ext). `www.mail.test/x-clobbering` is skipped in save-capture (harness limit). Still open: the save-capture gaps listed in `KNOWN`, the critique rounds of the sprint packages, T-01, T-02, G0.

## Orchestration note

All agents (builders, every critique and re-check) run on Opus 5.5 (owner decision of 2026-12-13). A local usage watcher (untracked, `.claude/limit-watch/`) pauses all agents at 90 % of the 5-hour or 7-day limit and resumes them after the reset.

## Prepared outward steps (not executed)

1. Create the GitHub remote and push `main`; watch the first CI run (Linux: Firefox deps, hash-pinned reuse).
2. Branch protection on `main`: require status `CI passed`, linear history, no force push.
3. Fill `TODO(owner)` in `SECURITY.md` and `CODE_OF_CONDUCT.md`; decide how DCO is enforced; add `repository` to `Cargo.toml`.
4. Confirm the licence pointer for the RFC 10073 test vectors (`LicenseRef-IETF-Trust-Legal-Provisions`, ADR 0009).
