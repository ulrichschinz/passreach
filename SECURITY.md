# Security policy

PassReach is a password manager. We treat every report about its security as
important, and we would rather hear about a suspicion that turns out to be
harmless than miss a real problem.

## Status: alpha

The current state is the alpha **0.2.0-alpha.1**
([CHANGELOG.md](CHANGELOG.md)). This section was checked against the code on
2026-12-22.

- No external audit has taken place.
- The packages merged since 2026-12-14 (the server `passreachd`, the real
  client and sync, the CLI `passreach`, the extension on the real core,
  filling, pairing, key rotation, recovery, passkeys, import and export) were
  merged **without critique rounds and without a security review**. Their
  reviews are pending ([`docs/STATUS.md`](docs/STATUS.md)).
- The specification is a draft (suite 0) and not yet frozen (checkpoint G0 is
  open). Database changes ship with tested migrations (ADR 0699).
- Clients verify the signature of every server response, the account chain
  from the pinned genesis and every signed vault commit, and fail closed. The
  attack-server suite that is meant to test this against a malicious server
  (T-01) does not exist yet, so treat the protection as **unproven**.
- Several protections the design promises are **not active yet** (see
  [Known alpha gaps](#known-alpha-gaps)).

**We do not recommend PassReach for real passwords yet.** Anyone who decides to
use it anyway should follow
[Starting with real passwords](docs/handbook/en/12-live-phase.md) and keep a
second, up-to-date password manager.

## Supported versions

| Version | Supported with security fixes |
|---|---|
| 0.2.0-alpha.1 | no |
| any earlier commit | no |

No version is supported yet. Fixes land on `main`; there are no release
branches and no backports. This table will change with the first release
that is meant for real data (see [ROADMAP.md](ROADMAP.md)).

## Reporting a vulnerability

Please report privately. **Do not open a public issue, pull request or
discussion for a suspected vulnerability.**

- Contact: **TODO(owner): insert the private reporting address (and, once the
  repository is hosted, enable the host's private vulnerability reporting)
  before the repository is published.**
- Encryption: **TODO(owner): publish an age or OpenPGP public key here.**

Please include, as far as you can:

- the affected component (crate, binary, extension) and the commit,
- what an attacker needs (network position, malicious server, malicious web
  page, other extension, local access) and what they gain,
- which security goal of the threat model is affected (Z1–Z12 in
  [`spec/threat-model.md`](spec/threat-model.md)), if you know it,
- steps or a proof of concept to reproduce, using test data only.

## What to expect

- Acknowledgement within 3 working days.
- An initial assessment within 10 working days.
- Coordinated disclosure: we agree on a publication date with you, normally
  no later than 90 days after the report, earlier once a fix is available.
- Credit in the advisory and the changelog unless you prefer otherwise.

There is **no bug bounty**: we cannot pay for reports. We are grateful for
them all the same.

We will not pursue legal action against anyone who researches in good faith,
stays within their own accounts, devices and servers, uses no real user
data, and gives us reasonable time to fix the issue.

## Scope

### In scope

Everything in this repository that is meant to ship, measured against the
security goals of the threat model ([`spec/threat-model.md`](spec/threat-model.md),
German original [`docs/02-bedrohungsmodell.md`](docs/02-bedrohungsmodell.md)):

- the core crates (`crates/pr-crypto`, `pr-format`, `pr-account`,
  `pr-vault`, `pr-store`, `pr-sync`, `pr-client`, `pr-match` and the others),
  their WASM build (`crates/pr-wasm`), the CLI (`crates/pr-cli`), the server
  (`crates/pr-server`, `passreachd`) and the browser extension
  (`apps/extension`);
- the specification (`spec/`): a flaw in the protocol or the cryptographic
  construction is as welcome as a flaw in the code;
- in particular: a malicious or compromised server that reads, changes,
  swaps, rolls back or injects data or keys; a malicious web page or another
  extension that gets credentials filled into the wrong origin or reads the
  vault; tampering with stored or transferred data; the build and supply
  chain (`supply-chain/`, `.github/workflows/`, pinned tools).

### Out of scope

- **The known alpha gaps below**, as long as a report only restates them. A
  report that shows a gap is worse than documented, or that one gap can be
  combined with another into a new attack, is welcome.
- The **non-goals** of the threat model (§4): a fully compromised unlocked
  device, hiding the use of PassReach from one's own server, coercion, a weak
  master password when the attacker also has the Account Secret Key,
  denial of service by the server itself, browser micro-architectural side
  channels beyond what the browser isolates. The accepted residual risks of
  the threat model (§7) are out of scope as such.
- **Test and development tooling that never ships**, used as designed:
  `passreachd --test-control` (opens the mock control endpoints and accepts
  placeholder client signatures) and `--no-rate-limits`; the CLI's `--fake`
  demo backend; extension builds with
  `PR_DEV_HOSTS=1` or on the fake client; `tools/mock-server`,
  `tools/evil-server` and the other tools; `spikes/`; and the test sites in
  `tests/sites`, whose attack pages are malicious on purpose.
- Findings in third-party dependencies that do not affect PassReach (please
  report those upstream), and the availability of a self-hosted server.

## Known alpha gaps

Checked against the code on 2026-12-22. These are known, documented, and to be
fixed before PassReach is recommended for real data:

- **Restore of the server:** devices that know newer commits than the backup
  refuse the restored server (`ServerUntrusted`) and cannot unlock while it is
  reachable. Nothing is taken over and the local copy stays intact, but the
  designed recovery (sending the missing commits again) is not built.
- **Availability behind a proxy:** an unsigned error answer (for example 502 from
  `tailscale serve` while `passreachd` is down) is treated as a wrong server
  identity, and a locked client then does not unlock offline.
- **Availability on new devices:** a device that joined by kit link, pairing or
  recovery cannot unlock offline until its first explicit sync. No data is lost.
- **Account Secret Key at rest:** in the macOS login keychain for the CLI on
  macOS (entry bound to the data-directory path); a file with mode 0600 for the
  CLI elsewhere; unencrypted in `storage.local` in the browser extension on
  every system. Someone with a copy of the disk then only has to guess the
  master password (Argon2id, 256 MiB).
- **Server seed:** wrapped only when `passreachd` runs with `--seed-key` (both
  install scripts do that); otherwise unencrypted in its SQLite file (mode
  0600).
- **No TLS in `passreachd`:** it speaks plain HTTP and refuses to listen on
  anything but a loopback address. TLS comes from `tailscale serve` or another
  front end. Clients refuse `http://` to anything but loopback.
- **Master password:** not NFKC-normalised. JavaScript copies of it in the
  extension cannot be wiped; Argon2id runs in a fresh, discarded WASM instance
  per derivation (ADR 0544, 0696).
- **Settings are kept in memory only:** a shorter lock or clipboard time returns
  to its default after a browser restart or a restart of the extension's
  background.
- **CLI session agent** (`passreach unlock`, unix only): holds the unlocked keys
  in memory for up to 15 idle minutes; programs running as the same user can
  ask it.
- **Conflicts** between devices are kept but cannot be shown or resolved.
- A revoked device that was rotated out reports "wrong password" instead of
  saying that it was revoked.
- A server backup holds at most 64 MiB, attachments included.
- **Not tested yet:** the attack-server tests (T-01), the soak test (T-02), and
  fuzzing of the import parsers. The full `just ci`, with coverage and short
  fuzzing of `pr-crypto`, `pr-format`, `pr-vault` and `pr-account`, passed on
  x86_64 Linux and macOS on 2026-12-15.

Decisions on the PIN unlock policy of the extension (goal Z8) are pending
with the maintainer and are recorded in `docs/STATUS.md`, SCR-06 and
ADR 0310.
