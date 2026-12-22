# Security policy

PassReach is a password manager. We treat every report about its security as
important, and we would rather hear about a suspicion that turns out to be
harmless than miss a real problem.

## Status: alpha, test data only

The current state is the alpha **0.1.0-alpha.1** of 2026-12-14
([CHANGELOG.md](CHANGELOG.md)).

- No external audit has taken place.
- The packages merged in the alpha sprint (the server `passreachd`, the
  real client and sync, the CLI `passreach`, the extension on the real core,
  basic fill) were merged **without critique rounds and without a security
  review**. Their reviews are pending ([`docs/STATUS.md`](docs/STATUS.md),
  "Alpha sprint").
- The specification is a draft (suite 0) and not yet frozen (checkpoint G0
  is open); formats may change without migration.
- Several protections the design promises are **not active yet** (see
  [Known alpha gaps](#known-alpha-gaps)). In particular the client does not
  yet verify the server's response signatures, so protection against a
  malicious server is **incomplete**: the account chain and the signed vault
  commits are checked, but server authenticity and freshness are not (goals
  Z2 and Z3 are only partly enforced, Z6 not). Do not rely on it.

**Do not store real passwords or use real accounts with it.** Use test data
only.

## Supported versions

| Version | Supported with security fixes |
|---|---|
| 0.1.0-alpha.1 | no |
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
  `passreachd` built with `--features test-control` (opens the mock control
  endpoints and accepts placeholder client signatures) and its option
  `--no-rate-limits`; the CLI's `--fake`
  demo backend; extension builds with
  `PR_DEV_HOSTS=1` or on the fake client; `tools/mock-server`,
  `tools/evil-server` and the other tools; `spikes/`; and the test sites in
  `tests/sites`, whose attack pages are malicious on purpose.
- Findings in third-party dependencies that do not affect PassReach (please
  report those upstream), and the availability of a self-hosted server.

## Known alpha gaps

From [`docs/STATUS.md`](docs/STATUS.md) ("Alpha sprint") and
[`docs/START.md`](docs/START.md) (German). These are known, documented, and
to be fixed before PassReach is fit for real data:

- Since the H round the client checks the `PassReach-Server-Sig` header on
  every response and refuses unsigned or wrongly signed ones (fail closed).
  The extension was only tested in Chromium, not Firefox.
- Vault replicas are only partly persisted: the CLI keeps verified commit
  pages locally, but the extension forgets the account on restart, unsynced
  edits are lost, and unlocking needs the server.
- `passreach unlock` keeps a session agent (unix only), so the server runs
  with its default rate limits; `--no-rate-limits` is for tests only. CLI
  writes still sign in per command.
- In the extension, Argon2id runs in a fresh, discarded WASM instance per
  derivation (ADR 0544, 0696); JavaScript copies of the password cannot be
  wiped. Firefox (dedicated worker) is not yet verified.
- The Account Secret Key is in the macOS keychain on macOS (entry bound to
  the data-directory path); on other systems it is a file with mode 0600.
  The server seed is wrapped only when `passreachd` runs with `--seed-key`.
- Without `--seed-key` the server's identity seed is stored unencrypted in
  its SQLite file (mode 0600).
- Pairing and attachments (blobs) are not persisted by the server.
- No TLS: the alpha server speaks plain HTTP and refuses to listen on
  anything but a loopback address.
- The master password is not NFKC-normalised.
- The extension with the real client was not re-tested in Firefox.
- Not done for the alpha: the full `just ci` on `main`, fuzzing and
  coverage of the sprint code, the attack-server tests (T-01) and the soak
  test (T-02).

Decisions on the PIN unlock policy of the extension (goal Z8) are pending
with the maintainer and are recorded in `docs/STATUS.md`, SCR-06 and
ADR 0310.
