# Security policy

PassReach is a password manager. We treat every report about its security as
important, and we would rather hear about a suspicion that turns out to be
harmless than miss a real problem.

## Status

The project is **pre-alpha**. No release exists, the formats carry the draft
suite 0, and no external audit has taken place. Do not store real secrets in
it yet.

## Reporting a vulnerability

Please report privately. **Do not open a public issue, pull request or
discussion for a suspected vulnerability.**

- Contact: **TODO(owner): insert the private reporting address (and, once the
  repository is hosted, enable the host's private vulnerability reporting)
  before the repository is published.**
- Encryption: **TODO(owner): publish an age or OpenPGP public key here.**

Please include, as far as you can:

- the affected component (crate, binary, extension) and commit,
- what an attacker needs (network position, malicious server, malicious web
  page, local access) and what they gain,
- steps or a proof of concept to reproduce.

## What to expect

- Acknowledgement within 3 working days.
- An initial assessment within 10 working days.
- Coordinated disclosure: we agree on a publication date with you, normally
  no later than 90 days after the report, earlier once a fix is available.
- Credit in the advisory and the changelog unless you prefer otherwise.

We will not pursue legal action against anyone who researches in good faith,
stays within their own accounts and servers, and gives us reasonable time to
fix the issue.

## Scope

In scope is everything in this repository, in particular the security goals
of the threat model (`docs/02-bedrohungsmodell.md`, later
`spec/threat-model.md`): a malicious or compromised server, a malicious web
page attacking the extension, and tampering with stored or transferred data.

Out of scope: attacks that need a fully compromised, unlocked client device;
findings in third-party dependencies that do not affect PassReach (please
report those upstream); the availability of a self-hosted server.
