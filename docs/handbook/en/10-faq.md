# 10. Frequently asked questions

### Can I use PassReach for my real passwords?

**No, not yet.** 0.1.0-alpha.1 has had no external audit and no security
review of its alpha sprint code, and several protections are not built yet
([chapter 8](08-security-guide.md#alpha-deviations)). Use test data only.

### Is there an installer, an app store listing or a Docker image?

For the server there is an install script that builds a Docker image from
source and sets everything up
([chapter 3](03-server.md#running-as-a-service)). The CLI and the extension
you build from source ([chapter 2](02-installation.md)). Signed releases,
store listings for the extension and a published container image are planned ([roadmap](../../../ROADMAP.md)).

### Why does every CLI command ask for my master password?

The alpha CLI keeps no session and no local vault: each command unlocks,
fetches the vault from the server and forgets it when it ends. Use
`passreach shell` to unlock once for several commands.

### Does the server need `--no-rate-limits`?

No. Without a session every one-shot CLI command signs in again and hits the
default sign-in limit after about five commands. Run `passreach unlock` first:
read commands then use the CLI session and do not sign in again
([chapter 5](05-cli.md#unlock)).

### Why does the extension forget my account when I restart the browser?

The alpha extension keeps the account and its keys only in the memory of its
background. Keeping an encrypted local copy is planned. Until then, sign in
again with the kit link after each restart.

### Can I reach my server from my phone or from outside my home?

Not in the alpha. The server listens on loopback only and speaks plain HTTP.
The design reaches the server through a private network such as Tailscale
with TLS in front; the Android app is wave B. Both are planned.

### I lost my master password. Can the server operator reset it?

No. Nobody can reset it, by design. Without the master password the vault
cannot be opened.

### I lost my emergency kit but still have a working device. What now?

In the alpha there is no way to show the kit again or to create a new one.
For a test account, create a new account. Showing and replacing the kit (with
a new Account Secret Key through key rotation) is planned.

### Can I sign in with just the Account Secret Key?

Not in the alpha. The real client needs the full kit link
(`passreach:kit?…`), which also carries the server, the account ID and the
genesis hash.

### Can I import my passwords from another password manager?

Yes, from Bitwarden (JSON, unencrypted or password-protected, and CSV),
KeePass (XML export), Chrome/Edge and Firefox (password CSV) and any other
CSV with a column mapping: `passreach import --bitwarden|--keepass|--csv
<file>` (see [CLI](05-cli.md#import)). KDBX, CXF and 1PUX are planned. For a backup of your own vault outside the server, use the
encrypted export: `passreach export --out <file>` and
`passreach import --passreach <file>` (see [CLI](05-cli.md#export)).

### Does PassReach support one-time codes (TOTP), passkeys, attachments or sharing?

Not in the alpha. All are planned; see the [roadmap](../../../ROADMAP.md).
The passkey authenticator itself is built (ES256 and Ed25519, stored in login
items, see [Passkeys](06-extension.md#passkeys)); websites cannot use it yet
because the browser bridge is still missing.
Attachments: yes, in the CLI (`passreach attach`, up to 100 MiB) and in the
extension's item view (up to 40 MiB), encrypted on your device. The others
are not in the alpha; all are planned; see the [roadmap](../../../ROADMAP.md).


### Which browsers are supported?

Chrome/Chromium 121 or newer and Firefox 140 or newer, as declared in the
extension's manifest. The alpha was tested in Chromium; Firefox with the real
client was not re-tested.

### Which version do the programs report?

From 0.2.0-alpha.1 on, `passreach version`, `passreachd` and the extension
report the release version itself (the alpha 0.1.0-alpha.1 still printed
`0.0.0`). The extension shows `0.2.0.1` in Firefox: browsers accept only
dotted numbers, so a pre-release is mapped to a fourth number
([release chain](../../release.md#1-one-version)).

### What is the fake backend (`--fake`)?

A demo client built into the CLI and into the demo build of the extension.
It runs on 200 generated sample items, needs no server and keeps nothing.
The master password is `correct horse battery staple`. It is useful to try
the interface; it has nothing to do with your real account.

### Why post-quantum cryptography?

Someone who records your encrypted traffic or steals a backup today could
decrypt it once quantum computers break today's public-key algorithms.
PassReach combines a classical algorithm with a post-quantum one for
everything that must stay secret for long, so an attacker has to break both.
Details: [`docs/architecture/security-model.md`](../../architecture/security-model.md).

### Where can I read the design?

The English architecture documentation is in
[`docs/architecture/`](../../architecture/). The detailed design documents
`docs/01`–`09` are in German; [`docs/README.md`](../../README.md) lists all
documents.

### How do I report a bug or a security problem?

Bugs: open an issue in the repository. Security problems: follow
[`SECURITY.md`](../../../SECURITY.md); please do not report them in a public
issue.
