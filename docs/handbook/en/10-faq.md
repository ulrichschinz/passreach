# 10. Frequently asked questions

### Can I use PassReach for my real passwords?

**We do not recommend it yet.** 0.2.0-alpha.1 has had no external audit and
no security review of most of its code, and it has known gaps
([chapter 8](08-security-guide.md#alpha-deviations)). If you decide to do it
anyway, follow [chapter 12](12-live-phase.md): keep your previous password
manager up to date next to it for at least four weeks.

### Is there an installer, an app store listing or a Docker image?

For the server there is an install script that builds a Docker image from
source and sets everything up
([chapter 3](03-server.md#running-as-a-service)). The CLI and the extension
you build from source ([chapter 2](02-installation.md)). Signed releases,
store listings for the extension and a published container image are planned ([roadmap](../../../ROADMAP.md)).

### Why does every CLI command ask for my master password?

Without a session, each command unlocks the vault and forgets the keys when it
ends. Run `passreach unlock` once: the commands of the next 15 minutes then need
no password. `passreach shell` does the same inside one program.

### Does the server need `--no-rate-limits`?

No. Without a session every one-shot CLI command signs in again and hits the
default sign-in limit after about five commands. Run `passreach unlock` first:
read commands then use the CLI session and do not sign in again
([chapter 5](05-cli.md#unlock)).

### Why is the extension locked after I restart the browser?

The keys are kept only in memory. The account and the encrypted vault stay in
the browser, so the master password is enough to unlock, also without the
server.

### Can I reach my server from my phone or from outside my home?

From other computers, yes: the server listens on loopback only, and
`tailscale serve` makes it reachable in your own Tailscale network over HTTPS.
`deploy/docker/install.sh` sets that up
([chapter 3](03-server.md#running-as-a-service)). There is no app for the phone
yet; the Android app is planned. For the phone, keep your previous password
manager ([chapter 12](12-live-phase.md#9-the-first-four-weeks)).

### I lost my master password. Can the server operator reset it?

No. Nobody can reset it, by design. If you created a
[recovery code](08-security-guide.md#the-recovery-code) before, you can set a
new master password with it. Without one, the vault cannot be opened again once
it is locked.

### I lost my emergency kit but still have a working device. What now?

Show it again on the working device: `passreach kit --out kit.txt`, or in the
extension **Settings → Security → Show emergency kit**. If someone may have
found the old kit, run a [key rotation](07-sync-and-devices.md#key-rotation):
the old kit then no longer opens the account.

### Can I sign in with just the Account Secret Key?

No. PassReach needs the full kit link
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

- **One-time codes:** yes, in the CLI and the extension.
- **Passkeys:** yes, on websites through the extension, after you turn it on
  ([Passkeys](06-extension.md#passkeys)). Unlocking PassReach itself with a
  passkey is planned.
- **Attachments:** yes, encrypted on your device, up to 100 MiB with
  `passreach attach` and up to 40 MiB in the extension. A server backup holds
  at most 64 MiB in total, so keep large files elsewhere for now.
- **Sharing:** not yet, see the [roadmap](../../../ROADMAP.md).

### Which browsers are supported?

Chrome/Chromium 121 or newer and Firefox 140 or newer, as declared in the
extension's manifest. Both passed the automated test with the real client. In
Firefox you can load the extension only as a temporary add-on for now.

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
