
# Trying PassReach on your own machine (test phase)

A step-by-step guide for the test phase that started on 2026-12-16: check out
the repository, build it, run a server, create an account, load the extension
into Chrome, and use it every day while collecting bugs. It is written so that
a person or a coding agent can follow it top to bottom. The long version of
every step is in the [handbook](handbook/en/index.md).

> **Alpha.** The full `just ci` passed on 2026-12-15, but the final review
> of the round of 2026-12-23, the 24-hour soak (T-02) and long fuzzing are still
> open. Keep your current password manager as the primary one and keep its
> exports. Put into PassReach only what you can afford to re-enter.
> Starting with your real passwords is a separate step with its own guide:
> [handbook chapter 12](handbook/en/12-live-phase.md).

## 0. What you need

- macOS (Apple Silicon) or Linux x86_64. Other systems are untested.
- `git`, [`rustup`](https://rustup.rs), [`just`](https://just.systems),
  Node.js 22.12 or later with `npm`, `binaryen` (`wasm-opt`), `age`, `reuse`.
  On macOS: `brew install rustup just binaryen age reuse node`. On Arch:
  `pacman -S rustup just binaryen age reuse nodejs npm`.
- Google Chrome or Chromium 121 or later.
- For use across devices: [Tailscale](https://tailscale.com) on the server
  machine and on every client, with HTTPS certificates enabled for the
  tailnet (admin console → DNS → HTTPS certificates).

## 1. Check out and set up

```sh
git clone https://github.com/ulrichschinz/passreach.git
cd passreach
rustup show            # installs the pinned toolchain from rust-toolchain.toml
just setup             # checks system tools, installs the pinned cargo/npm tools
```

`just setup` says which system tools are missing and installs nothing else
system-wide. Details: [dev-setup.md](dev-setup.md).

## 2. Build

```sh
cargo build --release -p pr-server -p pr-cli -p pr-admin
```

This gives `target/release/passreachd` (server), `target/release/passreach`
(CLI) and `target/release/passreach-admin`. Always use release builds:
Argon2id with 256 MiB is very slow in a debug build.

Optional: put the binaries on the `PATH`, e.g.
`install -m 0755 target/release/passreach* ~/.local/bin/`.

## 3. Run the server

Pick one of the two set-ups.

### 3a. Local only (fastest; this machine only)

```sh
mkdir -p ~/passreach/server
passreachd --data ~/passreach/server --new-invite
```

It listens on `http://127.0.0.1:8787` and prints an invite link
(`passreach:invite?u=...`). One invite creates one account. Leave it running.

### 3b. Home server behind Tailscale (for every device in your tailnet)

The quickest way on a Linux server is the Docker installer, which sets up the
server, its own Tailscale node, both keys and daily backups:

```sh
sudo deploy/docker/install.sh --check   # only checks the machine
sudo deploy/docker/install.sh
```

It is described in [handbook chapter 12](handbook/en/12-live-phase.md#2-install-the-server).
By hand, on the server machine (Linux with systemd):

```sh
openssl rand -out ~/passreach/seed.key 32 && chmod 600 ~/passreach/seed.key
passreachd --data ~/passreach/server --seed-key ~/passreach/seed.key --new-invite
sudo tailscale serve --bg --https=443 http://127.0.0.1:8787
tailscale serve status
```

- The server stays on loopback; Tailscale adds HTTPS and limits access to
  your tailnet. Never use `tailscale funnel` (that would publish it).
- Its address is then `https://<machine>.<tailnet>.ts.net`.
- Keep `seed.key` away from the data directory and back it up separately.
- Running as a service, daily encrypted backups and restore:
  [handbook chapter 3](handbook/en/03-server.md), `deploy/systemd/`,
  `deploy/tailscale/README.md`. Quick check: `passreach-admin --data
  ~/passreach/server doctor --seed-key ~/passreach/seed.key`.
- Restoring an older backup locks out every device that has seen newer changes
  (known gap): see
  [handbook chapter 12](handbook/en/12-live-phase.md#if-the-server-is-lost).
- Make a first backup before you put data in:

  ```sh
  passreachd backup-key --out ~/passreach-backup.key   # once; keep a copy off the machine
  passreachd backup --data ~/passreach/server --key ~/passreach-backup.key --out ~/pr-$(date +%F).prbak
  ```

## 4. Create the account with the CLI

```sh
passreach --data-dir ~/passreach/cli init 'passreach:invite?u=...'
```

- Compare the fingerprint, choose a master password. Use only plain letters,
  digits and ASCII symbols in it (it is not normalised yet).
- Keep the **Emergency Kit** it prints, above all the **kit link**
  (`passreach:kit?...`): it signs in further devices and the extension.
  `passreach --data-dir ~/passreach/cli kit --out kit.txt` prints it again.
- Daily use: `passreach --data-dir ~/passreach/cli unlock` starts a session
  (15 minutes idle), then `ls`, `get NAME --show`, `copy NAME`, `add`,
  `search`, `totp NAME`, `generate`. `passreach help` lists all commands;
  `passreach doctor` checks the connection.
- Import a Bitwarden export (JSON, plain or password-protected):
  `passreach --data-dir ~/passreach/cli import --bitwarden export.json`.
  A second import of the same file adds nothing: items that are already there
  with the same content are skipped and counted.

## 5. Build the extension and add it to Chrome

```sh
just ext-build-alpha                  # server via https://…ts.net (3b)
PR_DEV_HOSTS=1 just ext-build-alpha   # server on http://127.0.0.1 (3a)
```

This builds the real core into the extension "PassReach (alpha)" in
`target/extension-chromium`. `PR_DEV_HOSTS=1` is for a server on
`http://127.0.0.1`; for the Tailscale address build without it.

Add it to Chrome:

1. Open `chrome://extensions`.
2. Switch on **Developer mode** (top right).
3. Click **Load unpacked** and choose the folder
   `<your checkout>/target/extension-chromium`.
4. Pin PassReach in the toolbar (puzzle icon → pin).

After a rebuild, click the reload arrow on the PassReach card in
`chrome://extensions`. The extension keeps its data across reloads; removing
it deletes its local data (the vault stays on the server).

Sign in:

1. The setup page opens after installation. Choose **"I already have an
   account"**.
2. Enter the server address (`https://<machine>.<tailnet>.ts.net` or
   `http://127.0.0.1:8787`), the **kit link** and the master password.
   Chrome asks once for access to that host: allow it.
3. Open the popup with **⌘⇧L** (macOS) or **Ctrl+Shift+L**; Alt+Shift+L
   (macOS: Control+Shift+L) fills the first match.

Firefox: `just ext-build-alpha`, then `about:debugging#/runtime/this-firefox`
→ **Load Temporary Add-on** → `apps/extension/dist/manifest.json` (removed on
browser restart; less tested).

## 6. Second device

- CLI: `passreach --data-dir ~/passreach/cli login` asks for the kit link and
  the master password.
- Or pair without the kit: `passreach … pair start` (extension: **Devices** →
  **Add a device**) on a device that is signed in shows a pairing link,
  `passreach … pair join` (extension: **Join with a pairing code**) on the new
  device takes it; `passreach … devices` lists and revokes devices. See
  [handbook chapter 7](handbook/en/07-sync-and-devices.md).
- Then run `passreach … sync` once on the new device (extension: **Sync now**).
  Without it the device does not unlock while the server is off (known gap).

## 7. What to try, and how to report

Use it for real logins for a while (keeping your old manager), and watch for:

- filling on your everyday sites (login pages, multi-step logins, frames);
- the save/update offer after you log in or change a password;
- sync between CLI and extension, offline edits (stop the server, edit, start
  it again, `passreach sync`);
- browser restart, lock and unlock, idle lock (a changed lock time is lost at a
  browser restart; known gap);
- pairing with the extension (not covered by a browser test yet);
- import result (anything missing or wrong after the Bitwarden import);
- error messages you did not understand.

For each problem note: what you did, what you expected, what happened, the
site (or a page like it) and the output of `PASSREACH_DEBUG=1 passreach …` or
the extension's error text. Collect them in GitHub issues or one notes file;
never paste real passwords, kit links or Account Secret Keys.

## 8. Continuing development on that machine

- `just ci` runs every check (about 60–70 minutes; `crypto-fuzz` and
  `crypto-timing` take most of it). `docs/dev-setup.md` lists the faster gates.
- Current state and open work: [STATUS.md](STATUS.md), the plan in
  [05-implementierungsplan.md](05-implementierungsplan.md), the
  [roadmap](../ROADMAP.md).
- Set the commit identity in the checkout before the first commit
  (`git config user.name …`, `git config user.email …`), so that the
  machine's global identity is not used.
