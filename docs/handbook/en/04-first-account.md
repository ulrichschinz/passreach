# 4. Your first account

An account is created on one device with an **invitation link** from the
server. You choose a **master password**, and PassReach creates an
**Account Secret Key** and shows your **emergency kit**.

> PassReach is an alpha. Read the [alpha warning](index.md) before you store
> real passwords.

## Which device should create the account?

You can use the CLI or the browser extension. Both show the full **kit link**
(`passreach:kit?…`), which a further device needs to sign in, and both can show
it again later. This chapter uses the CLI; creating the account in the
extension is described in
[chapter 6](06-extension.md#creating-an-account-in-the-extension). Further
devices join with the kit link or by pairing from a device that is already
signed in ([chapter 7](07-sync-and-devices.md#adding-a-second-device)).

## Step 1: get an invitation

The person who runs the server starts it with `--new-invite` and gives you
the printed link ([chapter 3](03-server.md#invitations)):

```
passreach:invite?u=http%3A%2F%2F127.0.0.1%3A8787&f=TA5Y6QON…MKMP7Q&t=UN7NWQTQ…DNGIVZQ
```

They should also tell you the server fingerprint (the `f` value) through a
second channel.

## Step 2: create the account with `passreach init`

Put the link in single quotes, because it contains `&` and `?`:

```sh
passreach --data-dir ~/passreach-test/cli init 'passreach:invite?u=…&f=…&t=…' --device-name laptop
```

`--data-dir` chooses where this device keeps its data (default
`~/.passreach`). `--device-name` names this device in your device list;
without it the CLI uses `PassReach CLI on <host name>`. Device names are
visible to the server (see [chapter 8](08-security-guide.md#what-the-server-can-and-cannot-see)),
so you may prefer a neutral name.

What happens, step by step:

```
Server:       http://127.0.0.1:8787
Fingerprint:  TA5Y6QONHGE7TRLEIXXQJY5MXZXN6JCO43WMFZ4UPNNXZ6MKMP7Q
Compare the fingerprint with the one your server admin gave you.
Does it match? [y/N] y
New master password:
Repeat master password:
```

1. **Check the fingerprint.** Compare it with the value you got from the
   server's operator. Answer `y` only if it matches; anything else aborts
   (`aborted: fingerprint not confirmed`). `--yes` skips this question; use
   it only in scripts where you checked the fingerprint another way.
   The design shows the fingerprint as four word groups; this version shows
   the raw 52-character value.
2. **Choose a master password**, at least 8 characters, and type it twice.
   See [chapter 8](08-security-guide.md#a-good-master-password) for advice.
   Use no umlauts, accents or other characters outside ASCII (the password
   is not normalised yet, so another device may not accept it).
3. The CLI creates your keys, registers the account and this device, and
   prints the **emergency kit**:

```
Account created. EMERGENCY KIT — store it offline (print it or write it down):
  Account ID:          de2025ec…3d4669
  Servers:             http://127.0.0.1:8787
  Server fingerprint:  TA5Y6QONHGE7TRLEIXXQJY5MXZXN6JCO43WMFZ4UPNNXZ6MKMP7Q
  Account Secret Key:  4EMM-3CA6-…-2GPZ
  Kit link:            passreach:kit?u=…&f=…&a=…&g=…&k=…

To sign in on a new device without another device at hand you need the whole
kit link and your master password. Nobody, not even the server, can recover them.
`passreach kit` shows the kit again later (it asks for the master password).
Type "saved" once the kit is stored:
```

4. **Store the kit** (see below), then type `saved`. The CLI answers
   `Done. Next: `passreach unlock` starts a session (15 min), `passreach add <name> --url <address>` adds a login.`

If you end the input without typing `saved` (Ctrl-D), the account still
exists; the CLI says
`Kit not confirmed. The account works; `passreach kit` shows the kit again.`
`passreach kit` (master password) shows the kit again at any time, and
`passreach kit --out FILE` writes it as a text file to print; `passreach login
--kit-file FILE` on a new device reads the kit link from that file.

## The Account Secret Key and the emergency kit

### What the parts are

| Part | What it is |
|---|---|
| **Account ID** | your account's identifier; not secret |
| **Servers** | the address(es) of your server |
| **Server fingerprint** | the server identity your devices pin; a new device checks the server against it |
| **Account Secret Key** (ASK) | 52 random characters in groups of four. Together with your master password it derives the key that opens your vault. |
| **Kit link** | everything above in one line: server, fingerprint, account ID, the hash of your account's first chain entry (the "genesis") and the Account Secret Key |

### Why it matters

- Your vault is opened by a key derived from **both** your master password
  **and** the Account Secret Key. A stolen copy of the server's database is
  therefore useless for guessing your password: every guess also needs the
  ASK.
- To sign in on a **new device** you need the **kit link** and your master
  password, or you pair it from a device that is already signed in
  (`passreach pair start`, chapter 7).
- **Nobody can recover it.** Not the server, not its operator, not the
  PassReach project. If you lose the kit and every device that knows the
  account, the account is gone. A forgotten master password can only be
  replaced with a [recovery code](08-security-guide.md#the-recovery-code) that
  you created before.

### You need the kit link, not only the key

PassReach signs in only with the **full kit link**. The
Account Secret Key alone is not enough, because the client also needs the
server, the account ID and the genesis hash, which are part of the link:

- CLI: `login` asks for the kit link; with the bare key it fails and says
  that it needs the whole kit link (it starts with `passreach:kit?`).
- Extension: "This server needs the full kit link from your emergency kit (it
  starts with passreach:kit?)."

Store the whole kit link.

### How to store the kit

The kit link contains your Account Secret Key. Handle it like a house key
that, together with your master password, opens everything:

- **Write it down or print it** and keep the paper somewhere safe at home,
  for example with your other important documents. Paper cannot be hacked.
- If you keep it as a file, keep it **offline** (a USB stick in a drawer) or
  in an encrypted container, not in your e-mail, chat or an unencrypted cloud
  folder.
- **Never keep it together with your master password.** Someone who finds
  both has everything.
- Do not store it in PassReach itself; you need it when PassReach is not
  available.
- For a test account, a file in your test directory is fine. Delete it with
  the test data.

The extension's setup prints the kit or saves it as a text file
(`passreach-emergency-kit.txt`); the CLI shows it in the terminal or writes it
to a file. The security log of that device notes each time the kit was shown.

## Step 3: check the account

```sh
passreach --data-dir ~/passreach-test/cli status
```

```
Vault:        locked
Account:      de2025ec…3d4669
This device:  aca3472e…7be093
Servers:      http://127.0.0.1:8787
Fingerprint:  TA5Y6QONHGE7TRLEIXXQJY5MXZXN6JCO43WMFZ4UPNNXZ6MKMP7Q
Server trust: ok
Connection:   online, connected to the server
```

Each new CLI process starts locked; commands that need the vault ask for the
master password. Add your first item:

```sh
passreach --data-dir ~/passreach-test/cli add "Example Forum" --url https://community.forum.test --username alice
```

The [CLI reference](05-cli.md) lists every command.

## Where the account is stored on this device

```
<data-dir>/
  client.sqlite3                     the local store: account metadata, the account chain, the
                                     encrypted vault with changes not sent yet, and the device
                                     keys sealed under a key that only an unlock can derive
  slots/passreach-ask-<account id>   Linux: the Account Secret Key (mode 0600)
```

On macOS the Account Secret Key is in the login keychain (service
`passreach-cli`) instead of `slots/`. The entry belongs to the path of the data
directory: if you move the directory, sign in again with the kit link.

**Deviation from the design:** on Linux the Account Secret Key is a plain file
(directory mode 0700, file mode 0600), not in a secret service. Anyone who can
read your user's files can read it. Encrypt the disk of the computer.

## Next steps

- Use the vault from the command line: [chapter 5](05-cli.md).
- Sign in with the browser extension: [chapter 6](06-extension.md#sign-in).
- Add a second device: [chapter 7](07-sync-and-devices.md#adding-a-second-device).
