# 11. Glossary

**Account chain.** A signed, append-only log of your account: its first
entry (the genesis), every device that was added or revoked, password
changes and the security level. Every device checks the whole chain, so a
server cannot add a device or a key of its own.

**Account ID.** The identifier of your account (32 hex characters). Not
secret.

**Account Secret Key (ASK).** A random key of 52 characters (shown in groups
of four) created with your account. Together with your master password it
derives the key that opens your vault, so a stolen server database is useless
for guessing your password. It is part of the emergency kit. Each device keeps
a copy: the CLI in the login keychain (macOS) or a file in
`<data-dir>/slots/` (Linux), the extension in the browser profile.

**Alpha.** The release stage of PassReach 0.2.0-alpha.1: usable end to end,
but without an external audit and with known gaps
([chapter 1](01-introduction.md#what-the-alpha-cannot-do)).

**Argon2id.** The key-derivation function that turns your master password
into key material. It is deliberately slow and memory-hungry (256 MiB) so
that guessing passwords is expensive.

**Commit.** A signed record of a change to a vault. Commits form a chain, so
the server cannot drop, reorder or replay them unnoticed.

**Conflict.** Two devices changed the same value before either saw the
other's change. PassReach keeps both values; one stays in the item, the other
in the item's conflict list.

**Data directory.** Where a program keeps its files: for the server the
`--data` directory, for the CLI `--data-dir` (default `~/.passreach`).

**Device.** One installation of a PassReach client that belongs to your
account: a CLI data directory or a browser extension. Each has its own keys
and an entry in the account chain.

**Emergency kit.** The record of your Account ID, server address, server
fingerprint, Account Secret Key and kit link. Your way back if all devices
are gone.

**Fake backend.** A demo client with sample data (`passreach --fake`, the
extension's demo build). Needs no server, keeps nothing.

**Fill.** Writing username and password into a login form of the current web
page, from the extension.

**Fingerprint (server fingerprint).** A short form of the server's identity
key. You confirm it when you create an account; afterwards your devices pin
it and refuse a server with another key. It has 52
characters; the extension shows them in four groups of 13.

**Genesis.** The first entry of the account chain. Its hash anchors the
account and is part of the kit link.

**Home seal.** A picture computed for your account on one device, shown on
PassReach's lock screen so that you recognise the real screen. It does not
protect anything by itself.

**Hybrid cryptography.** Using a classical algorithm and a post-quantum
algorithm together, so that an attacker has to break both. PassReach's
suite uses ML-KEM-1024 with ECDH P-384 to wrap keys for devices and
ML-DSA-87 with ECDSA P-384 for signatures ([`docs/03`](../../03-sicherheitsarchitektur-krypto.md)
§2, German).

**Invitation link.** `passreach:invite?u=…&f=…&t=…`: server address,
server fingerprint and a one-time token. Creates exactly one account.

**Item.** One entry in the vault, for example a login with name, username,
password, addresses, tags and notes.

**Kit link.** `passreach:kit?u=…&f=…&a=…&g=…&k=…`: the emergency kit in one
line (server, fingerprint, account ID, genesis hash, Account Secret Key). You
need it to sign in on a new device without pairing.

**Lock / unlock.** Locked: the device holds no key that opens the vault.
Unlocking with the master password derives the keys again.

**Master password.** The password you choose and remember. Nobody can reset
it for you; only your own recovery code can replace it.

**Match.** An item whose address belongs to the current page, so that the
extension fills it without asking. By default: same scheme, same port and
same host, ignoring a leading `www.`; other modes can be set per address.

**Pairing.** Adding a new device from an existing one by comparing a safety
number.

**Post-quantum (PQ).** Cryptography designed to resist attacks by quantum
computers, here the NIST standards ML-KEM and ML-DSA.

**Rate limit.** The server's limit on how many requests a source or device
may send per minute; protects against password guessing.

**Related site.** An address on the same domain as the item's address, but
not the same host. Filling asks first.

**Recovery code.** A code (`RC-…`) you can create to set a new master password
if you forget it. A key rotation invalidates it.

**Replica.** A device's encrypted copy of a vault. It is stored on the device,
so the vault opens without the server.

**Revoke.** Removing a device from the account. The server then refuses it.

**Rotation (key rotation).** Replacing the account's keys, for example after
a device was lost, so that a removed device cannot read future data.
It creates a new emergency kit.

**Seed key.** A file on the server that encrypts the server's signing key. You
need it, together with the backup key, to restore a backup.

**Server identity (`server_id`).** The hash of the server's public signing
key, printed by `passreachd` at start. The fingerprint is a short form of it.

**Shell.** `passreach shell`, an interactive CLI session that stays unlocked
between commands.

**Sigil.** A small picture computed from a host name, shown next to a site in
the popup; the same host always gets the same picture.

**Sync.** Exchanging commits with the server: fetching the changes of other
devices and sending your own.

**Tag.** A label you give items; `#tag` in a search finds them.

**Trash.** Where removed items go before they are deleted for good.

**TOTP.** Time-based one-time codes (two-factor codes).

**Vault.** The encrypted collection of your items. Each account has a
personal vault; shared vaults are planned.
