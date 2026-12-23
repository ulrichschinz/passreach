# 0770 — Personal vault keys are never dropped

- Status: superseded by 0800 to 0803 (SCR-22), except 3 (nothing new under an older key) and 5 (unreadable items are shown); 8 as in 0802 and 0803
- Date: 2026-12-23
- Work package: R-02, C-07 (final review, data loss); SCR-19

## Context
A rotation re-encrypted all items, ended, and then took the old personal vault
key out of the account vault's `vault-keys` item. An upload under the old key
that arrived later was reported as synced and was unreadable on every device
after a restart, without a word. The personal vault's commit chain does not
order such an upload against the removal: keys and items are in two vaults. A
check before the removal makes the loss rarer, not impossible.

Second problem: only the device that started a rotation could make the new
personal key. If it was lost first, the rotation could never end, and no other
could begin.

## Decision
1. **The `keys` map only grows.** No client removes or replaces a personal vault
   key. A key an older program removes is put back at the next sync by any
   device that has read it (from memory or the item's stored revisions).
2. **A key is read only from revisions the server has**, so nothing is sealed or
   opened with a key that is still waiting in the outbox. The server's content a
   waiting change was based on is such a revision. A client without storage has
   only that if it is locked between the rekey and its first upload.
3. **Nothing new under an old key:** a device whose chain names a newer epoch
   than its vault key sends nothing; the changes wait and count as pending.
4. **Any active device may make the key of the open epoch:** by itself if it
   started the rotation or the starter is no longer active, else when the user
   resumes the rotation or confirms the kit there. It needs no new chain rule:
   `rotation_end` may be signed by any active device already.
5. The confirmation syncs first. After the end, each sync re-encrypts what is
   still below the epoch.
6. The account vault's old key comes from the old URK and is still deleted, on
   each device, by a sync that ends with no record below the epoch.
7. A pull that meets a record of the personal vault under an unknown key reads
   the account vault first and takes the record over after that. If the item with
   the keys itself is still under an account key this device never got (it missed
   a rotation and the next has just begun), the pull stops there: what is here
   stays readable, and the sync goes on once another device has re-encrypted it.
   Until then every sync ends with an error that says so and names the way out,
   the trust state is `GrantRejected`, and the time of the last sync stays. The
   rest of the vault is verified up to the server's head but not taken over, so
   that this device can name that head in a `device_revoke`.
8. A record under a key that is still unknown is listed with its last readable content and
   `damaged_by`. It does not keep a rotation open, nor does a damaged record;
   only unreadable records of the account vault do.
9. **No device is paired while the vault keys are still under an older account
   key**: the new one gets only the newest and could open nothing. A sign-in with
   the kit is told to unlock again once the rotation is finished.

## Why no upload can end up under a dropped key
**Personal vault.** Let R be a record under `VK_personal[e]` that the server has.
Its writer had read the key from a revision of the `vault-keys` item that the
server had (2), so that commit was accepted before R was *sealed*. Each later
revision of the item contains `(e, key)`: every edit starts from the current
content and only adds (1); if two edits meet, the merge takes one side's whole
map, that of the revision the server took first, and the other side adds what is
missing again; two new keys for one epoch end the same way, and the loser was
never used (2). So whoever opens the current item opens R (who can open the item: see the limit below). The argument uses only
"the key was there before R was sealed". When R arrives does not matter, and
neither does the order of rekey, new key, re-encryption, confirmation and end:

| R arrives | What happens |
|---|---|
| before the rekey | `HeadsStale` or re-encrypted; ordinary |
| before or during the re-encryption | the push of the rotating device gets `HeadMoved`, pulls R; R is counted and re-encrypted at the confirmation |
| after the confirmation's sync, before or after `rotation_end` | readable; the next sync of any device re-encrypts it |
| after a lost answer, or sent again after a crash | the same commit or none: the server compares counter and parent |

The number of devices plays no part, because each one satisfies (2) by itself.

**Account vault.** Its old key does get deleted, so here order is needed, and one
commit chain gives it. The rotation re-encrypts the `vault-keys` item, so the
chain has a first commit F of the new epoch. A device can push after F only on a
parent at or after F, so it has verified F. F's `author_chain_seq` lies at or
after `identity_rotate`, so the device knows the new epoch and by (3) does not
seal below it. Hence all records under the old key come before F or are in F's
past, and a device that has pulled to the head sees all of them. It deletes the
key only when none is left (6).

**Limit, not solved here.** Opening the `vault-keys` item takes the account key
of its epoch, and a grant carries only the newest one. If a device is lost
between the acceptance of its rotation and its first upload, *and* every other
device missed the whole rotation before, nobody left can open the item. One
device that took over the earlier rotation is enough to prevent it. The same
holds if there is no other device. For a device that is left:
- What it had stays readable. What was added since the rotation it missed does not
  arrive, and its own changes do not leave it. Decision 7 makes this visible.
- It cannot finish or start a rotation, nor pair a device, as long as a device is
  active that may have the missing key.
- It can remove such devices without new keys ("revoke only"). After the last one
  nobody can bring the key any more, so the records that need it count as damaged
  (ADR 0790): this device writes the vault keys again from what it knows, sends
  its changes and can finish the rotation and begin another one, which also takes
  the current account key from the removed device. What was added since the missed
  rotation is lost; those items are named as unreadable.
- The other way out is to export there, create a new account and import. Signing in
  again with the kit does not help: that device could not open the keys either.

A cure needs a grant (or a chain-bound record) that also carries the previous
account key.

**Older programs.** An old device that uploads under the old key is covered: its
key is in the item. An old device that *ends* its rotation removes the old keys.
The next sync of any newer device that has read them puts them back. Only if
every device runs the old program does the old fault remain.

**Restored server.** Commits return in their original order, per vault. If those
of the personal vault cannot all be brought back, records of the old epoch are
current again, and their keys are still there.

**Shared vaults** do not exist yet. Their keys are in `VaultKeysBody` too, so
rules 1 to 3 hold; the end of a membership needs its own decision.

## Consequences
- Whoever gets the *current* keys can also open old revisions the server still
  has (90 days and more). They can read the current items anyway, and a removed
  device knew the old key before. Records are accepted only from signed commits,
  so an old key lets nobody write.
- 32 bytes per rotation remain in the item.
- While a rotation is open and its key is missing, other devices do not send.
  Sealing under the old key would keep them in sync, but a removed device may
  know that key. The open rotation is shown on every device.
- Rejected: refusing old epochs on the server (needs a rule for restore uploads
  and protects nobody from an older server), and removal after a check (above).
- Supersedes decision 3, the last sentence of decision 5 and the third
  consequence of ADR 0722.
- Tests: `crates/pr-client/tests/real_rotation_order.rs` (an upload held back
  until every single request of a rotation, lost devices, three devices at
  random; `PR_ROTATION_SEEDS=from..to` for more), `key_order_tests` in
  `crates/pr-client/src/real/mod.rs`.
