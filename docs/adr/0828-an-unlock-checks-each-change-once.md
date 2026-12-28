# 0828 — An unlock checks the signature of each change once

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-24
- Work package: client, C-07 (final review, finding 3)
- Extends ADR 0680 and 0720

## Context
An unlock replays every stored commit page (ADR 0680), so it got slower with every change
ever made: by about 1.4 ms per change in the CLI and 3.8 ms in the extension. Profiled with
1533 changes, natively: 83 % of the replay is the composite signature of each commit, 14 %
its `state_root`, a hash over all items and thus growing with their number, and 3 %
everything else together (reading, decoding, hashes, opening the records).

Nothing in it was done twice within one unlock. But every unlock repeated the same
signature checks over the same bytes, with the same result.

## Decision
1. After a replay from the first commit on, the client stores a **mark** in `meta`
   (`vault-verified/‖vault`): how many commits from the first one on it has verified, a hash
   over these commits **with their signatures**, the head of the account chain it did it
   with (number and hash), and the epoch. It is sealed like an outbox row (ADR 0720): under a
   key of this device that is open only while unlocked, bound to the account and to its row,
   which names the vault.
2. The next replay from the first commit on compares that hash with the stored pages. If it
   matches, the client leaves out the signature and the `state_root` of the commits before
   the newest one of the mark. Both depend only on bytes that are proven to be the same.
3. **Everything else stays**: all pages are read, the hash chain and the record hashes are
   followed, each author is looked up in the account chain with its removal and epoch, each
   record is opened. The newest commit of the mark is checked in full; its `state_root`
   covers what the ones before add up to.
4. A mark that is missing, damaged, older, or of another device, account, vault, account
   chain or epoch, or that does not fit the pages, is no error: whatever it does not prove
   is checked. It is one row that nothing depends on and that is written on its own, so a
   crash or a second process can at worst cost the time of a full replay.

## Consequences
- The first unlock after signing in on a device, after new keys, and once for the changes
  since the last unlock still checks what is new. The handbook says so.
- An unlock still reads the whole history: about 0.2 ms per change are left. Compaction
  (ADR 0680) stays open. Median of five unlocks with the password derivation, in ms, on a
  desktop PC; every change is a commit and an item of its own:

  | Changes | CLI before | CLI now | Extension (Chromium) before | Extension now |
  |---|---|---|---|---|
  | 0 | 465 | 598 | 932 | 907 |
  | 400 | 947 | 652 | 2186 | 896 |
  | 2000 | 2739 | 926 | 7591 | 1408 |
  | 5000 | 7498 | 1472 | 19769 | 1629 |
- Rejected: a sealed copy of the whole replica that replaces the pages at unlock. It would
  be faster still, but a page that got damaged on the disk would be noticed only when a
  restored server needs it, and history, rescued items and conflicts would need a second
  format that has to agree with the replay.
- If two stored pages hold the same commit with different signatures (a damaged page beside
  the one fetched again), no mark is used and each unlock checks everything, as before.
- Whoever can seal rows as this device has its keys and can sign commits anyway.
- Tests: `real::verified` in `pr-client`, `a_verified_commit_is_spared_its_signature_only` in
  `pr-vault`, `apps/extension/tests/ext/growth.spec.ts`.
