# 0816 — A password envelope counts only if its URK opens the key envelope

- Status: accepted
- Date: 2026-12-24
- Work package: `spec/protocol.md` §4.2, §5.6; client (SCR-22)
- Extends ADR 0808

## Context
A device of the account that knows the user's password, for example a stolen one, can anchor
a password envelope that this password opens but that holds a random key instead of the URK.
The client took the opening alone as proof. The unlock then failed at the device keys without
trying the kept set, and an export replaced the kept set with the false one. "Change master
password", the remedy the notice names, sealed the false key under the new password. After
that nothing opened the device any more, unsent changes included.

## Decision
1. **`pr_account::open_pw_envelope` takes the key envelope too** and checks that the URK opens
   it. If not, the answer is the one for a wrong password. Every place that opens an anchored
   password envelope goes through this function: unlocking, every proof, removals, the kit
   login, and joining a restored server. None can leave the check out.
2. **A kept set of the device** (ADR 0722, 0808) belongs to no key envelope of the present
   chain. It counts only if its URK opens device keys that lie on the disk
   (`RealClient::open_kept`).
3. The recovery envelope has the same rule already: `recovery_unlock` opens the key envelope
   before anything is sent or stored. A false one answers like a wrong code.
4. A paired device stores itself only with envelopes that the chain names, both of them.

## Consequences
- The user sees the case of ADR 0808: the known password opens the device, the notice names
  the device that did it, and setting the password again or removing that device ends it.
- A new device cannot join with such an envelope until then, and nothing is stored on it.
- A client without a store still has nothing to fall back on after a lock (ADR 0808).
- Tests: `tools/evil-server/tests/attacks/false_urk.rs`, `crates/pr-account/tests/envelopes.rs`.
