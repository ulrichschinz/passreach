# 0124 — Pairing: the new device's decision travels, the hand-over waits for it

- Status: accepted (spec change SCR-08)
- Date: 2026-12-14
- Work package: second spec job (SCR-08), question from F-04 (ADR 0570)

## Context
`protocol.md` §9.1 asks the user to confirm the safety number on **both**
devices, but only the existing device's confirmation had an effect: it uploaded
URK and ASK right after its own confirmation. The mailbox carried only hello
and hand-over. If the existing device confirmed and the new device's user then
said no, the keys had already left, sealed to a hello the user rejected, and
the only remedy was a revocation with rotation (F-04 `PairingRejected`,
ADR 0570). F-04 asked for either a reject message or a hand-over that waits for
the new device.

## Decision
- The new device deposits its decision, `PairingConfirm {1: accept, 2: mac}`,
  with `PUT /v1/pairing/{id}/confirm`. `mac` is an HMAC with the pairing MAC
  key over `PairingConfirmMacInput [suite, "pairing-confirm", pairing_id,
  hello_mac, accept]`; `hello_mac` binds the decision to the hello it answers.
  No new label: the closed structure with its own `struct_type` separates it
  from `PairingMacInput` under the same key.
- The existing device hands over **only** after its own approval (with the
  master password, ADR 0126) **and** a decision with `accept = true` whose MAC
  verifies. A rejection, a bad MAC or the mailbox's expiry abort; nothing is
  handed over. A late "no" can no longer happen, so `PairingRejected` is never
  needed.
- The server stores the decision once (idempotent repeat, `AlreadySet`
  otherwise, `BadRequest` before a hello) and returns it as optional key 3 of
  `PairingStatusResponse`. It does **not** enforce the order of decision and
  hand-over: it cannot check the MAC, a malicious server is not stopped by its
  own check, and the client enforces the order. This keeps the existing mailbox
  flow (and the mock) valid.

## Alternatives
- **A reject message after the hand-over** (F-04's first proposal). Rejected:
  fail-open. A server can suppress the reject, and the honest new device may be
  gone before it sends one; the keys have left in every case.
- **A server-enforced order.** Rejected as above; it adds a server rule that
  protects nothing the client does not already protect.

## Consequences
- Security (Z2, Z3 of `docs/02`): the keys leave only with both users'
  consent. Residual, stated in §9.1: whoever holds `ps` can also compute a
  decision, so this protects against a mistaken approval only while the honest
  device's hello is the one in the mailbox; if an attacker deposits first, the
  honest device gets `AlreadySet` and the user must cancel on the existing
  device. The same holds when the honest device's `PUT .../confirm` gets
  `AlreadySet` (a different decision was stored first): it aborts and tells
  the user to cancel on the existing device (`protocol.md` §9.1, critique
  round 1 of SCR-08); T-01/T-03 test this case.
- Vectors: `PairingConfirm`, `PairingConfirmMacInput`, three new
  `PairingStatusResponse` vectors. `pr-format` decodes both structures.
- Work for other packages (SCR-08): the mock serves the new endpoint (F-05,
  later S-xx); C-07 implements the wait and drops `PairingRejected`; the F-04
  fake and I-01's `pair-rejected-late` text follow.
