# 0572 — Secrets at the API: handles, `SecretString`, `SecretBytes`

- Status: accepted
- Date: 2026-12-12
- Work package: F-04

## Context
`04` §3.1: list and get return display fields only, sensitive fields as a
handle; `reveal` is explicit and audited. `02` asks that secrets do not end
up in logs, and that memory holds them no longer than needed.

## Decision
- `ItemView`, `ItemSummary` and everything that lists items never contain a
  sensitive value. A sensitive field, an old password and the other side of
  a conflict are `SecretHandle { item_id, target }`; only `Vault::reveal`
  turns a handle into a value. Other functions that hand out secrets say so
  in their documentation: `Autofill::fill_payload`, `Totp::code`,
  `Vault::attachment`, `Generator::*`, `Onboarding::create_account` (the
  kit), `Account::create_recovery_code`, `Transfer::export`.
- Secret values are `SecretString` / `SecretBytes`: no `Display`, `Debug`
  prints `<hidden>`, the memory is wiped on drop (`zeroize`), reading needs
  an explicit `expose()`.
- Edits need no reveal: `FieldInput::Keep` keeps a stored value.
- Items with `reprompt` refuse `reveal`, `attachment`, `fill_payload` and
  `totp().code` with `RepromptRequired` until `Account::confirm_access`
  opened a 5-minute window; `lock` closes it.
- Search covers non-sensitive values only (ADR 0574).

## Consequences
- Copies made by `String` growth before wrapping are not wiped; this is
  best effort, as `02` N1 (memory readout) is a non-goal.
- Across the WASM boundary a `SecretString` becomes a JS string; JavaScript
  cannot wipe it. The extension must keep such values short-lived
  (background only, never in content scripts except the fill payload).
