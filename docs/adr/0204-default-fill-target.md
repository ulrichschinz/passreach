# 0204 — Fill target when no field is focused; destructive forms

- Status: accepted (applied to 04/07/08 via SCR-02 on 2026-12-12; was: proposed product rule, collected in SCR-02)
- Date: 2026-12-12
- Work package: T-03 (affects E-05)

## Decision
When a fill is started without a focused field (shortcut or popup), the
target is the first visible form in document order that has a
current-password field; if there is none, the first visible login-like form.
Forms that confirm destructive actions (delete or close an account, revoke)
are filled only when the user started the fill from one of their fields.
Expectation files record the starting field in `startedFrom` (`"none"` for
no focused field).

## Rationale
Security and data preservation: a default fill must not make a destructive
action one click away. Starting the fill inside that form is an explicit
choice, so it is honoured.
