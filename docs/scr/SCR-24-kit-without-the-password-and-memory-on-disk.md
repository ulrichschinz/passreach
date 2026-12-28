# SCR-24 — The kit has no line for the master password; memory that reaches the disk

- Status: **accepted** by the owner 2026-12-28; applied 2026-12-24
- Date: 2026-12-24
- Affected: `docs/08` §11, `docs/09` §8, `spec/threat-model.md` §7. Text only: no format, no
  protocol and no code changes.

1. **`docs/08` §11:** the emergency kit has no lines on which to write the master password.
   Kit and password together open the vault, and neither the CLI nor the extension prints such
   a line.
2. **`spec/threat-model.md` §7 no. 21 (new):** what keeps the memory of the programs off the
   disk (ADR 0825), and what does not. The same statement is in handbook chapter 8 and in the
   gap table of `docs/architecture/security-model.md`.
