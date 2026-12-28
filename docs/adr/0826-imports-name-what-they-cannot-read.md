# 0826 — CSV with backslashes, codes of KeePass, and what works differently

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-24
- Work package: H-1, C-09
- Extends ADR 0745

## Context
ADR 0745 promises that nothing is lost silently. Four kinds of values still
were: a CSV with `\"` and `\\` was read with wrong passwords; of KeePass's
settings for one-time codes only the Base32 secret was used, so that a code
with eight digits became one with six; references such as `{REF:…}` became
passwords; and a few settings of Bitwarden work differently here.

## Decision
1. **CSV.** RFC 4180 counts. If a file breaks its rules (a quote behind a
   closing one or inside an unquoted cell) but keeps those of the form with
   backslashes, it is read as that, and so is a file with the header of KeePass 1.
   If it fits neither, it is read as RFC 4180 and every row in doubt is named.
   With a column mapping a row with two backslashes in a row in a quoted cell is
   named too, because it is valid in both forms with different values.
2. **Codes of KeePass.** `TimeOtp-Secret` (plain, `-Hex`, `-Base32`,
   `-Base64`) with `-Length`, `-Period` and `-Algorithm`, the field `otp`
   (address, Base32 or the form of KeeOtp) and `TOTP Seed` with
   `TOTP Settings` become one `otpauth://` or `steam://` address. The strings
   used for it go; everything else stays in hidden custom fields and is
   named: settings pr-totp refuses, codes counted by use, a second code.
3. **Every source.** A one-time-code field that gives no code in PassReach is
   taken over as it is and named, in Bitwarden JSON and CSV too.
4. **References of KeePass** are taken over as text and named by field and kind,
   never with the text. They are not resolved: a copy of the value would no longer
   follow the other entry, and the reader would have to know all of KeePass's
   placeholders to be right.
5. **Bitwarden.** Named are also addresses with a regular expression (there a
   part is enough, here the whole address has to match) or matched by their
   beginning, and folders that are not readable.
6. Also named: CSV columns without a name that hold something, and empty groups
   of KeePass. A mapping of `notes` to a column that is missing is refused like
   any other.

## Consequences
- pr-import uses pr-totp, which the client had already.
- A KeePass file imported with an older version and again with this one gives
  second items where the code settings differ; the report names them.
