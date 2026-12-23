# 0781 — Submitted logins wait for the popup, wherever the user is

- Status: accepted
- Date: 2026-12-23
- Work package: final review of daily use, extension

## Context
The background kept one submitted login, and the popup offered it only on the
origin it came from. A login that ended on another host of the site was never
offered, and a second login removed the first without a word. A password that
existed only in a sign-up form could be lost.

## Decision
- **Several wait** (`background/held.ts`), in memory only, each at most five
  minutes, all dropped on lock. A later submission on the same origin replaces
  an earlier one of the same user name (without a user name: of the same
  current password in the change form). The same password alone does not make
  two logins one, accounts can share it; only if one of the two did not say
  the name or the current password, it is taken for the latest login with that
  password. This compares submissions with each other, never with the vault.
- **Limits:** 5 per registrable domain, 20 in all. The site that holds the
  most gives its oldest, so a page that submits by script pushes out its own.
- **The popup offers them on every page**, first one of the open page's
  origin, else the newest. The card always names the origin it came from, and
  says so if the open page is another site.
- **The origin stays strict.** It is the one the browser named at the
  submission. Save, update, "already saved", reuse warning and "never" are
  about that origin: an update only for an item that is a Match there. The
  open page is never compared with the login and never gets it. The rules of
  `spec/protocol.md` §13 and ADR 0715 to 0718 are unchanged; the badge still
  says only that something waits, and comparisons run only when the popup opens.
- A card about another site does not hide "Here" and does not change what
  Enter fills. Every answer, "Not now" too, passes the answer guard, because
  the next card may appear under the pointer.

## Consequences
- On a copy of a site that then forwards to the real one, the popup on the
  real site now shows the reuse warning that names the copy.
- A page can put its own offer into the popup of the next page. It names that
  page's origin, needs a click and saves nothing for any other site.
- For a login from another page only its origin is known, not its path. An
  item matched by `prefix` or `regex` may then not be found, and the login is
  offered as a new one.
