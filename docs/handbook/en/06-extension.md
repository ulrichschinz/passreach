# 6. Browser extension

The extension "PassReach (alpha)" shows your vault in the browser and fills
logins into web pages. It runs the same client core as the CLI, compiled to
WebAssembly, in the extension's background.

> PassReach is an alpha. Read the [alpha warning](index.md) before you store
> real passwords. Build and load the
> extension as described in [chapter 2](02-installation.md#build-the-browser-extension).
> What is described here was checked in Chromium and, with the real client,
> in Firefox too: sign in, the account kept (locked) across a browser restart,
> unlock, the item list and filling a login page run the same automated test
> in both browsers (`apps/extension/tests/ext/real.spec.ts`).

## Important alpha behaviour

- **The account stays in the browser.** After a browser restart, a reload of
  the extension or a crash of its background the vault is locked; your
  master password unlocks it. You need the kit link again only after you
  remove the extension or delete the browser profile.
- **The vault is stored in the browser, encrypted.** You can unlock, read and
  edit without the server. Changes are written (signed and encrypted) to the
  extension's browser database before they count as saved (ADR 0680).
- **Your Account Secret Key is stored in the browser profile without extra
  protection.** Whoever can read the profile then needs only your master
  password. Encrypt the disk of your computer
  ([chapter 8](08-security-guide.md#if-a-device-is-lost)).
- **Two lists do not last.** The sites that are never saved and your equivalent
  domains are forgotten when the browser restarts; all other settings are kept
  ([settings](#settings)).
- **It syncs only while unlocked.** While the vault is open it sends and
  fetches changes by itself; while locked, both wait for the next unlock.

## Sign-in

After you load the extension, its setup page opens in a new tab. (Open it
again any time: popup → **Set up**, or the extension's `setup.html`.)

If you already have an account, for example from the CLI
([chapter 4](04-first-account.md)), sign in to it here:

1. On the setup page, choose **I already have an account**.
2. Fill in the form "Sign in to your account":
   - **Server address**: `http://127.0.0.1:8787` (or the port you started
     `passreachd` with), or `https://<machine>.<tailnet>.ts.net` for a
     server behind `tailscale serve`. The address is remembered for next
     time. On **Sign in** the browser asks once for access to that host
     (and to the servers named in a pasted kit link); the setup page asks
     the same for the servers of an invitation link when you connect.
   - **Account Secret Key or kit link**: paste the full **kit link**
     (`passreach:kit?…`) from your emergency kit. The bare Account Secret Key
     is not enough.
   - **Master password**.
3. Click **Sign in**. If your build was made without `PR_DEV_HOSTS=1`, the
   browser asks whether PassReach may access the server; allow it.
4. The page shows "Signed in. Your vault is unlocked." and "Done. Your vault
   is ready." with the button **Open vault**.

From now on this browser also unlocks without the server
([chapter 7](07-sync-and-devices.md#offline)).

Sign-in errors and their fixes are in
[chapter 9](09-troubleshooting.md#extension-sign-in-and-setup).

### Joining with a pairing code

Instead of the kit link you can choose **Join with a pairing code** on the
setup page. Paste the link that a signed-in device shows into the field
**Pairing link** and click **Pair**
([chapter 7](07-sync-and-devices.md#pairing-with-the-extension)). As at
sign-in, the browser asks whether PassReach may access the server; allow it.

### Creating an account in the extension

The first option on the setup page, **Connect server**, creates a new
account from an invitation link in five steps: connect server (paste the
link, compare the fingerprint, **They match**), master password (twice, at
least 8 characters), emergency kit, home seal, quick unlock and import.

While you type the master password, a meter below the field shows an
estimated strength (weak, fair, strong, very strong). It is a rough guide
that marks common words, repeats and runs such as `abc` as weak; the only
hard rule is the minimum length. **Suggest a passphrase** fills both fields
with five random words and a number and shows them once (reveal with the eye
button); learn the passphrase before you choose **Next**.

The emergency-kit step offers two ways to keep the kit:

- **Print emergency kit** opens the browser's print dialog with a sheet that
  holds the Account ID, the Account Secret Key, the server addresses and
  fingerprint, the start of the account chain, the creation time and the full
  **kit link**. It never holds the master password. The sheet exists in the page only while the dialog is open.
- **Save emergency kit as a file** hands `passreach-emergency-kit.txt` with
  the same content to the
  browser's downloads. Move the file to a safe place; it holds your Account
  Secret Key in clear.

Then tick **I have stored the emergency kit safely** and choose **Next**.

The last step asks how PassReach should offer to save new logins: **Only
after a fill by PassReach** (strict) or **Yes: notice logins on all sites**
(comfort, which asks the browser for access to all sites). You can change it
later under **Settings** > **Offer to save new logins**. The PIN, passkey and
import buttons of the last step answer "This pre-release build cannot do that
yet."; import works later under **Settings** > **Data**.

## The toolbar button

The PassReach button in the browser toolbar opens the popup. Its icon shows
the state: one icon while the vault is locked or no account exists, another
while it is unlocked. A `+` badge means a login you submitted waits to be
saved (see [Saving new logins](#saving-new-logins)).

Keyboard: **Ctrl+Shift+L** (Windows, Linux) or **⌘⇧L** (macOS) opens the
popup. If another extension or the browser already uses this shortcut, the
browser may refuse it; change it as described under
[keyboard shortcuts](#keyboard-shortcuts).

## Lock and unlock

When the vault is locked, the popup shows the lock screen: a greeting, "Your
vault is locked.", the **Master password** field and **Unlock**.

- Type your master password and press Enter.
- "That does not match." with "One attempt so far." (and a growing count)
  means a wrong password.
- "Enter your master password first." appears for an empty field.
- "Caps Lock is on." warns you before you type.
- "Locked after a while without activity." or "Locked together with your
  screen." or "Locked after the browser or PassReach restarted." says why
  the vault locked on its own (idle timeout, the operating system locked
  the screen, or a restart).

Unlocking also works without the server: the extension then opens the copy
stored in the browser. With the server reachable it fetches what is new.

To lock: popup menu → **Lock**, or type `> lock` in the popup. Locking never
waits for the server; a change not sent yet stays encrypted on this device and
goes out after the next unlock. The vault also
locks by itself after a period without activity
([settings](#settings), default 15 minutes) and whenever the background ends
(browser restart, extension reload). The account stays on this device.

The **home seal** is a picture computed for your account on this device. The
design shows it on the lock screen so that you recognise PassReach's real
screen; it does not protect anything by itself. Enter your master password
only in PassReach's own pages, never in a web page.

PIN and passkey unlock are planned.

### Forgot the master password?

Below the lock screen's form, **Forgot the master password?** opens a short
form: your recovery code, a new master password and the same again, then
**Set new password**. The device stays in the account and unlocks; from now
on the new password applies on every device. The sign-in page (no account
on this device yet) has the same link: there you also paste the kit link
from your emergency kit, and the browser joins the account. "This recovery
code does not open the account." means a wrong code, or one that was
replaced or removed. Without a recovery code set up (Settings > Security),
this way back does not exist.

## The popup

Open it with the toolbar button or Ctrl+Shift+L / ⌘⇧L.

**Header.** The host name of the current page with its sigil (a small
picture computed from the host name; the same host always gets the same
picture), and the **Menu** with: **Lock**, **Settings**, **Open vault**
(a full tab), **Open in side panel** (Chromium side panel; Firefox sidebar).
On a page that is not a website (a new tab, a settings page) the header says
"This tab is not a website."

**The search line** ("Search or > command"). Type to search your items.
Special starts:

| You type | Effect |
|---|---|
| words | search names, addresses, usernames and notes (one typo allowed from five letters) |
| `#tag` | items with that tag |
| `type:card`, `is:fav`, `is:totp`, `is:passkey` | filters, as in the CLI `search` |
| `>` | commands: `generate`, `lock`, `new login`, `sync`, `add device` |
| `+` | new: `new login` |

All five commands work: `lock`, `sync` (says how many changes were received
and sent, or how many items now have a conflict), `new login`, `generate`, and
`add device` (opens the vault on **Devices**, where **Add a device** starts
pairing).
`generate` opens the **generator** under the line: password (length, letter
classes, "easy to type"), passphrase (words from the EFF large list,
separator, capitals, a number), with an entropy estimate, or **user name**
(a random word with two digits; a **plus address** like
`dana+word@example.org` from your e-mail address; or `word42@your-domain`
for a **catch-all domain**). **Copy** copies the value and closes the panel.
`Esc` closes it. In the vault page's item editor, every password field has a
**Generate** button that opens the same generator, and so does the user name
field (user names only); **Use** puts the value into the field.

**Fill and save** (password kind, popup only): on a sign-up or
change-password page, PassReach generates a password with the chosen
options, fills it into the page's new-password fields (new and repeat; never
the current-password field, never a login form) and saves it **at once** as
a new login for the page, with the user name you already typed in that form.
If the sign-up then fails, edit or delete the login in the vault. It works
only with an unlocked vault, on https pages (plain http only on
`localhost`), in the page itself (not in a frame), and refuses a form that
would send the password to another site.

**Generated this session** (fold at the bottom of the generator): every
password and passphrase generated while the vault was unlocked, newest
first, with **Copy** and (in the editor) **Use**. The list lives only in the
extension's memory and is gone when the vault locks; user names are not
kept.

On a website, **Save for this site and fill** saves the generated value at
once as a new login for the page (named after its host) and fills it in.

**Chips** under the line: **New** (same as `+`), **Generator** (same as
`> generate`), **Codes** (only items with a one-time code). An item with a
one-time code shows the current code with a shrinking line for the seconds
left and a copy button; TOTP, HOTP and Steam Guard codes work.

**The list** has up to three sections:

| Section | Contents |
|---|---|
| **Here** | items whose address matches this page exactly (a Match); Enter fills them |
| **Related sites** | items for another address on the same domain; filling asks first |
| **Recently used** | your other items |

The selected row also has small buttons for the mouse: copy the username,
copy the password, copy the code (items with a one-time code) and the quick
view; they do the same as Alt+U, Alt+P, Alt+C and Shift+Enter.

A page with no item shows "Nothing is saved for this site." and the button
**Create login**, which opens the vault with a new login for this page.

**Quick view** (Shift+Enter): the item's username and password with
**Copy**, **Show**, **Large type** (the password in big characters, in groups
of four), the current one-time code (it changes to the next code by itself),
**Fill in**, **Open in vault** (Alt+O) and **Edit** (Alt+E); the last two open
the item in a vault tab. Esc returns to the list.

**Set up a one-time code from the page.** When a site shows a QR code to
turn on two-factor authentication, open the popup, select the login,
Shift+Enter, and choose **Set up code from this page** (shown for logins
without a code). PassReach takes a picture of the visible part of the tab,
reads the QR code with the browser's own QR reader, checks the
`otpauth://` address and saves it in the item; the quick view then shows the
current code, which you type into the site to finish. The picture is not
stored. Chromium on macOS and ChromeOS has the
QR reader; where the browser has none (Firefox, Linux and Windows builds of Chromium) the popup
says so: paste the setup key into the item in the vault instead.

**Copying.** Every copy (Alt+P, Alt+U, Alt+C, the copy buttons) puts the
value on the clipboard and clears it after the time set in **Settings →
Clear the clipboard after** (default 30 seconds); the note at the bottom
counts down to that moment. The clipboard is cleared even if the popup is
closed (Chromium: a hidden extension document holds the timer; Firefox: the
extension's background page). Locking clears it at once. PassReach cannot
read the clipboard, so it clears it when the time is up even if you copied
something else in the meantime.

**The status line** at the bottom left shows one word or phrase (see
[status words](#what-each-status-means)); **?** shows the keyboard
shortcuts.

## Filling logins

1. Open the login page of a site.
2. Open the popup. Items that match the page are listed under **Here**, and
   the first one is selected.
3. Press **Enter** (or click **Fill**). PassReach fills username and
   password into the page and closes the popup ("Filling Forum Test.").

When an item is **not** a match for the page, the popup asks first:

- **Related site** ("Fill on a related site?"): the item belongs to another
  address on the same domain; check the marked part of the address.
- **Unrelated site**: "Fill only if you are sure both addresses belong to the
  same service. Otherwise your password goes to someone else's site."
- "This site is not the one the item was saved for. Saved for X, but this
  page is Y." Choose **Fill anyway** only if you are sure.

### The fill rules

The extension and the CLI share one implementation of the matching rules
(`pr-match`): the Public Suffix List with its private entries is built in,
so `shop.co.uk`, `alice.github.io` and `tail1.ts.net` each count as one site
of their own.

- A **Match** ("Here") when the page has the same scheme, the same port
  (or both the default) and the same host as the item's address, ignoring a
  leading `www.` (mode `host`, the default). Other match modes per address:
  `domain` (any host of the same site), `exact` (exactly this origin),
  `prefix` (the page address starts with the stored address), `regex` (the
  whole page address matches the stored expression) and `never`. IP
  addresses and `localhost` match only exactly.
- **Related** for another host of the same site with the same scheme and
  port (for example `login.example.com` and `www.example.com`); filling
  asks you to confirm and names both hosts. A small built-in list of
  equivalent domains (for example `amazon.com` and `amazon.de`,
  `microsoft.com` and `live.com`) also counts as related, never as a match.
- The same host on **another port** and every **plain `http://` page** for
  an `https://` item count as unrelated and need your confirmation. On an
  unencrypted `http://` page PassReach always asks, even if the item is
  saved for it.
- A confirmation holds only for the page it names. If the tab shows another
  one by then, nothing happens and the popup loads again.
- Login forms inside **Shadow DOM** (web components; closed shadow roots
  through the browser's extension interface) and inside a visible **iframe
  of the same origin** (also `srcdoc` frames) are filled like any other
  form. Sandboxed iframes are never entered.
- A login form in a **frame of another site** (for example a sign-in
  widget from `id.example.net` on `example.com`) is never filled silently:
  the popup shows "Login form from another site", names that host
  and the item's, and fills only after you choose **Fill into
  id.example.net**. If the item does not belong to that host, it warns, and
  the button says **Fill anyway**. Escape cancels.
- **Keyboard:** Alt+Shift+L (on a Mac Control+Shift+L) fills the first
  Match for the page without opening the popup; Related and Unrelated items
  always need the popup. Change the key in the browser's extension
  shortcut settings. PassReach never fills on page load by itself.
- **Logins in several steps** (e-mail first, password on the next page or
  after "Next"): after you filled the first step, PassReach remembers the
  item for this tab and site for two minutes. Press the fill shortcut on the
  next step and the same item is filled, with the confirmation you already
  gave; only the item, never a value, is remembered.
- **A form that would send your login elsewhere is not filled.** If the
  login form (its `action`, or the `formaction` of a submit button) posts to
  another site, or to plain `http://`, PassReach fills nothing and the popup
  says the fill was refused. Posting to another `https://` address on the
  same site (for example `accounts.example.com` from `login.example.com`)
  is allowed. A confirmation that names the receiver comes later
  (ADR 0692, ADR 0716). The same holds for one-time codes and for filling a
  single field.
- **Unclear forms:** if a form may be a login, but also a registration or a
  request for a new password, the popup asks "Is this a login?". Clear
  registration forms get no stored password. Forms that delete an account are filled
  only if you clicked into their password field first.
- **"Show password" on the page:** your click on it leaves the form as it is.
  If a page shows the filled password by itself within ten seconds, PassReach
  takes out again what it filled; what you typed yourself stays.

If nothing was filled, the popup says "No login field found on this page.
Nothing was filled." or "Not filled: this page does not safely match the
item, or it is not encrypted (http)."

**One-time codes.** If the item has a one-time code, filling it on the code
step after the login (the page that asks for the 6 digits) puts the current
code into the code field: one field marked as a one-time code, a field named
like one ("code", "otp", "2FA", "TAN"), or a row of single-digit boxes. A page
that still shows a password field gets no code. You can always copy the code
instead (Alt+C).

**Fill and remember for this site** (in the confirmation for a related
site): adds the current page's address (scheme, host and port, match "host")
to the item and fills. From then on the item is a Match on this page and
fills without asking. It is offered only for related sites; for an unrelated
site, add the address by hand in the vault's editor.

## Saving new logins

When you sign in on a page with a username and password that PassReach does
not hold yet, or with a changed password, the toolbar button gets a `+`
badge. Nothing opens by itself and nothing appears in the page, so a page
cannot find out what your vault holds. Open the popup to answer:

- "Save?" with **Save**: a new login for this site. The username is prefilled and
  you can correct it before saving.
- "Update password for X?" with **Update**: the same username with another password on an item
  for this site (also a change-password form, identified by the current
  password).
- "This login is already saved.": the values equal those of an item for this site.
- "This password belongs to another site.": an item for another address
  already holds this password. The open page may be a copy; compare the
  addresses before you save.
- **Not now** drops the offer; **Never for this site** adds the site to
  "Never ask to save on".

The card names the site you entered the login on ("Entered on"), and the login
is saved for that site only. You can answer on any page, for example when the
login took you to another address. If several logins wait, the one for the open
page comes first and the others follow, one card each.

If the vault is locked, the popup asks you to unlock first. A login that
PassReach filled and you submit unchanged raises no badge. An offer waits at
most five minutes and goes when the vault locks; it is kept only in memory. At
most 20 offers wait, 5 of one site; after that an older one goes.

PassReach notices logins you type only if you turn on **Settings →
Filling → Offer to save new logins → Yes** and allow access to all sites.
Otherwise it notices a submission only on a page it filled (the fill brings
the capture script along).

A login counts as submitted when the form is sent, when you press Enter in it,
or when you click its button. The button may also be one that a script handles,
a link or a plain box that says "Sign in" or the like; such a click counts only
if the password is the one you typed or had PassReach generate. A password that
you made visible and a form in an open shadow root (a part of the page with a
structure of its own) are read too.

Not noticed, so save these logins by hand:

- passwords entered in one box per character,
- logins inside frames and in closed shadow roots,
- a page that swaps the password field for another one to show the password,
  if the new field does not say that it holds a password,
- links and boxes used as the button that carry only an icon or an unusual
  text, or that stand before the password field,
- a page that changes your password while you enter it, for example keeps only its
  digits, and sends it with a button that a script handles. If the page only removes
  spaces at the ends or cuts the password to its longest length while you enter it,
  PassReach offers the shortened one.

On some sign-up forms the e-mail address is taken as the username although
the form also asks for a username; correct it on the card. If a site asks for a
member number instead of a username and you press Enter, the number can be missing;
add it on the card.

## Passkeys

PassReach has its own passkey authenticator (work package C-11). A passkey is
stored inside a login item (in the vault view the item lists it with the
site's domain and the account name) and is synced and
encrypted like every other field; its private key is never shown.

- Algorithms: ES256 and Ed25519 (EdDSA), whichever the site prefers first.
- Passkeys are synced passkeys: the signature counter is always 0, and the
  "backed up" flags are set, so sites know the passkey is not bound to one
  device.
- A site sees "user verified" only if you confirmed the request with your
  master password. Without it, the site gets "user present" only; sites that
  require verification refuse it. Items with "ask for the master password"
  always need it. Items in the trash are never used.
- Only HTTPS pages can use a passkey, and only for their own domain or a
  parent domain of it.

### Passkeys on websites

When a website asks for a passkey (registering one, or signing in with one),
PassReach steps in (work package E-09):

1. Turn it on under **Settings → Filling → Passkeys on websites → Offer
   PassReach**; it asks for access to all sites (choosing **Offer to save new
   logins → Yes** grants that too, and then the passkey offer is on unless you
   choose **Leave passkeys to the browser**). Without the permission, websites
   get the browser's own passkey dialog as before.
2. On the website, start "Create passkey" or "Sign in with passkey". A small
   PassReach window opens and shows the website's domain.
3. Choose:
   - **Save in PassReach** (registration): PassReach creates the passkey. If
     you already have logins for the site, choose under **Keep it in** which
     one gets the passkey (the login with the same account name is
     preselected) or **A new login**. A login keeps one passkey per account
     of a website: if it already has one, the window warns you and names the
     login and the account. The old passkey is replaced only if you press
     **Replace the old passkey**; **Save as a new login** and **Cancel** keep it.
   - **Sign in with PassReach** (sign-in): pick one of the passkeys PassReach
     holds for the site.
   - **Browser or device**: the browser's own dialog takes over (security
     key, phone, the system's passkeys).
   - **Cancel**: the website is told the request was not allowed.
   If the vault is locked, the window asks you to unlock first. If the site
   requires user verification, the window asks for your master password.
   If the website gives up on the request (it times out or you leave the
   page's dialog), the window closes by itself. When you sign in and
   PassReach holds no passkey for the site, no window opens: the browser's
   dialog appears directly.

If a page asks for a passkey without a click or key press, it always gets the
browser's dialog, so it cannot find out whether your vault holds a passkey
for it.

Rules the bridge keeps: only HTTPS pages and only the top frame (a page in a
frame gets the browser's dialog); the origin always comes from the browser,
never from the page; the requested domain must be the page's own domain or a
parent of it and may not be a public suffix such as `co.uk` or `github.io`.
Not yet covered: passkey suggestions in the username field ("conditional
mediation"; such requests go to the browser) and sites that refuse ES256 (they
get the browser's dialog).

## Keyboard shortcuts

In the popup:

| Keys | Action |
|---|---|
| ↑ / ↓ | move the selection |
| Page Up / Page Down | move the selection by five rows |
| Ctrl+Home / Ctrl+End | first / last row |
| Enter | fill the selected item (or run the selected command) |
| Shift+Enter | quick view of the selected item |
| Alt+P | copy the password |
| Alt+U | copy the username |
| Alt+C | copy the one-time code |
| Alt+G | show the password in large type |
| Alt+O | open the selected item in the vault |
| Alt+E | edit the selected item in the vault |
| Esc | back; in the list: clear the search; with an empty search: close the popup |

Browser-wide commands:

| Command | Default key |
|---|---|
| Open the popup | Ctrl+Shift+L, on macOS ⌘⇧L |
| "Fill the login for this page" (fills the first Match of the current page, https only) | Alt+Shift+L, on macOS Control+Shift+L |
| "Fill the username into the focused field" | none; assign one yourself |
| "Fill the password into the focused field" | none; assign one yourself |
| "Fill the one-time code into the focused field" | none; assign one yourself |
| "Generate a password into the focused field" | none; assign one yourself |

The last four do the same as the right-click menu entries (see
[Right-click menu and address bar](#right-click-menu-and-address-bar)).

Change or assign them in Chrome at `chrome://extensions/shortcuts`, in
Firefox under `about:addons` → gear menu → **Manage Extension Shortcuts**.

## Right-click menu and address bar

Right-click into a field of a web page to get the **PassReach** entries:

- **Fill login**: fills username and password of the page's first Match,
  like Alt+Shift+L.
- **Fill username**, **Fill password**, **Fill one-time code**: puts only
  that value of the page's first Match into the field you right-clicked.
  A password goes only into a password field, never into a field that
  shows its text; read-only and disabled fields stay untouched.
- **Generate password into field**: makes a new password (20 characters,
  letters, digits and symbols) and puts it into the password field you
  right-clicked and into an empty "repeat password" field of the same
  form. It is not saved yet: when you send the form, the save offer
  (toolbar badge **+**) keeps it in your vault.

The same rules as for the fill shortcut apply: https pages only, the vault
must be unlocked, and only a Match is used. Related and Unrelated items,
and anything in a frame of the page, need the popup. When the vault is
locked or the page has no Match, PassReach writes nothing and opens the
popup where the browser allows it, so you can unlock or choose.

In the **address bar**, type `pr`, a space and a few letters of an item's
name or site: up to five matching items are listed (only while the vault
is unlocked; names and sites only, never a secret). Choose one to open it
in the vault view; Enter without a choice opens the item list.

## The vault view

Open it from the popup menu (**Open vault**) or from the setup page
(**Open vault**). It also runs in the Chromium side panel / Firefox sidebar.
In Firefox you can also open the sidebar from **View > Sidebar > PassReach**,
and assign a shortcut to it under `about:addons` > gear menu > **Manage
Extension Shortcuts** ("Open the PassReach sidebar"). The sidebar icon shows
the lock state like the toolbar button.

- **Views** on the left: All, Favorites, Codes, Passkeys, Cards, Notes,
  Archive, Trash, followed by your most used tags (**All tags** shows the
  rest). Each empty view says what belongs there.
- **New** (above the list) creates an item of any type.
- **Sort by**: Name, Last used, Last modified.
- Select an item to see it: name and host, its tags, **Edit**, **Add to
  favorites**, **Archive**, **Duplicate**, **Addresses**, and **Sign-in**
  with username and password (**Copy**, **Show**, **Large type**). An item
  with a code shows the current code with the time left; a new code appears
  when the period ends. **Previous passwords** lists the passwords this item
  had before, each hidden until you choose **Show** or **Copy**.
- Each web address of an item has **Open** (a new tab).
- **Archive** keeps an item out of the way: it stays searchable and in the
  **Archive** view, but the extension never offers it for filling. **Take
  out of the archive** brings it back. **Duplicate** creates a copy named
  "(copy)" and opens it.
- **Tags**: in the edit form, type tags separated by commas. A slash makes
  folders: `work/clients` is the tag `clients` in the folder `work`. Type
  `#work` in the search line to list the folder with all its sub-tags.
- **Select** (above the list) starts bulk selection: click items to choose
  them, or **Select all**. Then **Archive** (or **Take out of the archive**
  in the Archive view), **Add tag**, **Remove tag** (removing a folder also
  removes its sub-tags) or **Move to trash**; in the Trash view
  **Restore**. **Done** or `Esc` ends the selection.
- **Empty trash** (in the Trash view) deletes every item in the trash for
  good on all devices, after a question.
- **New login** (from the popup's **Create login**, `+`, or `> new login`):
  name, addresses (**Add address**), fields (username, password, **Add
  field** of kind Text, Secret, Address, Email or One-time code), notes,
  **Save** or **Cancel**.
- A new item starts with **Type**: Login, Card, Note, Identity, Bank account,
  ID document, API access, SSH key, Wi-Fi, Software license or Custom. The
  form then shows that type's fields (addresses only for types that have
  them; hidden ones such as card number or PIN stay hidden). Every form also
  has **Tags** and the switch **Before showing or filling, ask me to confirm
  it is me**. Such an item asks for the master password before it gives a
  secret value, a code or an attachment, and also when you switch this off
  again. The answer holds for five minutes or until the vault locks.
- **Edit** opens the same form for an existing item. Each address has a
  **Match** choice: Same host (default), Same domain, Exact address, Starts
  with, Pattern, Never fill. A password field has **Generate** (the generator
  above, with **Use**). Hidden fields stay unchanged if you leave them empty. The
  item's **History** lists earlier versions with date, device and what
  changed (never values); the device keeps the last 10. **Restore** brings
  one back: the old content becomes a new version, attachments, passkeys and
  trash or archive state stay, and a replaced password goes into the
  password history.
- **Attachments** in the item view: **Attach file** encrypts a file (up to
  40 MiB in the extension; use `passreach attach add` for up to 100 MiB) and
  uploads it; each attachment shows its name and size with **Download**
  (decrypted into your downloads folder) and **Remove**. Attaching needs the
  server; a damaged download is refused.
- **Move to trash** (after a question) moves the item to **Trash**. In the
  trash the item has **Restore** and **Delete for good**; the latter asks
  first and cannot be undone on any device.

Other pages of the vault view, reachable from its **Menu**:

| Page | In the alpha |
|---|---|
| **Settings** | see below |
| **Generator** | the generator (password, passphrase, user name) with the list of values generated this session; see "The popup". |
| **Devices** | lists the devices of the account (name and platform; "This device" marks the current one). **Add a device** pairs a new one, **Rename device** gives this device a new name on all your devices, **Revoke device** removes one and shows which devices stay before anything changes; see [chapter 7](07-sync-and-devices.md#your-device-list). |
| **Health** | the password health report, see below. |
| **Check connection** (diagnosis) | checks the account's server step by step: reachable, secure connection, server identity against the pinned fingerprint, sign-in and the local vault copy, each with a check mark or what to do. The detailed diagnosis is `passreach doctor` in a terminal. |

### Health

**Menu → Health** checks the logins of your vault on this device. Nothing
is sent anywhere: there is no online lookup, and the list of sites that
offer one-time codes is built into PassReach. The page shows a score from 0
to 100 (the share of logins without a weak, reused or old password) and one
card per finding:

| Card | Which logins |
|---|---|
| **Weak** | the password is easy to guess: a common password or word, a keyboard row, a sequence, or too short for its characters (estimated below 50 bits) |
| **Reused** | the same password is used by more than one login |
| **Old** | the password has not changed for more than a year |
| **Without a second factor** | the login has an address but neither a one-time code nor a passkey |
| **Codes available** | of those, the site is known to offer one-time codes |
| **Without address** | the login has no address, so autofill cannot offer it |

Each card lists up to five logins (click one to open it) and a button for
the next sensible step, which opens the first login in the editor:
change its password (use the generator), set up a code, or add an address.
**Check again** recomputes the report after your changes. The same report
is available in the terminal as `passreach health`.

### Saving changes

Items you create or edit in the extension are first stored encrypted in the
browser and then sent to the server at once, by themselves. If the server
cannot be reached, the status line says "offline" with the number of waiting
changes, and the extension tries again, after a second at first, then with
longer pauses of up to a minute.

The button **Sync now** (the two arrows next to the status at the bottom of
the popup and the vault) or `> sync` in the popup syncs right away.

## Settings

Open them from the popup menu or the vault menu (**Settings**). In the alpha
the settings are kept on this device across restarts, with two exceptions:
**Never ask to save on** and **Equivalent domains** name web sites and live in
the extension's memory only until they can be stored encrypted.

| Setting | Choices | In the alpha |
|---|---|---|
| **Recovery code** (Security) | **Create a recovery code** / **Replace the recovery code**, **Remove the recovery code** | Shows whether a code is set up. Each action asks for the master password; a new code (`RC-` and 13 groups of 4) is shown once, write it down. Replacing makes the old code stop working. |
| **Security log** (Security) | **Show N more events** | The account's security events, newest first, with time and device name: devices added and revoked, master password changed, recovery code created, used or removed, keys rotated (from the verified account chain, the same on every device), and on this device emergency kit shown, secrets revealed, attachments opened and faulty account data found (with the device that wrote it). Shows the newest 50 at first. |
| **Master password** (Security) | **Change master password** | Asks for the current master password and the new one twice (at least 8 characters). Other devices unlock with the new one after their next sync; the emergency kit and the recovery code stay valid. You are asked whether somebody else could know the old one: with **Yes, or I am not sure** the [renewal of the keys](07-sync-and-devices.md#somebody-knows-the-old-master-password) follows at once. If the server does not answer, the change may still have taken effect: when unlocking, try the new password first, then the old one. |
| **Emergency kit** (Security) | **Show emergency kit**, then **Print emergency kit**, **Save emergency kit as a file**, **Hide** | Asks for the master password and shows the kit. Print opens a sheet with all parts of the kit and the browser's print dialog (which also offers "Save as PDF"); Save downloads a text file. Delete saved files once printed: they hold your Account Secret Key. The same two buttons work while you create an account. |
| **Key rotation** (Security) | **Rotate keys**, then **Print emergency kit**, **Save emergency kit as a file**, **New kit printed or saved** | Asks for the master password, replaces the account keys and re-encrypts every item, then shows the new emergency kit. Destroy the old kit once a new server backup is stored off the server; older backups open only with it. The rotation stays open until you confirm the new kit; until then every vault page shows a reminder that leads here. See [chapter 7](07-sync-and-devices.md#key-rotation). |
| **Lock after inactivity** | 1, 5, 15, 30, 60 minutes (default 15) | Applies at once. Activity means keys, clicks and scrolling in PassReach's own pages, its shortcuts and its context menu; an open page alone does not count. The vault also locks after the computer slept. The vault also locks at once when the operating system locks the screen. |
| **When the time is up** | "Lock, quick unlock stays possible" / "Lock, then only the master password unlocks" | Quick unlock does not exist yet; the vault simply locks. |
| **Clear the clipboard after** | 10, 30, 60, 120 seconds | Applied to every copy in the popup and the vault. |
| **Offer to save new logins** | "Yes: notice logins on all sites" / "Only after a fill by PassReach" | "Yes" asks for access to all sites and then watches for submitted logins on every page. |
| **Never ask to save on** | list of sites | Filled by **Never for this site** on a save offer. Not kept when the browser restarts. |
| **Equivalent domains** | groups of domains | Your own groups are not used by the fill rules yet; the built-in list is. Not kept when the browser restarts. |
| **Theme** | Like the system, Night, Paper | Kept across restarts. |
| **Language** | Like the browser, Deutsch, English | Kept across restarts; the page reloads to show the new language. Open popups pick it up the next time they open. |
| **Account ID**, **This device's ID** | shown, with copy | Useful for support and for the CLI (`passreach status` shows the same IDs). |
| **Server addresses** | the server's address, with **Save** | Saves the address the sign-in form starts with. |
| **Server fingerprint** | shown | The fingerprint pinned for this account. |
| **Data** | Import and export | **Import**: pick Bitwarden (JSON, also password-protected), CSV (Bitwarden, Chrome/Edge, Firefox) or PassReach (encrypted export `.prx`), choose the file, give the file's export password if it has one, then **Import**. The report shows how many items were created and how many were already in the vault (they are not imported again), and lists what was not taken over or was changed (titles and names only, never a secret). A wrong password or a changed file creates nothing. **Export encrypted**: enter your master password and an export password twice (at least 8 characters); the extension saves a `passreach-export-<date>.prx` file with every item, password history, passkeys and trash included, and names what is not in it, such as the content of attachments. The extension reads the file back, and so does `passreach import --passreach <file>`. Files over 32 MB, KeePass XML and the generic CSV column mapping are CLI only for now. |

## What each status means

The status line at the bottom of the popup and the vault view:

| Status | Meaning | What to do |
|---|---|---|
| **connected** | the server answers and its identity is the pinned one | nothing |
| **N pending** | N changes on this device have not reached the server yet | they are sent by themselves; if the number stays, press **Sync now** |
| **offline — N changes wait for the server** | the server cannot be reached and N changes are stored on this device | start the server; they are sent at the next sync |
| **N conflicts to check** | an item was changed on two devices at once | open the item named above the list and choose **Keep current value** or **Use other value** |
| **server asks for a pause — changes will be sent later** / **— N changes wait** | the server is there, but it got too many requests in a short time, for example because you unlocked many times in a row | nothing; PassReach tries again by itself, usually within a minute or a few; what you change waits on this device |
| **offline — changes will be sent later** | the server cannot be reached | start the server; pending changes stay stored and are sent by themselves once it is back. A restarted browser shows the account locked and unlocks offline from the stored data |
| **Server restored, waiting for your confirmation** | the server was restored from a backup and takes changes only after you have confirmed that no device is missing; what you change waits on this device | unlock PassReach once on each of your devices, then confirm on one of them under **Check connection** |
| **Sending the restored server what it is missing** | the restored server lacks data that this device has; it is sent again | nothing |
| **Server not trusted** / "Server responses are being rejected" | data from the server failed a check; PassReach does not take any of it | see [chapter 9](09-troubleshooting.md#server-trust-states); do not change anything, tell the server's operator |
| **removed from the account** | another device removed this one; it stays readable and no longer syncs | export, add the device again, import |
| **new keys are missing** | the keys of the account were changed, and this device does not have the new ones | export, sign in again with the newest emergency kit, import |
| **locked** | the vault is locked | unlock in the popup |
| **no account on this device yet** | the extension is not set up | sign in on the setup page |

During setup the status line may say "locked" although the vault is
unlocked; that is a cosmetic issue of the alpha.

## Permissions the extension asks for

| Permission | Why |
|---|---|
| `storage` | the theme, the language, the server address and this account's **Account Secret Key** (not encrypted; the vault itself is stored encrypted in the extension's database) |
| `contextMenus` | the entries in the right-click menu |
| `activeTab`, `scripting` | to fill the current tab after you click the button or use the shortcut; the fill script is injected only then, never into all pages |
| `idle` | to notice when the operating system locks the screen, so the vault locks with it; nothing else is read |
| `sidePanel` (Chromium) | the side panel |
| `clipboardWrite` | to clear a copied value from the clipboard after the set time, also when the popup is closed |
| `offscreen` (Chromium) | the hidden extension document that holds the clipboard timer (it closes itself after clearing) |
| optional host access (`https://*/*`, `http://*/*`) | asked for at sign-in, pairing, sign-up and recovery, for your server's address only (**Check connection** offers **Allow access** if it is missing later); for all sites only when you turn on "Offer to save new logins" |
| `http://127.0.0.1/*` and `https://*/*` at install | only in builds with `PR_DEV_HOSTS=1` |

The extension declares no content scripts for all pages and no resources
that web pages can load. With "Offer to save new logins" on, it registers
its capture script for all pages at run time; the script only reports a
submitted login to the extension and adds nothing to the page.

The keys that open your vault exist only in the memory of its background while
the vault is unlocked. On disk are the encrypted vault, this device's keys
(sealed; opening them takes the master password and the Account Secret Key)
and the Account Secret Key itself in plain form.
