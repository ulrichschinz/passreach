// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Login-form detection and filling for the content script (E-05, sprint
// cut). Self-contained (no imports), so tests can load it into a page as
// it is. Scope: simple login forms (one username/email field and one
// password field) and the steps of a two-step login (only the username or
// only the password visible). Only visible, enabled, editable fields of
// the frame the script runs in are considered; hidden fields are never
// filled (a page could otherwise collect values the user never sees).

export interface LoginFields {
  username: HTMLInputElement | undefined;
  password: HTMLInputElement | undefined;
}

const TEXTLIKE = new Set(["text", "email", "tel", ""]);
const USER_HINT = /user|e-?mail|login|account|konto|benutzer|kennung|anmelde|nutzer|identifier|\bid\b|kunden/i;
const NOT_USER_HINT = /search|suche|query|\bq\b|otp|one-?time|code|tan\b|captcha|coupon|gutschein|plz|zip|phone-?verif|vorname|nachname|first|last|name-?given|family|street|strasse|city|stadt/i;
const NEW_PW_HINT = /new|neu|confirm|repeat|wiederhol|bestätig|again|register|signup|create/i;
const CURRENT_PW_HINT = /\bold|^old|alt(es)?\b|bisher|current|aktuell|\bcur|existing|derzeit/i;

/** The parent element, crossing out of an open shadow root to its host. */
function up(n: Element): Element | null {
  if (n.parentElement !== null) return n.parentElement;
  const p = n.parentNode;
  return p !== null && p.nodeType === 11 && "host" in p ? (p as ShadowRoot).host : null;
}

const styleOf = (n: Element): CSSStyleDeclaration => (n.ownerDocument.defaultView ?? window).getComputedStyle(n);

/** Whether the user can see and edit this input. */
export function usable(el: HTMLInputElement): boolean {
  if (el.disabled || el.readOnly) return false;
  if (el.type === "hidden") return false;
  if (el.getClientRects().length === 0) return false;
  const r = el.getBoundingClientRect();
  if (r.width < 2 || r.height < 2) return false;
  // Walk up: visibility/opacity tricks on any ancestor hide the field.
  for (let n: Element | null = el; n !== null; n = up(n)) {
    const cs = styleOf(n);
    if (cs.visibility === "hidden" || cs.visibility === "collapse" || cs.display === "none") return false;
    if (Number(cs.opacity) < 0.1) return false;
  }
  // Off-screen (moved far outside the document).
  if (r.right < -1000 || r.bottom < -1000) return false;
  // Clipped away by an ancestor with overflow other than visible.
  for (let n = up(el); n !== null; n = up(n)) {
    const cs = styleOf(n);
    if (cs.overflowX === "visible" && cs.overflowY === "visible") continue;
    const b = n.getBoundingClientRect();
    const w = Math.min(r.right, b.right) - Math.max(r.left, b.left);
    const h = Math.min(r.bottom, b.bottom) - Math.max(r.top, b.top);
    if (w < 2 || h < 2) return false;
  }
  // Covered (an overlay, a modal dialog or popover in the top layer): the
  // point in the middle of the field must hit the field. Only checkable
  // inside the viewport; a field scrolled out of view counts as visible.
  const x = r.left + r.width / 2;
  const y = r.top + r.height / 2;
  const view = el.ownerDocument.defaultView;
  if (view !== null && x >= 0 && y >= 0 && x < view.innerWidth && y < view.innerHeight) {
    // Inside a shadow tree the document answers with the host: ask the
    // field's own root (a ShadowRoot has elementFromPoint too).
    const root = el.getRootNode() as Document | ShadowRoot;
    const hit = typeof root.elementFromPoint === "function" ? root.elementFromPoint(x, y) : el.ownerDocument.elementFromPoint(x, y);
    if (hit !== null && hit !== el && !el.contains(hit)) {
      // A label drawn over its own field (floating labels) is fine.
      const labels = el.labels === null ? [] : Array.from(el.labels);
      if (!labels.some((l) => l === hit || l.contains(hit))) return false;
    }
  }
  return true;
}

// Prototype accessors: a page can shadow form properties by naming fields
// "querySelectorAll", "elements" … (DOM clobbering).
// eslint-disable-next-line @typescript-eslint/unbound-method, @typescript-eslint/no-deprecated -- called through Reflect.apply with the right `this`; the deprecation is one overload
const protoQueryAll = Document.prototype.querySelectorAll;
// eslint-disable-next-line @typescript-eslint/unbound-method, @typescript-eslint/no-deprecated -- as above
const elementQueryAll = Element.prototype.querySelectorAll;
// eslint-disable-next-line @typescript-eslint/unbound-method -- as above
const elementGetAttribute = Element.prototype.getAttribute;
// eslint-disable-next-line @typescript-eslint/unbound-method -- as above
const elementClosest = Element.prototype.closest;
const formOf = (el: HTMLInputElement): HTMLFormElement | null =>
  (Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "form")?.get?.call(el) as HTMLFormElement | null | undefined) ?? null;

function hints(el: HTMLInputElement): string {
  const label = el.labels !== null ? Array.from(el.labels, (l) => l.textContent).join(" ") : "";
  return [el.name, el.id, el.getAttribute("placeholder") ?? "", el.getAttribute("aria-label") ?? "", label].join(" ");
}

function autocompleteTokens(el: HTMLInputElement): string[] {
  return (el.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).filter((t) => t !== "");
}

function isOneTimeCode(el: HTMLInputElement): boolean {
  return autocompleteTokens(el).includes("one-time-code");
}

function isPasswordField(el: HTMLInputElement): boolean {
  if (el.type !== "password" || /cvv|cvc|\btan\b/i.test(`${el.name} ${el.id}`)) return false;
  // A card security code in a password box is no credential (ADR 0203).
  if (autocompleteTokens(el).some((t) => t.startsWith("cc-"))) return false;
  // A one-time code in a password box is short; pages also misuse the
  // token on real password fields, so the token alone does not exclude.
  if (isOneTimeCode(el) && el.maxLength > 0 && el.maxLength <= 8) return false;
  return true;
}

function pwHints(el: HTMLInputElement): string {
  return hints(el);
}

function isNewPassword(el: HTMLInputElement): boolean {
  // What the field says it asks for beats the autocomplete token, which
  // pages get wrong (old and new swapped) more often than their labels.
  const h = pwHints(el);
  if (CURRENT_PW_HINT.test(h)) return false;
  if (NEW_PW_HINT.test(h)) return true;
  const ac = autocompleteTokens(el);
  if (ac.includes("current-password")) return false;
  return ac.includes("new-password");
}

function userScore(el: HTMLInputElement): number {
  if (!TEXTLIKE.has(el.type)) return -1;
  if (isOneTimeCode(el)) return -1;
  const ac = autocompleteTokens(el);
  if (ac.includes("off") && ac.length > 1) return -1;
  if (ac.includes("username")) return 10;
  if (ac.includes("email")) return 8;
  if (ac.some((t) => t.startsWith("cc-") || t === "one-time-code" || t.startsWith("address") || t === "postal-code" || t === "given-name" || t === "family-name" || t === "name")) return -1;
  const h = hints(el);
  if (el.type === "search" || NOT_USER_HINT.test(`${el.name} ${el.id}`)) return -1;
  if (el.type === "email") return 7;
  if (USER_HINT.test(h)) return 5;
  return 1;
}

// Realm-independent checks: documents of same-origin iframes come from
// another realm, where `instanceof Document` is false.
const isDoc = (n: Node): n is Document => n.nodeType === 9;
const isInput = (n: Element): n is HTMLInputElement => n.localName === "input" && n.namespaceURI === "http://www.w3.org/1999/xhtml";

function queryAll(root: Document | Element | ShadowRoot, selector: string): Element[] {
  if (root.nodeType === 11) return Array.from((root as ShadowRoot).querySelectorAll(selector));
  return Array.from((isDoc(root) ? Reflect.apply(protoQueryAll, root, [selector]) : Reflect.apply(elementQueryAll, root, [selector])) as NodeListOf<Element>);
}

const MAX_SHADOW_DEPTH = 8;

/**
 * A closed shadow root, through the extension-only APIs (Chromium
 * `chrome.dom.openOrClosedShadowRoot`, Firefox `openOrClosedShadowRoot`).
 * Pages cannot call them; in a plain page (tests) closed roots stay closed.
 */
function closedRoot(el: Element): ShadowRoot | null {
  const dom = (globalThis as { chrome?: { dom?: { openOrClosedShadowRoot?: (e: Element) => ShadowRoot | null } } }).chrome?.dom;
  try {
    if (typeof dom?.openOrClosedShadowRoot === "function") return dom.openOrClosedShadowRoot(el);
    const ff = (el as Element & { openOrClosedShadowRoot?: () => ShadowRoot | null }).openOrClosedShadowRoot;
    if (typeof ff === "function") return ff.call(el);
  } catch {
    return null;
  }
  return null;
}
// Through the prototypes: a form's named fields can clobber `matches` and `shadowRoot`.
// eslint-disable-next-line @typescript-eslint/unbound-method -- applied with the element as `this`
const elementMatches = Element.prototype.matches;
// eslint-disable-next-line @typescript-eslint/unbound-method -- applied with the element as `this`
const shadowRootGetter = Object.getOwnPropertyDescriptor(Element.prototype, "shadowRoot")?.get;

/**
 * Matches of `selector` in document order, including those inside open
 * shadow roots (nested, up to a fixed depth). Closed shadow roots stay
 * closed: the page chose to hide them.
 */
function deepQuery(root: Document | Element | ShadowRoot, selector: string, depth = 0): Element[] {
  const out: Element[] = [];
  for (const el of queryAll(root, `${selector}, *`)) {
    if (Reflect.apply(elementMatches, el, [selector])) out.push(el);
    const sr = ((shadowRootGetter === undefined ? null : Reflect.apply(shadowRootGetter, el, [])) as ShadowRoot | null) ?? closedRoot(el);
    if (sr !== null && depth < MAX_SHADOW_DEPTH) out.push(...deepQuery(sr, selector, depth + 1));
  }
  return out;
}

function inputsOf(root: Document | HTMLFormElement): HTMLInputElement[] {
  return deepQuery(root, "input").filter(isInput).filter(usable);
}

/** The username field that belongs to `password`: the best candidate before it in its form (or the document). */
function usernameFor(password: HTMLInputElement, doc: Document): HTMLInputElement | undefined {
  const scope = formOf(password) ?? doc;
  const all = inputsOf(scope);
  const at = all.indexOf(password);
  const before = at < 0 ? all : all.slice(0, at);
  let best: HTMLInputElement | undefined;
  let bestScore = 0;
  // Nearest preceding candidate wins on equal score.
  for (const el of before) {
    const s = userScore(el);
    if (s > 0 && s >= bestScore) {
      best = el;
      bestScore = s;
    }
  }
  return best;
}

const LOGIN_WORDS = /anmeld|einlogg|login|log in|sign in|signin|weiter|next|continue|fortfahren/i;
const NOT_LOGIN_WORDS = /newsletter|abonn|subscribe|such|search|gutschein|coupon|kontakt|contact|registrier|sign up|signup|konto anlegen|create account/i;

/**
 * Step one of a two-step login: a form with exactly one text field, no
 * other text-like field (a PIN shown as masked text would be one), and
 * words of a login on it, none of a newsletter, search or sign-up.
 */
function loginStep(form: HTMLFormElement): boolean {
  const fields = inputsOf(form).filter((x) => x.type !== "checkbox" && x.type !== "radio" && x.type !== "submit" && x.type !== "button" && x.type !== "image" && x.type !== "reset");
  if (fields.length !== 1) return false;
  const text = formWords(form);
  return LOGIN_WORDS.test(text) && !NOT_LOGIN_WORDS.test(text);
}

/** What a form says about itself: its attributes, buttons, labels and nearest heading; links ("Create account") do not count. */
function formWords(scope: HTMLFormElement | Document): string {
  const parts = Array.from(deepQuery(scope, "button, input[type=submit], label, legend"), (n) => (isInput(n) ? n.value : n.textContent));
  if (isDoc(scope)) return `${parts.join(" ")} ${scope.querySelector("h1, h2")?.textContent ?? ""} ${scope.title}`;
  const attrs = ["action", "id", "name", "aria-label"].map((a) => Reflect.apply(elementGetAttribute, scope, [a]) ?? "");
  const box = Reflect.apply(elementClosest, scope, ["section, main, article, div"]) as Element | null;
  const heading = box?.querySelector("h1, h2, h3")?.textContent ?? "";
  return `${attrs.join(" ")} ${parts.join(" ")} ${heading}`;
}

const STRONG_LOGIN_WORDS = /anmelden|einlogg|\blog ?in\b|sign ?in/i;
const SIGNUP_WORDS = /registrier|sign ?up|konto anlegen|konto erstellen|create (an |your )?account|\bjoin\b|beitreten|mitglied werden/i;

/**
 * A login form whose password field carries `autocomplete="new-password"`
 * (pages do that to keep browsers from filling, e.g. all-inkl.com): the
 * only password field of its form, with a username field before it, in a
 * form that speaks of signing in and not of signing up, and nothing on the
 * field itself says "new" or "repeat". Used only when the page has no
 * current-password field.
 */
function mislabelledLogin(password: HTMLInputElement, passwords: readonly HTMLInputElement[], doc: Document): boolean {
  const form = formOf(password);
  if (form === null || NEW_PW_HINT.test(pwHints(password))) return false;
  if (passwords.some((p) => p !== password && formOf(p) === form)) return false;
  if (usernameFor(password, doc) === undefined) return false;
  const words = formWords(form);
  return STRONG_LOGIN_WORDS.test(words) && !SIGNUP_WORDS.test(words);
}

/** Finds the login fields of a document. */
export function detect(doc: Document): LoginFields {
  const visible = inputsOf(doc);
  const passwords = visible.filter(isPasswordField);
  if (passwords.length > 0) {
    // Prefer a current-password field; a form with only new-password
    // fields (sign-up) still gets the first one, the user asked to fill.
    // Only new-password fields: a sign-up form. Not a login; filling
    // there is the generator's job (later package).
    const current = passwords.filter((p) => !isNewPassword(p));
    const password = current[0] ?? passwords.find((p) => mislabelledLogin(p, passwords, doc));
    if (password === undefined) return { username: undefined, password: undefined };
    const scope = formOf(password) ?? doc;
    const words = formWords(scope);
    if (SIGNUP_WORDS.test(words) && !STRONG_LOGIN_WORDS.test(words)) return { username: undefined, password: undefined };
    // Several password fields in the form: a change-password or profile
    // form. Only the current password is filled, never a name field there.
    const siblings = passwords.filter((p) => formOf(p) === formOf(password));
    return { username: siblings.length > 1 ? undefined : usernameFor(password, doc), password };
  }
  // Step one of a two-step login: one username-like field, no password.
  let best: HTMLInputElement | undefined;
  let bestScore = 4; // needs a real hint (username/email), not just "a text field"
  for (const el of visible) {
    const s = userScore(el);
    // Without a password field only a field that says it is the username,
    // or the single text field of its form (step one of a two-step login),
    // is taken: a newsletter or billing e-mail field is no login.
    const form = formOf(el);
    if (form === null || !loginStep(form)) continue;
    if (s > bestScore) {
      best = el;
      bestScore = s;
    }
  }
  return { username: best, password: undefined };
}

/** Writes a value the way a typing user would, so framework-bound inputs notice it. */
export function setValue(el: HTMLInputElement, value: string): void {
  el.focus();
  // The prototype's setter, not the element's own: a framework (React)
  // that shadows `value` on the element would otherwise miss the change.
  const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
  // eslint-disable-next-line @typescript-eslint/unbound-method -- applied with the element as `this`
  if (descriptor?.set !== undefined) Reflect.apply(descriptor.set, el, [value]);
  else el.value = value;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
}

// Read through the prototypes: named forms can clobber `document.URL`,
// `document.baseURI` and `document.querySelectorAll` (x-clobbering).
// eslint-disable-next-line @typescript-eslint/unbound-method -- applied with the document as `this`
const documentUrl = Object.getOwnPropertyDescriptor(Document.prototype, "URL")?.get;
// eslint-disable-next-line @typescript-eslint/unbound-method -- applied with the document as `this`
const nodeBaseUri = Object.getOwnPropertyDescriptor(Node.prototype, "baseURI")?.get;
function docUrl(doc: Document): string {
  return documentUrl === undefined ? "about:invalid" : (Reflect.apply(documentUrl, doc, []) as string);
}

/** The origin of `url` resolved against the document, or "invalid". */
function originAt(doc: Document, url: string): string {
  try {
    const base = nodeBaseUri === undefined ? docUrl(doc) : (Reflect.apply(nodeBaseUri, doc, []) as string);
    return new URL(url, base).origin;
  } catch {
    return "invalid";
  }
}

/**
 * The origins other than the page's own that the form of `field` would send
 * the filled values to (ADR 0205, ADR 0692): the form's `action` and the
 * `formaction` of every submit button of the form (also buttons outside it
 * via `form=`). Attributes are read with the prototype's getAttribute, so
 * a page cannot shadow them. Empty when the field has no form.
 */
export function foreignTargets(doc: Document, field: HTMLInputElement, pageOrigin?: string): string[] {
  const form = formOf(field);
  if (form === null) return [];
  // In a same-origin frame (srcdoc too) the top page's origin counts.
  const own = pageOrigin ?? originAt(doc, docUrl(doc));
  const attr = (el: Element, name: string): string | null => Reflect.apply(elementGetAttribute, el, [name]);
  const targets: string[] = [];
  const action = attr(form, "action");
  targets.push(action === null || action.trim() === "" ? docUrl(doc) : action);
  const id = attr(form, "id");
  const buttons = Array.from(queryAll(doc, "button, input[type=submit], input[type=image]")).filter((b) => {
    const owner = attr(b, "form");
    return owner !== null && id !== null ? owner === id : Reflect.apply(elementClosest, b, ["form"]) === form;
  });
  for (const b of buttons) {
    if (b.localName === "button" && (b as HTMLButtonElement).type !== "submit") continue;
    const fa = attr(b, "formaction");
    if (fa !== null && fa.trim() !== "") targets.push(fa);
  }
  const out: string[] = [];
  for (const t of targets) {
    const o = originAt(doc, t);
    if (o !== own && !sameSiteHttps(own, o) && !out.includes(o)) out.push(o);
  }
  return out;
}

/** An https target on the page's own site (last two host labels, as the background's stand-in matcher) needs no confirmation (ADR 0205). */
function sameSiteHttps(own: string, target: string): boolean {
  try {
    const a = new URL(own);
    const b = new URL(target);
    if (a.protocol !== "https:" || b.protocol !== "https:") return false;
    const site = (h: string) => h.toLowerCase().split(".").slice(-2).join(".");
    return site(a.hostname) === site(b.hostname);
  } catch {
    return false;
  }
}

/**
 * Detects and fills; returns which fields were written. Fails closed: when
 * the login form would submit to another origin, nothing is written and the
 * foreign origins are returned in `blocked` (the confirmation that names
 * them is a later package).
 */
export function fillDocument(top: Document, username: string | undefined, password: string | undefined): { username: boolean; password: boolean; blocked?: string[]; frame?: string } {
  // The top document first; when it has no login fields, the first
  // same-origin iframe that has them (one level of frames per step).
  let doc = top;
  let f = detect(top);
  let framed = false;
  if (f.username === undefined && f.password === undefined) {
    for (const d of sameOriginFrames(top)) {
      const g = detect(d);
      if (g.username !== undefined || g.password !== undefined) {
        doc = d;
        f = g;
        framed = true;
        break;
      }
    }
  }
  const out = { username: false, password: false };
  const pageOrigin = framed ? originAt(top, docUrl(top)) : undefined;
  const blocked = [f.password, f.username].flatMap((el) => (el === undefined ? [] : foreignTargets(doc, el, pageOrigin)));
  if (blocked.length > 0) return { ...out, blocked: Array.from(new Set(blocked)) };
  if (f.username !== undefined && username !== undefined && username !== "") {
    setValue(f.username, username);
    out.username = true;
  }
  if (f.password !== undefined && password !== undefined && password !== "") {
    setValue(f.password, password);
    out.password = true;
    guardType(f.password, f.username);
  }
  return framed ? { ...out, frame: "same-origin" } : out;
}

/**
 * The new-password fields of a sign-up or change-password form (07 §4.4
 * "Generieren und speichern"): fields that say they want a new password,
 * else every password field of a sign-up form; in a change-password form
 * the fields after the current one. At most two (new and repeat), in the
 * same form as the first.
 */
export function newPasswordFields(doc: Document): HTMLInputElement[] {
  const passwords = inputsOf(doc).filter(isPasswordField);
  let fresh = passwords.filter(isNewPassword);
  if (fresh.length === 0) {
    const first = passwords[0];
    if (first === undefined) return [];
    const form = formOf(first);
    const same = passwords.filter((p) => formOf(p) === form);
    const words = formWords(form ?? doc);
    if (SIGNUP_WORDS.test(words) && !STRONG_LOGIN_WORDS.test(words)) fresh = same;
    else if (same.length >= 3) fresh = same.slice(1);
  }
  const head = fresh[0];
  if (head === undefined) return [];
  return fresh.filter((p) => formOf(p) === formOf(head)).slice(0, 2);
}

/**
 * Fills a generated password into the new-password fields of the top
 * document (07 §4.4). Answers how many fields took it, and the user name
 * the user typed into that form, if any, for the saved login. Nothing is
 * filled when the form would submit to another origin.
 */
export function fillNewPassword(doc: Document, password: string): { filled: number; username?: string; blocked?: string[] } {
  const fields = newPasswordFields(doc);
  const head = fields[0];
  if (head === undefined || password === "") return { filled: 0 };
  const user = usernameFor(head, doc);
  const blocked = [head, ...(user === undefined ? [] : [user])].flatMap((el) => foreignTargets(doc, el));
  if (blocked.length > 0) return { filled: 0, blocked: Array.from(new Set(blocked)) };
  for (const f of fields) setValue(f, password);
  guardType(head, user);
  const name = user?.value.trim() ?? "";
  return name === "" ? { filled: fields.length } : { filled: fields.length, username: name };
}

/** Whether the iframe element itself is visible (not hidden, tiny, transparent or covered). */
function frameVisible(frame: HTMLIFrameElement): boolean {
  if (frame.getClientRects().length === 0) return false;
  const r = frame.getBoundingClientRect();
  if (r.width < 20 || r.height < 10) return false;
  for (let n: Element | null = frame; n !== null; n = up(n)) {
    const cs = styleOf(n);
    if (cs.visibility === "hidden" || cs.display === "none" || Number(cs.opacity) < 0.1) return false;
  }
  const x = r.left + r.width / 2;
  const y = r.top + r.height / 2;
  const view = frame.ownerDocument.defaultView;
  if (view !== null && x >= 0 && y >= 0 && x < view.innerWidth && y < view.innerHeight) {
    const hit = (frame.getRootNode() as Document | ShadowRoot).elementFromPoint(x, y);
    if (hit !== null && hit !== frame) return false;
  }
  return true;
}

/**
 * Documents of visible iframes with the same origin as `top` (also inside
 * open shadow roots). Sandboxed frames (opaque origin, or sandbox without
 * allow-same-origin) and cross-origin frames are never entered: those need
 * the explicit confirmation that names the host.
 */
export function sameOriginFrames(top: Document): Document[] {
  const own = originAt(top, docUrl(top));
  const out: Document[] = [];
  for (const el of deepQuery(top, "iframe, frame")) {
    const frame = el as HTMLIFrameElement;
    if (frame.hasAttribute("sandbox")) continue;
    if (!frameVisible(frame)) continue;
    let d: Document | null;
    try {
      d = frame.contentDocument;
    } catch {
      d = null;
    }
    // contentDocument is null for a cross-origin frame: the browser's own
    // same-origin check. On top: its URL's origin must be ours, or it is an
    // about:srcdoc / about:blank frame, which inherits ours.
    if (d === null || own === "null" || own === "invalid") continue;
    const url = docUrl(d);
    if (originAt(d, url) !== own && url !== "about:srcdoc" && url !== "about:blank") continue;
    out.push(d);
  }
  return out;
}

/** Origins of visible cross-origin iframes (not sandboxed) on the page: the hosts a confirmation would have to name. */
export function crossOriginFrames(top: Document): string[] {
  const own = originAt(top, docUrl(top));
  const out: string[] = [];
  for (const el of deepQuery(top, "iframe, frame")) {
    const frame = el as HTMLIFrameElement;
    if (frame.hasAttribute("sandbox") || !frameVisible(frame)) continue;
    const src = frame.getAttribute("src") ?? "";
    if (src === "") continue;
    const o = originAt(top, src);
    if (o === own || o === "invalid" || o === "null" || !/^https?:/.test(o) || out.includes(o)) continue;
    out.push(o);
  }
  return out;
}

/**
 * A page that turns the filled password field into a text field (or
 * another type) after the fill would show or read the password as text
 * (ADR 0207: a password goes only into type=password). For 10 s after a
 * fill, such a change clears the filled values again.
 */
function guardType(password: HTMLInputElement, username: HTMLInputElement | undefined): void {
  const clear = () => {
    setValue(password, "");
    if (username !== undefined) setValue(username, "");
  };
  const check = () => {
    if (password.type !== "password") {
      clear();
      observer.disconnect();
    }
  };
  const observer = new MutationObserver(check);
  observer.observe(password, { attributes: true, attributeFilter: ["type"] });
  setTimeout(() => {
    observer.disconnect();
  }, 10_000);
  check();
}

// --- One-time-code fields (TOTP step after a login) ---

const OTP_HINT = /one-time|otp|totp|2fa|mfa|two-factor|verification|verif|auth(entication)?[-_ ]?code|security[-_ ]?code|sicherheitscode|bestätigungscode|einmal|token|pin\b|code\b/i;
const OTP_EXCLUDE = /zip|postal|plz|phone|telefon|search|suche|coupon|gutschein|promo|captcha|card|karte|cvc|cvv/i;

function otpText(el: HTMLInputElement): string {
  const label = el.labels !== null ? Array.from(el.labels).map((l) => l.textContent).join(" ") : "";
  return [el.name, el.id, el.placeholder, el.getAttribute("aria-label") ?? "", label].join(" ");
}

/**
 * The visible input(s) for a one-time code: either one field (autocomplete
 * one-time-code, or a name/label hint with a code-like type) or a row of
 * single-digit boxes (maxlength 1, 4 to 8 of them in one form). Empty when
 * the page shows no such field or when it also shows a password field (a
 * login step, not a code step).
 */
export function detectOtp(doc: Document): HTMLInputElement[] {
  const inputs = inputsOf(doc);
  if (inputs.some((i) => i.type === "password")) return [];
  const codeType = (i: HTMLInputElement): boolean => ["text", "tel", "number", ""].includes(i.type);
  const candidates = inputs.filter(codeType);
  // Digit boxes: consecutive maxlength=1 numeric inputs in the same form/parent.
  const digits = candidates.filter((i) => i.maxLength === 1);
  if (digits.length >= 4 && digits.length <= 8) {
    const root = digits[0]?.form ?? digits[0]?.closest("fieldset, div, section");
    if (root !== null && root !== undefined && digits.every((d) => root.contains(d))) return digits;
  }
  const marked = candidates.find((i) => (i.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).includes("one-time-code"));
  if (marked !== undefined) return [marked];
  const hinted = candidates.find((i) => {
    const t = otpText(i);
    return OTP_HINT.test(t) && !OTP_EXCLUDE.test(t) && (i.maxLength <= 0 || (i.maxLength >= 4 && i.maxLength <= 10));
  });
  return hinted !== undefined ? [hinted] : [];
}

/** Fills a code into the detected one-time-code field(s). False when the page has none. */
export function fillOtp(doc: Document, code: string): boolean {
  if (!/^[0-9A-Za-z]{4,10}$/.test(code)) return false;
  const fields = detectOtp(doc);
  if (fields.length === 0) return false;
  if (fields.length === 1) {
    const f = fields[0];
    if (f === undefined) return false;
    setValue(f, code);
    return true;
  }
  if (fields.length !== code.length) return false;
  fields.forEach((f, i) => { setValue(f, code.charAt(i)); });
  return true;
}

// --- Save new logins (E-06, SCR-03 option B) ---------------------------------

// eslint-disable-next-line @typescript-eslint/unbound-method -- captured before the page can replace it, called with .call
const valueGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.get;
const valueOf = (el: HTMLInputElement): string => (valueGetter !== undefined ? String(valueGetter.call(el) as unknown) : el.value);

/** What a submitted form gives the save prompt: never compared with the vault here. */
export interface CapturedForm {
  /** The username typed (or left from a fill); undefined when the form has none. */
  username: string | undefined;
  /** The password to save: the new one in a change-password or sign-up form. Empty: nothing to save (a username step). */
  password: string;
  /** "step": only a username (step one of a two-step login), carried to the next step. */
  kind: "login" | "change" | "signup" | "step";
  /** In a change-password form: the current password, which identifies the item to update. */
  current?: string;
}

/**
 * The login a form submission carries (spec/protocol.md §13, item 5):
 * a login form (username and password), a form with exactly one password
 * field and no username (sudo, profile), a change-password form (the new
 * password, no username) or a sign-up form (the new password and its
 * username). `scope` is the submitted form, or the document for a page
 * without one. Undefined when nothing is worth a prompt.
 */
export function captureLogin(doc: Document, scope: HTMLFormElement | Document): CapturedForm | undefined {
  const inputs = inputsOf(scope);
  // A payment form (card fields): a short code in a password box there is no credential (ADR 0203).
  if (inputs.some((el) => autocompleteTokens(el).some((t) => t.startsWith("cc-")) || /card|karte|kreditkart|ccnum/i.test(`${el.name} ${el.id}`))) return undefined;
  // A box for at most four characters is a card code or a short PIN, not a password to save.
  const allPasswords = inputs.filter(isPasswordField).filter((p) => !(p.maxLength > 0 && p.maxLength <= 4));
  const passwords = allPasswords.filter((p) => valueOf(p) !== "");
  const userText = (el: HTMLInputElement | undefined): string | undefined => {
    const v = el === undefined ? "" : valueOf(el).trim();
    return v === "" ? undefined : v;
  };
  if (passwords.length === 0) {
    // Step one of a two-step login: the username is carried to step two.
    const step = detect(doc).username;
    if (step === undefined || (scope instanceof HTMLFormElement && formOf(step) !== scope)) return undefined;
    const username = userText(step);
    return username === undefined ? undefined : { username, password: "", kind: "step" };
  }
  const fresh = passwords.filter(isNewPassword);
  const current = passwords.filter((p) => !isNewPassword(p));
  const first = fresh[0];
  if (first !== undefined) {
    // Confirmation fields must agree; a mismatch is no submission worth saving.
    if (fresh.some((p) => valueOf(p) !== valueOf(first))) return undefined;
    const now = current[0];
    if (now !== undefined) return { username: undefined, password: valueOf(first), kind: "change", current: valueOf(now) };
    return { username: userText(usernameFor(first, doc)), password: valueOf(first), kind: "signup" };
  }
  const password = current[0];
  if (password === undefined) return undefined;
  // Several current-password fields: no login form we understand.
  if (current.length > 1) return undefined;
  // A profile or change-password form whose new-password fields stay
  // empty: the current password alone, no username (protocol §13 item 5).
  if (allPasswords.some(isNewPassword)) return { username: undefined, password: valueOf(password), kind: "login" };
  return { username: userText(usernameFor(password, doc)), password: valueOf(password), kind: "login" };
}
