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
  /** A form that may want a new password (registration, reset): filled only after the user was asked. */
  unsure?: { username: HTMLInputElement | undefined; password: HTMLInputElement };
  /** The page's only password form deletes or closes something, and the user did not start in it (ADR 0204). */
  destructive?: true;
}

/** What the background and the user allowed for one fill. */
export interface FillOptions {
  /** Foreign origins the form may submit to: the background found them on the page's own site (Public Suffix List). */
  targets?: readonly string[];
  /** The user said that the stored password belongs into this form although it looks like a new one. */
  anyForm?: boolean;
}

const TEXTLIKE = new Set(["text", "email", "tel", ""]);
const USER_HINT = /user|e-?mail|login|account|konto|benutzer|kennung|anmelde|nutzer|identifier|\bid\b|kunden/i;
const NOT_USER_HINT = /search|suche|query|\bq\b|otp|one-?time|code|tan\b|captcha|coupon|gutschein|plz|zip|phone-?verif|vorname|nachname|first|last|name-?given|family|street|strasse|city|stadt/i;
const NEW_PW_HINT = /new|neu|confirm|repeat|wiederhol|bestätig|again|register|signup|create/i;
const CURRENT_PW_HINT = /\bold|^old|alt(es)?\b|bisher|current|aktuell|\bcur|existing|derzeit/i;

// Through the prototype: a field named "parentNode" would shadow it on its form.
// eslint-disable-next-line @typescript-eslint/unbound-method -- applied with the node as `this`
const parentNodeGetter = Object.getOwnPropertyDescriptor(Node.prototype, "parentNode")?.get;

/** The parent element, crossing out of an open shadow root to its host. */
function up(n: Element): Element | null {
  const p = (parentNodeGetter === undefined ? null : Reflect.apply(parentNodeGetter, n, [])) as Node | null;
  if (p === null) return null;
  if (p.nodeType === 11 && "host" in p) return (p as ShadowRoot).host;
  return p.nodeType === 1 ? (p as Element) : null;
}

const styleOf = (n: Element): CSSStyleDeclaration => (n.ownerDocument.defaultView ?? window).getComputedStyle(n);

/** Whether the user can see and edit this input. */
export function usable(el: HTMLInputElement): boolean {
  if (el.disabled || el.readOnly) return false;
  if (el.type === "hidden") return false;
  if (el.getClientRects().length === 0) return false;
  const r = el.getBoundingClientRect();
  if (r.width < 2 || r.height < 2) return false;
  if (transparent(el) || unreachable(el, r)) return false;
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
  return !paintedOver(el, r);
}

/** The share of light an element's own `opacity` and `filter: opacity()` let through. */
function ownOpacity(cs: CSSStyleDeclaration): number {
  let o = Number(cs.opacity);
  for (const m of cs.filter.matchAll(/opacity\(([\d.]+)(%?)\)/g)) o *= Number(m[1]) / (m[2] === "%" ? 100 : 1);
  return o;
}

/** Hidden by `visibility`, `display`, or an opacity that all ancestors together bring near zero. */
function transparent(el: Element): boolean {
  let seen = 1;
  for (let n: Element | null = el; n !== null; n = up(n)) {
    const cs = styleOf(n);
    if (cs.visibility === "hidden" || cs.visibility === "collapse" || cs.display === "none") return true;
    seen *= ownOpacity(cs);
    if (seen < 0.1) return true;
  }
  return false;
}

/** Off-screen where no scrolling leads: left of or above the document, or outside the window in a fixed box. */
function unreachable(el: Element, r: DOMRect): boolean {
  const view = el.ownerDocument.defaultView;
  const root = el.ownerDocument.documentElement;
  if (view === null) return true;
  for (let n: Element | null = el; n !== null; n = up(n)) {
    if (styleOf(n).position === "fixed") return r.right < 2 || r.bottom < 2 || r.left > view.innerWidth - 2 || r.top > view.innerHeight - 2;
  }
  // A right-to-left document scrolls to the left of its origin.
  const left = styleOf(root).direction === "rtl" ? root.clientWidth - root.scrollWidth : 0;
  return r.right + view.scrollX < left + 2 || r.bottom + view.scrollY < 2;
}

// --- Boxes the pointer passes through (`pointer-events: none`) ---
// `elementFromPoint` does not see them, so their place in the paint order
// is worked out from the stacking contexts (CSS 2.1 appendix E). A box
// counts only with evidence that it is above the field and opaque there.

/** The alpha of a computed colour. */
function alphaOf(c: string): number {
  if (c === "transparent" || c === "") return 0;
  return Number(/^rgba\(.*,\s*([\d.]+)\)$/.exec(c)?.[1] ?? /\/\s*([\d.]+)\)$/.exec(c)?.[1] ?? 1);
}

/** The least alpha of a picture drawn small; 0 when it cannot be read (not loaded, from another site). */
function pictureAlpha(n: Element, cs: CSSStyleDeclaration): number {
  if (cs.objectFit === "contain" || cs.objectFit === "none" || cs.objectFit === "scale-down") return 0;
  try {
    const g = new OffscreenCanvas(8, 8).getContext("2d");
    if (g === null) return 0;
    g.drawImage(n as HTMLImageElement, 0, 0, 8, 8);
    return Math.min(...g.getImageData(0, 0, 8, 8).data.filter((_, i) => i % 4 === 3)) / 255;
  } catch {
    return 0;
  }
}

const PICTURE = new Set(["img", "video", "canvas"]);

/**
 * How opaque the box itself is, 0 to 1: its colour, a gradient by its most
 * transparent stop, a picture by its pixels. A background file (`url()`)
 * may be a faint texture and cannot be looked at: it counts as nothing.
 */
function boxAlpha(n: Element, cs: CSSStyleDeclaration): number {
  let through = 1;
  if (!cs.backgroundClip.includes("text")) {
    through *= 1 - alphaOf(cs.backgroundColor);
    const stops = cs.backgroundImage.includes("url(") ? null : cs.backgroundImage.match(/\b(rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\([^()]*\)/g);
    const everywhere = cs.backgroundRepeat.split(", ").every((r) => r === "repeat") || cs.backgroundSize.split(", ").every((z) => /^(auto|cover|100%( 100%)?)$/.test(z));
    if (stops !== null && everywhere) through *= 1 - Math.min(...stops.map(alphaOf));
  }
  if (PICTURE.has(n.localName)) through *= 1 - pictureAlpha(n, cs);
  return 1 - through;
}

// eslint-disable-next-line @typescript-eslint/unbound-method -- applied with the element as `this`
const assignedSlotGetter = Object.getOwnPropertyDescriptor(Element.prototype, "assignedSlot")?.get;
/** The ancestors as they are rendered (through slots), outermost first, `n` last. */
function chain(n: Element): Element[] {
  const out: Element[] = [];
  for (let e: Element | null = n; e !== null; ) {
    out.unshift(e);
    e = ((assignedSlotGetter === undefined ? null : Reflect.apply(assignedSlotGetter, e, [])) as Element | null) ?? up(e);
  }
  return out;
}

const isSet = (v: string | undefined): boolean => v !== undefined && v !== "" && v !== "none";
/** Whether the box is a containing block for fixed and absolute boxes in it. */
const holds = (cs: CSSStyleDeclaration): boolean =>
  [cs.transform, cs.translate, cs.rotate, cs.scale, cs.filter, cs.backdropFilter, cs.perspective].some(isSet) || /transform|filter|perspective|translate|rotate|scale/.test(cs.willChange) || /layout|paint|strict|content/.test(cs.contain);
const isGrid = (cs: CSSStyleDeclaration | undefined): boolean => cs !== undefined && /flex|grid/.test(cs.display);

interface Layer {
  node: Element;
  z: number;
}

/**
 * Where an element is painted: the stacking contexts around it, outermost
 * first, then the positioned box without one that it is in, if any. The
 * top layer (modal dialogs, popovers) is above everything.
 */
function layersOf(line: readonly Element[]): Layer[] {
  const out: Layer[] = [];
  let loose: Layer | undefined;
  let outer: CSSStyleDeclaration | undefined;
  for (const node of line) {
    const cs = styleOf(node);
    const placed = cs.position !== "static";
    const z = (placed || isGrid(outer)) && cs.zIndex !== "auto" ? Number(cs.zIndex) : undefined;
    outer = cs;
    let top = false;
    try {
      top = Reflect.apply(elementMatches, node, [":is(:modal, :popover-open, :fullscreen)"]);
    } catch {
      // An older browser: no top layer to ask for.
    }
    if (top) out.length = 0;
    if (top || z !== undefined || cs.position === "fixed" || cs.position === "sticky" || Number(cs.opacity) < 1 || holds(cs) || isSet(cs.clipPath) || isSet(cs.maskImage) || cs.mixBlendMode !== "normal" || cs.isolation === "isolate" || /opacity|z-index|position|clip-path|mask/.test(cs.willChange)) {
      out.push({ node, z: top ? Infinity : (z ?? 0) });
      loose = undefined;
    } else if (placed) loose = { node, z: 0 };
  }
  return loose === undefined ? out : [...out, loose];
}

/** Whether `b` comes after `a` in the rendered tree, and the first ancestors in which they differ. */
function treeOrder(a: readonly Element[], b: readonly Element[]): { after: boolean; parent: Element | undefined } {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i += 1;
  const x = a[i];
  const y = b[i];
  if (x === undefined || y === undefined) return { after: x === undefined, parent: undefined };
  return { after: (Reflect.apply(nodeCompare, x, [y]) & 4) !== 0, parent: a[i - 1] };
}

/** Whether `over` is painted above `field`; false when that is not certain. */
function paintedAbove(over: readonly Element[], field: readonly Element[]): boolean {
  const a = layersOf(field);
  const b = layersOf(over);
  let i = 0;
  while (i < a.length && i < b.length && a[i]?.node === b[i]?.node) i += 1;
  const x = a[i];
  const y = b[i];
  if (x !== undefined && y !== undefined) {
    if (x.z !== y.z) return y.z > x.z;
    return x.z !== Infinity && treeOrder(chain(x.node), chain(y.node)).after;
  }
  if (y !== undefined) return y.z >= 0;
  if (x !== undefined) return x.z < 0;
  // Both in the normal flow: later pictures and later grid or flex cells lie above.
  const { after, parent } = treeOrder(field, over);
  const last = over[over.length - 1];
  return after && ((last !== undefined && PICTURE.has(last.localName)) || (parent !== undefined && isGrid(styleOf(parent))));
}

interface Box {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

/** The part of a box that its clipping ancestors leave. */
function clippedBox(line: readonly Element[]): Box {
  let box: Box = { left: 0, top: 0, right: 0, bottom: 0 };
  let position = "";
  for (let i = line.length - 1; i >= 0; i -= 1) {
    const n = line[i];
    if (n === undefined) continue;
    const cs = styleOf(n);
    const r = Reflect.apply(rectOf, n, []);
    if (i === line.length - 1) box = r;
    else {
      // An ancestor that is not the containing block does not clip.
      if (position === "absolute" && cs.position === "static" && !holds(cs)) continue;
      if (position === "fixed" && !holds(cs)) continue;
      if (cs.overflowX !== "visible" || cs.overflowY !== "visible") {
        box = { left: Math.max(box.left, r.left), top: Math.max(box.top, r.top), right: Math.min(box.right, r.right), bottom: Math.min(box.bottom, r.bottom) };
      }
    }
    position = cs.position;
  }
  return box;
}

/** The boxes that let clicks through and paint something; kept only for the running task. */
let overlays: { doc: Document; list: { node: Element; alpha: number }[] } | undefined;
function clickThrough(doc: Document): { node: Element; alpha: number }[] {
  if (overlays?.doc !== doc) {
    const list = deepQuery(doc, "*").flatMap((node) => {
      const cs = styleOf(node);
      if (cs.pointerEvents !== "none" || cs.visibility !== "visible") return [];
      const alpha = boxAlpha(node, cs);
      return alpha > 0 ? [{ node, alpha }] : [];
    });
    overlays = { doc, list };
    queueMicrotask(() => {
      overlays = undefined;
    });
  }
  return overlays.list;
}

/**
 * Whether boxes the pointer passes through hide the whole field: its
 * middle and its four corners each show less than a tenth.
 */
function paintedOver(el: HTMLInputElement, r: DOMRect): boolean {
  const boxes = clickThrough(el.ownerDocument);
  if (boxes.length === 0) return false;
  const field = chain(el);
  const labels = el.labels === null ? [] : Array.from(el.labels);
  const dx = Math.min(2, r.width / 2);
  const dy = Math.min(2, r.height / 2);
  const points = [[(r.left + r.right) / 2, (r.top + r.bottom) / 2], [r.left + dx, r.top + dy], [r.right - dx, r.top + dy], [r.left + dx, r.bottom - dy], [r.right - dx, r.bottom - dy]].map(([x = 0, y = 0]) => ({ x, y, seen: 1 }));
  for (const { node, alpha } of boxes) {
    if (field.includes(node)) continue;
    const line = chain(node);
    if (labels.some((l) => line.includes(l))) continue;
    // Blended with what is below it (a tint): the field shows through.
    if (line.some((n) => !field.includes(n) && styleOf(n).mixBlendMode !== "normal")) continue;
    const b = clippedBox(line);
    const under = points.filter((p) => p.x >= b.left && p.x <= b.right && p.y >= b.top && p.y <= b.bottom);
    if (under.length === 0 || !paintedAbove(line, field)) continue;
    // What fades the box and the field together fades both.
    const own = line.filter((n) => !field.includes(n)).reduce((o, n) => o * ownOpacity(styleOf(n)), alpha);
    for (const p of under) p.seen *= 1 - own;
  }
  return points.every((p) => p.seen < 0.101);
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
// eslint-disable-next-line @typescript-eslint/unbound-method -- as above
const nodeCompare = Node.prototype.compareDocumentPosition;
// eslint-disable-next-line @typescript-eslint/unbound-method -- as above
const rectOf = Element.prototype.getBoundingClientRect;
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

/**
 * Fields that were password boxes while the page was used (ADR 0824): many
 * pages show what is typed by turning the box into a text field. For the
 * capture only, a fill never writes into a visible one (ADR 0207). Holds
 * the elements weakly, never a value.
 */
const passwordBoxes = new WeakSet<HTMLInputElement>();

/** Remembers the password boxes in `root`, called when the user does something in it. */
export function notePasswords(root: Document | ShadowRoot): void {
  for (const el of queryAll(root, "input[type=password]")) if (isInput(el)) passwordBoxes.add(el);
}

/**
 * A password that the page shows as text: it was a password box, or it says
 * that it is one, by its token and its name (pages put `new-password` on
 * user name fields too, to keep browsers from filling them).
 */
function shownPassword(el: HTMLInputElement): boolean {
  if (el.type !== "text") return false;
  return passwordBoxes.has(el) || (autocompleteTokens(el).some((t) => t === "current-password" || t === "new-password") && /pass|kennwort|pwd/i.test(hints(el)));
}

/** Whether `el` holds a password, visible or not (for the capture). */
export const holdsPassword = (el: HTMLInputElement): boolean => (el.type === "password" || shownPassword(el)) && isCredential(el);

const isPasswordField = (el: HTMLInputElement): boolean => el.type === "password" && isCredential(el);

/** Whether a password box is for a password, not for the code of a card or a one-time code. */
function isCredential(el: HTMLInputElement): boolean {
  if (/cvv|cvc|\btan\b/i.test(`${el.name} ${el.id}`)) return false;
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

/** Whether a password field says that it wants the password in use. */
const asksCurrent = (el: HTMLInputElement): boolean => CURRENT_PW_HINT.test(pwHints(el)) || autocompleteTokens(el).includes("current-password");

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
    if (shownPassword(el)) continue;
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
  return `${parts.join(" ")} ${formTitle(scope)}`;
}

/** Where a login leads afterwards says nothing about the form itself. */
const RETURN_PARAM = /([?&])(next|return|redirect|continue|goto|dest|back|ref|url)[^=&#]*=[^&#]*/gi;

/** A form's address and names. */
function formAttributes(form: HTMLFormElement): string {
  return ["action", "id", "name", "aria-label"].map((a) => (Reflect.apply(elementGetAttribute, form, [a]) ?? "").replace(RETURN_PARAM, "$1")).join(" | ");
}

/** A form's attributes and nearest heading; without a form, the page's title and first heading. */
function formTitle(scope: HTMLFormElement | Document): string {
  if (isDoc(scope)) return `${queryAll(scope, "h1, h2")[0]?.textContent ?? ""} ${scope.title}`;
  const box = Reflect.apply(elementClosest, scope, ["section, main, article, div"]) as Element | null;
  return `${formAttributes(scope)} ${box === null ? "" : (queryAll(box, "h1, h2, h3")[0]?.textContent ?? "")}`;
}

const STRONG_LOGIN_WORDS = /anmelden|einlogg|\blog ?in\b|sign ?in/i;
// "registriert", "registered" are about people who already have an account.
const SIGNUP_WORDS = new RegExp(
  [
    "registrier(?!t)|registration|\\bregister\\b|sign ?up|\\bjoin\\b|beitreten|mitglied werden",
    "(konto|account|zugang|profil)\\s+((?!passwor|kennwor)\\S+\\s+){0,3}(anlegen|erstellen|eröffnen|einrichten)",
    "\\b(erstellen?|eröffnen?)\\s+((?!passwor|kennwor)\\S+\\s+){0,4}\\S*(konto|account)\\b",
    "\\bcreate\\s+((?!password)\\S+\\s+){0,4}accounts?\\b|\\bopen\\s+(an?\\s+|your\\s+|my\\s+)?(new\\s+|free\\s+)?account",
    "inscri(re|ption|vez)|créer (un|mon) compte",
  ].join("|"),
  "i",
);
/** Speaks to new customers: "anmelden" can mean "register" there. */
const NEW_CUSTOMER_WORDS = /\bneu (hier|bei)\b|\bneue[nrs]?\s+(\S+\s+)?\S*(konto|account|zugang|kunden?|mitglied(er)?)\b|neukund|neuanmeldung|erstanmeldung|\bnew (here|to|customers?|users?|members?|accounts?)\b/i;
/** A heading over a login. */
const LOGIN_TITLE = /anmeld|einlogg|log ?in\b|sign ?in\b|log ?on\b/i;
/** A heading for people who have an account: over a sign-up form it may only point to the login. */
const RETURNING_TITLE = /\b(bereits|schon)\b.*(kund|registriert|mitglied|konto|account)|bestandskund|\balready\b|\b(returning|existing|registered) (customers?|users?|members?)\b/i;
/** Signing in without the second meaning of "anmelden" (to register). */
const PLAIN_LOGIN = /einlogg|\blog ?[io]n\b|sign ?in\b/i;
/** A form that sets a password: reset, first password, change. */
const SET_PASSWORD_WORDS = /(passwort|kennwort)\s+(neu\s+)?(festlegen|setzen|vergeben|erstellen|wählen|ändern|zurücksetzen)|(set|choose|create|reset|change)\s+(a\s+|your\s+)?(new\s+)?password/i;
/** The whole label of a button that signs in, and does nothing else. */
const SIGN_IN_LABEL = /^(jetzt |sicher |hier )?(anmelden|einloggen|log ?in|sign ?in|log ?on)( now)?$/i;
/** Deleting or closing an account, revoking something (ADR 0204), with its object. */
const DESTRUCTIVE_WORDS = new RegExp(
  [
    "(konto|account|profil|zugang|benutzer|mitgliedschaft|daten|vertrag|abo|abonnement)\\S*\\s+(\\S+\\s+){0,2}(löschen|schlie(ß|ss)en|auflösen|kündigen|deaktivieren|entfernen)",
    "(konto|konten|account|profil|daten|benutzer|zugangs)-?s?(löschung|schlie(ß|ss)ung|auflösung|kündigung|deaktivierung)",
    "(löschen|löschung|schlie(ß|ss)ung|kündigung|deaktivierung)\\s+(\\S+\\s+){0,2}(konto|kontos|accounts?|profils?|zugangs?|mitgliedschaft|daten)\\b",
    "(löschen|schlie(ß|ss)en|kündigen)\\s+bestätigen|(wirklich|endgültig|unwiderruflich|dauerhaft)\\s+löschen|widerrufen|gefahren(zone|bereich)",
    "\\b(delete|close|remove|deactivate|terminate|erase|cancel)\\s+(my\\s+|your\\s+|this\\s+|the\\s+)?(\\S+\\s+)?(account|profile|membership|subscription|user|data)\\b",
    "\\b(account|profile|membership|data)\\s+(deletion|closure|termination|removal|cancell?ation|deactivation)\\b|\\brevoke\\b|\\bdanger zone\\b",
    "(delete|close|remove|deactivate)[-_/]?(my[-_]?)?(account|profile|user)",
  ].join("|"),
  "i",
);
/** A button that only says "delete": enough next to a password field. */
const DESTRUCTIVE_VERB =
  /lösch(en|ung)|loeschen|(?<!\p{L})(schlie(ß|ss)en|auflösen|vernichten)(?!\p{L})|kündig(en|ung)|entfernen|deaktivieren|widerruf|\b(delete|remove|erase|destroy|deactivate|terminate|revoke|wipe|purge|supprimer|résilier|eliminar|borrar)\b|^close( permanently| now)?$/iu;
/** The verb and nothing else: next to other buttons it may as well clear a field. */
const BARE_VERB = /^(löschen|loeschen|entfernen|delete|remove|erase|supprimer|eliminar|borrar)$/i;
/** A heading about a topic ("Vertrag kündigen oder ändern"), not the title of a confirmation. */
const TOPIC_TITLE = /\b(oder|or|und|and)\b.*(änder|verwalt|verlänger|einseh|change|manage|renew|update|view)|(änder|verwalt|verlänger|einseh|change|manage|renew|update|view)\S*\s+(oder|or|und|and)\b/i;

// eslint-disable-next-line @typescript-eslint/unbound-method -- applied with the button as `this`
const buttonForm = Object.getOwnPropertyDescriptor(HTMLButtonElement.prototype, "form")?.get;
// eslint-disable-next-line @typescript-eslint/unbound-method -- applied with the input as `this`
const inputForm = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "form")?.get;

/**
 * The submit buttons of `form`, wherever they stand: inside it, bound by
 * `form=`, or in an open shadow root. The browser names each button's form.
 */
function submitButtons(doc: Document, form: HTMLFormElement): (HTMLButtonElement | HTMLInputElement)[] {
  return (deepQuery(doc, "button, input[type=submit], input[type=image]") as (HTMLButtonElement | HTMLInputElement)[]).filter((b) => {
    if (b.localName === "button" && b.type !== "submit") return false;
    const owner: unknown = Reflect.apply((isInput(b) ? inputForm : buttonForm) ?? (() => null), b, []);
    return owner === form || Reflect.apply(elementClosest, b, ["form"]) === form;
  });
}

/** Buttons that only show or hide what is typed. */
const TOGGLE_LABEL = /^$|zeig|verberg|(ein|aus)blend|sichtbar|\b(show|hide|reveal|toggle|view)\b/i;
/** Buttons that empty a field. */
const CLEAR_LABEL = /^((eingaben?|feld|felder|text|e-?mail(-?adresse)?|benutzername|passwort|kennwort)( (löschen|leeren|entfernen|zurücksetzen))|leeren|(clear|delete|remove|erase|reset)( the| this| your)? (input|fields?|text|entry|value|e-?mail( address)?|user ?name|password)|clear)$/i;
/** Buttons that close or leave a dialog. */
const DISMISS_LABEL = /^((dialog|fenster|popup|meldung) )?schlie(ß|ss)en$|^close( (the |this )?(dialog|window|modal|popup|form|panel|login))?$|^(abbrechen|zurück|cancel|back|dismiss)$/i;
/** Buttons that help with a forgotten password. */
const FORGOT_LABEL = /vergessen|\bforgot(ten)?\b|\blost (your |my )?password|^(passwort|kennwort) zurücksetzen$|^reset( my| your)? password$/i;

/** Whether a button shows a sign (×, a drawing) instead of words. */
const isSign = (b: Element): boolean => !isInput(b) && !/[\p{L}\p{N}]/u.test(b.textContent);

/** Whether a button only serves a field or the dialog, and says nothing about what the form does. */
function idle(b: Element): boolean {
  const l = labelOf(b);
  return TOGGLE_LABEL.test(l) || CLEAR_LABEL.test(l) || DISMISS_LABEL.test(l) || (isSign(b) && BARE_VERB.test(l));
}

/**
 * The buttons that act on what is typed into `field`: the submit buttons of
 * its form (`submits`); without any, the form's other buttons, which a
 * script serves; without a form, the nearest ones around the field.
 * Buttons that serve a field or the dialog count only when a form has no
 * other submit button.
 */
function actionLabels(field: HTMLInputElement, doc: Document): { labels: string[]; submits: boolean } {
  const form = formOf(field);
  if (form !== null) {
    const submits = submitButtons(doc, form);
    const acting = submits.filter((b) => labelOf(b) === "" || !idle(b));
    if (submits.length > 0) return { labels: (acting.length > 0 ? acting : submits).map(labelOf), submits: true };
  }
  let help: string[] = [];
  for (let n: Element | null = form ?? up(field); n !== null; n = form === null ? up(n) : null) {
    const all = buttonsIn(n);
    const labels = all.filter((l) => !FORGOT_LABEL.test(l));
    if (labels.length > 0) return { labels, submits: false };
    if (help.length === 0) help = all;
  }
  return { labels: help, submits: false };
}

/** What the buttons in `n` say, submit or not, without those that reset, clear, show or close something. */
function buttonsIn(n: Element): string[] {
  return deepQuery(n, "button, input[type=submit], input[type=button], [role=button]")
    .filter((b) => (b as HTMLButtonElement).type !== "reset" && !idle(b))
    .map(labelOf);
}

/**
 * The headings `field` stands under, nearest first: the last one before it
 * in the document, then those of a higher level before that one.
 */
function headingsOver(field: HTMLInputElement, doc: Document): string[] {
  const out: string[] = [];
  let level = 9;
  const all = deepQuery(doc, "h1, h2, h3, h4, h5, h6, legend, [role=heading], input");
  for (const h of all.slice(0, Math.max(0, all.indexOf(field))).reverse()) {
    if (isInput(h) || h.getClientRects().length === 0) continue;
    if (h.localName === "legend") {
      // A legend speaks for its own fieldset only.
      if (up(h)?.contains(field) !== true) continue;
    }
    const own = h.localName === "legend" ? 8 : /^h[1-6]$/.test(h.localName) ? Number(h.localName.charAt(1)) : Number(Reflect.apply(elementGetAttribute, h, ["aria-level"]) ?? 2);
    if (own >= level) continue;
    out.push(h.textContent.replace(/\s+/g, " ").trim());
    level = own;
  }
  return out;
}

const signsUp = (t: string): boolean => SIGNUP_WORDS.test(t);

/**
 * What the headings over a field are about: the nearest one that speaks of
 * signing in or signing up decides ("mixed": of both). A heading for people
 * who have an account counts only when the button signs in (`signsIn`).
 */
function titleKind(titles: readonly string[], signsIn: boolean): "login" | "new" | "mixed" | undefined {
  for (const t of titles) {
    const fresh = NEW_CUSTOMER_WORDS.test(t);
    if (RETURNING_TITLE.test(t) && !fresh && !signsUp(t)) {
      if (signsIn) return "login";
      continue;
    }
    if (fresh || signsUp(t)) return (fresh && !signsUp(t) ? PLAIN_LOGIN : LOGIN_TITLE).test(t) ? "mixed" : "new";
    if (LOGIN_TITLE.test(t)) return "login";
  }
  return undefined;
}

/**
 * What a form with an unmarked password field is. Its buttons decide, not
 * any word in it: a registration form may offer "Sign in with Google", and
 * a login form a button "Register".
 *
 * - "login": nothing speaks of signing up, or a submit button says "sign
 *   in" and nothing else, or the heading over the field does.
 * - "new": a button signs up, or the form's address or heading speaks of
 *   signing up only.
 * - "unsure": words of both, only a label or a side button that speaks of
 *   signing up, or words of setting a password; the user is asked.
 */
function loginForm(password: HTMLInputElement, doc: Document): "login" | "unsure" | "new" {
  const form = formOf(password);
  const { labels, submits } = actionLabels(password, doc);
  const signsIn = labels.some((l) => SIGN_IN_LABEL.test(l));
  const titles = headingsOver(password, doc);
  const title = titleKind(titles, signsIn);
  const attributes = form === null ? "" : formAttributes(form);
  // "Anmelden" at "/register" registers.
  const registers = signsUp(attributes) && !LOGIN_TITLE.test(attributes);
  const creates = labels.filter(signsUp);
  if (signsIn) {
    if (creates.length > 0 && !submits) return title === "login" ? "login" : "unsure";
    return title === "new" || registers ? "unsure" : "login";
  }
  if (creates.length > 0) return creates.every((l) => STRONG_LOGIN_WORDS.test(l)) ? "unsure" : "new";
  if (title === "login") return registers ? "unsure" : "login";
  // A form that sets a password, unless the field asks for the current one.
  if (!asksCurrent(password) && [...titles, ...labels].some((t) => SET_PASSWORD_WORDS.test(t))) return "unsure";
  const words = formWords(form ?? doc);
  const legends = form === null ? [] : deepQuery(form, "legend").map((l) => l.textContent);
  if (signsUp(`${formTitle(form ?? doc)} ${legends.join(" ")}`)) return STRONG_LOGIN_WORDS.test(words) ? "unsure" : "new";
  return title !== undefined || signsUp(words) ? "unsure" : "login";
}

/** What a button says, without decoration (arrows, icons, extra spaces). */
function labelOf(b: Element): string {
  const attr = (n: string): string => Reflect.apply(elementGetAttribute, b, [n]) ?? "";
  const text = isInput(b) ? (b.type === "image" ? attr("alt") : b.value) : b.textContent;
  return (text.trim() === "" ? attr("aria-label") : text).replace(/[^\p{L}\p{N}' -]+/gu, " ").replace(/\s+/g, " ").trim();
}

/**
 * What a password field with `autocomplete="new-password"` is, when it is
 * the only kind of password field on the page. Some login forms carry the
 * token to keep browsers from filling (all-inkl.com does), and so do most
 * registration and reset forms.
 *
 * - "login": one user field, one password field, and every submit button
 *   says "sign in" and nothing else, in a form that nowhere speaks of
 *   signing up or of setting a password (a side button "reset password"
 *   aside), and not under a heading that does.
 * - "new": it says that it wants a new password, and does not sign in.
 * - "unsure": anything else with a user name and one password. The user is
 *   asked; a guess could hand a stored password to a registration form.
 */
function newPasswordForm(password: HTMLInputElement, passwords: readonly HTMLInputElement[], doc: Document): "login" | "unsure" | "new" {
  const form = formOf(password);
  if (form === null || NEW_PW_HINT.test(pwHints(password))) return "new";
  if (passwords.some((p) => p !== password && formOf(p) === form)) return "new";
  if (usernameFor(password, doc) === undefined) return "new";
  const makes = (t: string) => signsUp(t) || SET_PASSWORD_WORDS.test(t);
  const { labels, submits } = actionLabels(password, doc);
  const signsIn = labels.length > 0 && (submits ? labels.every((l) => SIGN_IN_LABEL.test(l)) : labels.some((l) => SIGN_IN_LABEL.test(l)));
  const titles = headingsOver(password, doc);
  const title = titleKind(titles, signsIn);
  if (!signsIn && (labels.some(makes) || (title !== "login" && makes(formTitle(form))))) return "new";
  if (makes(formAttributes(form)) || title === "new" || title === "mixed") return "unsure";
  if ((title === "login" ? titles.slice(0, 1) : titles).some((t) => SET_PASSWORD_WORDS.test(t))) return "unsure";
  // Labels and side buttons; a login may offer to reset a forgotten password.
  const aside = [...deepQuery(form, "label, legend").map((l) => l.textContent), ...buttonsIn(form).filter((l) => !FORGOT_LABEL.test(l))];
  if (aside.some((t) => makes(t) || NEW_CUSTOMER_WORDS.test(t))) return "unsure";
  const others = inputsOf(form).filter((el) => el !== password && (TEXTLIKE.has(el.type) || el.type === "number" || el.type === "date" || el.type === "url"));
  return others.length === 1 && signsIn && submits ? "login" : "unsure";
}

/** The focused element of `doc`, through open shadow roots (not into frames). */
export function focusedElement(doc: Document): Element | null {
  let el: Element | null = doc.activeElement;
  for (let inner = el?.shadowRoot?.activeElement; inner !== undefined && inner !== null; inner = el.shadowRoot?.activeElement) el = inner;
  return el;
}

/** What the field itself asks for: its labels and descriptions. */
function fieldTexts(field: HTMLInputElement): string[] {
  return [hints(field), namedBy(field, "aria-labelledby"), namedBy(field, "aria-describedby")];
}

/** The text of the elements that `attribute` of `n` names. */
function namedBy(n: Element, attribute: string): string {
  const root = n.getRootNode() as Document | ShadowRoot;
  const ids = (Reflect.apply(elementGetAttribute, n, [attribute]) ?? "").split(/\s+/).filter((id) => id !== "");
  return ids.map((id) => queryAll(root, `#${CSS.escape(id)}`)[0]?.textContent ?? "").join(" ");
}

/** The names of the dialogs around `field`. */
function dialogNames(field: HTMLInputElement): string[] {
  const out: string[] = [];
  for (let n = up(field); n !== null; n = up(n)) {
    if (!Reflect.apply(elementMatches, n, ["dialog, [role=dialog], [role=alertdialog]"])) continue;
    out.push(Reflect.apply(elementGetAttribute, n, ["aria-label"]) ?? "", namedBy(n, "aria-labelledby"));
  }
  return out;
}

/**
 * Whether the form of `field` confirms something that cannot be undone
 * (ADR 0204). Its buttons say so, by a verb alone too, or its address, the
 * field's label, the headings it stands under or the dialog's name. A form
 * whose button says "sign in" and nothing else only signs in, whatever the
 * page is about; so does one with a user name under a login heading.
 */
function destructive(field: HTMLInputElement, doc: Document): boolean {
  const form = formOf(field);
  const { labels, submits } = actionLabels(field, doc);
  const ends = (t: string) => DESTRUCTIVE_WORDS.test(t);
  if ([...labels, ...fieldTexts(field)].some(ends)) return true;
  if (form !== null && ends(formAttributes(form))) return true;
  if (labels.some((l) => SIGN_IN_LABEL.test(l))) return false;
  const titles = headingsOver(field, doc);
  const login = titles.findIndex((t) => LOGIN_TITLE.test(t) && !ends(t) && !DESTRUCTIVE_VERB.test(t));
  // A verb alone may clear a field: it counts on the submit button or on the only button.
  const clears = (l: string) => BARE_VERB.test(l) && (submits ? login >= 0 && labels.length > 1 : login >= 0 || labels.length > 1);
  if (labels.some((l) => DESTRUCTIVE_VERB.test(l) && !clears(l))) return true;
  if (form !== null && buttonsIn(form).some(ends)) return true;
  const named = [...titles, ...dialogNames(field)];
  if (!named.some(ends)) return false;
  if (usernameFor(field, doc) === undefined) return true;
  return named.some((t, i) => ends(t) && !(login >= 0 && login < i) && !TOPIC_TITLE.test(t));
}

/**
 * Whether the user did anything in the page yet. A page can put the focus
 * into a field on its own (`autofocus`); that is no choice of the user.
 */
function userActed(doc: Document): boolean {
  const activation = (doc.defaultView?.navigator as { userActivation?: { hasBeenActive: boolean } } | undefined)?.userActivation;
  return activation?.hasBeenActive !== false;
}

/** Finds the login fields of a document. */
export function detect(doc: Document): LoginFields {
  const none = { username: undefined, password: undefined };
  const visible = inputsOf(doc);
  const all = visible.filter(isPasswordField);
  if (all.length > 0) {
    // A form that deletes something is filled only from one of its own
    // fields; else the fill goes to the next form (ADR 0204).
    const focused = userActed(doc) ? focusedElement(doc) : null;
    const startedIn = (p: HTMLInputElement) => focused !== null && (p === focused || (formOf(p) !== null && isInput(focused) && formOf(focused) === formOf(p)));
    const passwords = all.filter((p) => startedIn(p) || !destructive(p, doc));
    if (passwords.length === 0) return { ...none, destructive: true };
    // Prefer a current-password field in a login form. Only new-password
    // fields: a sign-up or reset form, where the generator fills, unless it
    // is a login with the wrong token.
    const ranked = [...passwords.filter((p) => !isNewPassword(p)), ...passwords.filter(isNewPassword)];
    const kinds = ranked.map((p) => (isNewPassword(p) ? newPasswordForm(p, passwords, doc) : loginForm(p, doc)));
    const at = kinds.indexOf("login");
    const unsure = at < 0;
    const password = ranked[unsure ? kinds.indexOf("unsure") : at];
    if (password === undefined) return none;
    // Several password fields in the form: a change-password or profile
    // form. Only the current password is filled, never a name field there.
    const siblings = passwords.filter((p) => formOf(p) === formOf(password));
    const found = { username: siblings.length > 1 ? undefined : usernameFor(password, doc), password };
    return unsure ? { ...none, unsure: found } : found;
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
 * the filled values to (ADR 0205, ADR 0692, ADR 0716): the form's `action`
 * and the `formaction` of every submit button of the form. Attributes are
 * read with the prototype's getAttribute, so a page cannot shadow them.
 * `allowed` are targets the background accepted: whether another host
 * belongs to the same site takes the Public Suffix List, which this script
 * does not have. Empty when the field has no form.
 */
export function foreignTargets(doc: Document, field: HTMLInputElement, pageOrigin?: string, allowed: readonly string[] = []): string[] {
  const form = formOf(field);
  if (form === null) return [];
  // In a same-origin frame (srcdoc too) the top page's origin counts.
  const own = pageOrigin ?? originAt(doc, docUrl(doc));
  const attr = (el: Element, name: string): string | null => Reflect.apply(elementGetAttribute, el, [name]);
  const targets: string[] = [];
  const action = attr(form, "action");
  targets.push(action === null || action.trim() === "" ? docUrl(doc) : action);
  for (const b of submitButtons(doc, form)) {
    const fa = attr(b, "formaction");
    if (fa !== null && fa.trim() !== "") targets.push(fa);
  }
  const out: string[] = [];
  for (const t of targets) {
    const o = originAt(doc, t);
    if (o !== own && !allowed.includes(o) && !out.includes(o)) out.push(o);
  }
  return out;
}

/** What `fillDocument` did: the fields written, or why nothing was. */
export interface Filled {
  username: boolean;
  password: boolean;
  blocked?: string[];
  unsure?: true;
  destructive?: true;
  frame?: string;
}

/**
 * Detects and fills; returns which fields were written. Fails closed: when
 * the login form would submit to another origin that `options.targets` does
 * not name, nothing is written and the foreign origins are returned in
 * `blocked`. A form that may want a new password (`unsure`) and one that
 * deletes something (`destructive`) are reported, not filled.
 */
export function fillDocument(top: Document, username: string | undefined, password: string | undefined, options: FillOptions = {}): Filled {
  // The top document first; when it has no login fields, the first
  // same-origin iframe that has them (one level of frames per step).
  let doc = top;
  let f = detect(top);
  let framed = false;
  const empty = (l: LoginFields) => l.username === undefined && l.password === undefined && l.unsure === undefined;
  if (empty(f)) {
    for (const d of sameOriginFrames(top)) {
      const g = detect(d);
      if (!empty(g)) {
        doc = d;
        f = g;
        framed = true;
        break;
      }
    }
  }
  const out = { username: false, password: false };
  if (f.unsure !== undefined) {
    if (options.anyForm !== true) return { ...out, unsure: true };
    f = f.unsure;
  }
  if (f.destructive === true) return { ...out, destructive: true };
  const pageOrigin = framed ? originAt(top, docUrl(top)) : undefined;
  const blocked = [f.password, f.username].flatMap((el) => (el === undefined ? [] : foreignTargets(doc, el, pageOrigin, options.targets)));
  if (blocked.length > 0) return { ...out, blocked: Array.from(new Set(blocked)) };
  // What is already there is not ours: the user typed it, or the page brought it.
  const ours = (el: HTMLInputElement, value: string): HTMLInputElement[] => (valueOf(el) === value ? [] : [el]);
  const written: HTMLInputElement[] = [];
  if (f.username !== undefined && username !== undefined && username !== "") {
    written.push(...ours(f.username, username));
    setValue(f.username, username);
    out.username = true;
  }
  if (f.password !== undefined && password !== undefined && password !== "") {
    written.push(...ours(f.password, password));
    setValue(f.password, password);
    out.password = true;
    guardType(f.password, written);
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
    if (loginForm(first, doc) === "new") fresh = same;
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
export function fillNewPassword(doc: Document, password: string, targets: readonly string[] = []): { filled: number; username?: string; blocked?: string[] } {
  const fields = newPasswordFields(doc);
  const head = fields[0];
  if (head === undefined || password === "") return { filled: 0 };
  const user = usernameFor(head, doc);
  const blocked = [head, ...(user === undefined ? [] : [user])].flatMap((el) => foreignTargets(doc, el, undefined, targets));
  if (blocked.length > 0) return { filled: 0, blocked: Array.from(new Set(blocked)) };
  for (const f of fields) setValue(f, password);
  guardType(head, [head]);
  const name = user?.value.trim() ?? "";
  return name === "" ? { filled: fields.length } : { filled: fields.length, username: name };
}

/** Whether the iframe element itself is visible (not hidden, tiny, transparent or covered). */
function frameVisible(frame: HTMLIFrameElement): boolean {
  if (frame.getClientRects().length === 0) return false;
  const r = frame.getBoundingClientRect();
  if (r.width < 20 || r.height < 10) return false;
  if (transparent(frame) || unreachable(frame, r)) return false;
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

/** Types of input that are pressed, not typed into. */
const PRESSED = new Set(["button", "submit", "image", "reset", "checkbox", "radio"]);

/**
 * Whether a click on `target` may ask the page to show the password
 * `field`: it is no field to type in, does not send the form, and stands
 * with the field (in its form; without one, in a box around both) or says
 * that it shows something.
 */
function mayShow(target: Element, field: HTMLInputElement): boolean {
  if (target.localName === "textarea" || target.localName === "select" || (isInput(target) && !PRESSED.has(target.type))) return false;
  const control = closestAcross(target, "button, input, a, [role=button], [role=link]") ?? target;
  // The value of a checkbox says nothing, its label does.
  const label = isInput(control) && (control.type === "checkbox" || control.type === "radio") ? hints(control).trim() : labelOf(control);
  if (SIGN_IN_LABEL.test(label) || SEND_LABEL.test(label)) return false;
  if (label !== "" && TOGGLE_LABEL.test(label)) return true;
  const form = formOf(field);
  // A click on a box around the field is none on something beside it.
  const { parent } = treeOrder(chain(field), chain(target));
  if (parent === undefined) return false;
  return form !== null ? contains(form, parent) : parent.localName !== "body" && parent.localName !== "html";
}

/**
 * A page that turns the filled password field into a text field (or
 * another type) by itself shows the password on the screen (ADR 0207: a
 * password goes only into type=password). For 10 s after a fill, such a
 * change clears again what the fill wrote (`written`). The user's own
 * click on the page's "show password" clears nothing, and nothing the user
 * typed is ever cleared (ADR 0837).
 */
function guardType(password: HTMLInputElement, written: readonly HTMLInputElement[]): void {
  const ours = new Set(written);
  const view = password.ownerDocument.defaultView ?? window;
  // From the window a field in a closed shadow root cannot be told from its host: listen in its root too.
  const places: EventTarget[] = [view, password.getRootNode()];
  let clickedAt = -Infinity;
  let shown = false;
  const onTyped = (e: Event) => {
    if (!e.isTrusted) return;
    for (const n of e.composedPath()) ours.delete(n as HTMLInputElement);
  };
  const onPressed = (e: Event) => {
    const target = e.composedPath()[0] as Element | undefined;
    const key = (e as KeyboardEvent).key as string | undefined;
    if (key !== undefined && key !== "Enter" && key !== " ") return;
    if (e.isTrusted && target?.nodeType === 1 && mayShow(target, password)) clickedAt = performance.now();
  };
  const pressing = ["pointerdown", "click", "keydown"];
  for (const p of places) {
    p.addEventListener("input", onTyped, true);
    for (const type of pressing) p.addEventListener(type, onPressed, true);
  }
  const stop = () => {
    observer.disconnect();
    for (const p of places) {
      p.removeEventListener("input", onTyped, true);
      for (const type of pressing) p.removeEventListener(type, onPressed, true);
    }
  };
  const check = () => {
    if (password.type === "password") {
      shown = false;
      return;
    }
    // The page may take a second to answer the click.
    shown ||= performance.now() - clickedAt <= 1000;
    // A password the user typed is the user's to show, and a user name alone gives nothing away.
    if (shown || !ours.has(password)) return;
    stop();
    for (const el of ours) setValue(el, "");
  };
  const observer = new MutationObserver(check);
  observer.observe(password, { attributes: true, attributeFilter: ["type"] });
  setTimeout(stop, 10_000);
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

/**
 * Fills a code into the detected one-time-code field(s). Not filled when
 * the page has none, or when the form submits to another origin that
 * `targets` does not name (`blocked`): a code is as good as a password for
 * the half minute it lives.
 */
export function fillOtp(doc: Document, code: string, targets: readonly string[] = []): { filled: boolean; blocked?: string[] } {
  if (!/^[0-9A-Za-z]{4,10}$/.test(code)) return { filled: false };
  const fields = detectOtp(doc);
  const first = fields[0];
  if (first === undefined || (fields.length > 1 && fields.length !== code.length)) return { filled: false };
  const blocked = Array.from(new Set(fields.flatMap((f) => foreignTargets(doc, f, undefined, targets))));
  if (blocked.length > 0) return { filled: false, blocked };
  if (fields.length === 1) setValue(first, code);
  else fields.forEach((f, i) => { setValue(f, code.charAt(i)); });
  return { filled: true };
}

// --- Save new logins (E-06, SCR-03 option B) ---------------------------------

// eslint-disable-next-line @typescript-eslint/unbound-method -- captured before the page can replace it, called with .call
const valueGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.get;
export const valueOf = (el: HTMLInputElement): string => (valueGetter !== undefined ? String(valueGetter.call(el) as unknown) : el.value);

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
  const allPasswords = inputs.filter(holdsPassword).filter((p) => !(p.maxLength > 0 && p.maxLength <= 4));
  const passwords = allPasswords.filter((p) => valueOf(p) !== "");
  const userText = (el: HTMLInputElement | undefined): string | undefined => {
    const v = el === undefined ? "" : valueOf(el).trim();
    return v === "" ? undefined : v;
  };
  if (passwords.length === 0) {
    // Step one of a two-step login: the username is carried to step two.
    const step = detect(doc).username;
    if (step === undefined || shownPassword(step) || (scope instanceof HTMLFormElement && formOf(step) !== scope)) return undefined;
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
    // "Password" and "repeat password" in a sign-up form: only the second
    // says that it is new. The same value in both is one new password,
    // unless the first asks for the current one.
    if (now !== undefined && current.length === 1 && valueOf(now) === valueOf(first) && !asksCurrent(now)) {
      return { username: userText(usernameFor(now, doc)), password: valueOf(first), kind: "signup" };
    }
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

// --- What sends a login without being a submit button (ADR 0824) ---------------

/** The nearest `selector` at or above `el`, out of open shadow roots too. */
export function closestAcross(el: Element, selector: string): Element | null {
  for (let n: Element | null = el; n !== null; ) {
    const found = Reflect.apply(elementClosest, n, [selector]) as Element | null;
    if (found !== null) return found;
    const root = n.getRootNode();
    n = "host" in root ? (root as ShadowRoot).host : null;
  }
  return null;
}

/** Buttons beside a password that do something else: another way in, a suggestion, a copy, help. */
const ASIDE_LABEL = /google|apple|facebook|microsoft|github|linkedin|amazon|\bsso\b|single sign|passkey|\bqr\b|generier|vorschl|generate|suggest|kopier|\bcopy\b|\bhilfe\b|\bhelp\b|code (senden|anfordern)|send (me )?(a )?code/i;
/** What a link or a plain box must say, and nothing else, to count as the button of a form. */
const SEND_LABEL = /^(jetzt )?(weiter|fortfahren|absenden|senden|abschicken|bestätigen|speichern|übernehmen|next|continue|submit|send|confirm|save( changes)?|änderungen speichern)$/i;
/** Text that is no button, whatever it says. */
const NO_BUTTON = "h1, h2, h3, h4, h5, h6, label, legend, summary, option, [role=heading], [role=tab], [role=option]";
/** The longest text of a plain box that may be a button, and how far around the click it may lie. */
const BOX_TEXT = 40;
const BOX_LEVELS = 3;

const contains = (outer: Element, inner: Element): boolean => chain(inner).includes(outer);
const seen = (b: Element): boolean => b.getClientRects().length > 0 && !transparent(b);
const acts = (b: Element): boolean => (b as HTMLButtonElement).type !== "reset" && !idle(b) && !FORGOT_LABEL.test(labelOf(b)) && !ASIDE_LABEL.test(labelOf(b));
const actingIn = (n: Element): Element[] => deepQuery(n, "button, input[type=submit], input[type=image], input[type=button], [role=button]").filter((b) => acts(b) && seen(b));

/** Whether a link or box that says `label` can be the button of the form of `field`. */
function sends(label: string, field: HTMLInputElement, doc: Document): boolean {
  if (SEND_LABEL.test(label)) return true;
  const makes = signsUp(label) || SET_PASSWORD_WORDS.test(label);
  if (!makes && !SIGN_IN_LABEL.test(label)) return false;
  // "Register" beside a login and "Sign in" beside a sign-up lead elsewhere.
  const fresh = inputsOf(formOf(field) ?? doc).some((el) => holdsPassword(el) && isNewPassword(el));
  const kind = fresh ? "new" : loginForm(field, doc);
  return kind === "unsure" || (kind === "new") === makes;
}

/** What the user clicked: a button or link, or the box around the click that reads like one. */
function clicked(target: Element, doc: Document, field: HTMLInputElement): { control: Element; button: boolean } | undefined {
  const control = closestAcross(target, "button, input, a, [role=button], [role=link]");
  if (control !== null) {
    const type = (control as HTMLInputElement).type;
    if (isInput(control) && type !== "button") return undefined;
    const button = isInput(control) || control.localName === "button" || Reflect.apply(elementGetAttribute, control, ["role"]) === "button";
    return button || sends(labelOf(control), field, doc) ? { control, button } : undefined;
  }
  if (closestAcross(target, NO_BUTTON) !== null) return undefined;
  let n: Element | null = target;
  for (let i = 0; n !== null && i < BOX_LEVELS; i++, n = up(n)) {
    if (n.textContent.length > BOX_TEXT || deepQuery(n, "input").length > 0) return undefined;
    if (sends(labelOf(n), field, doc)) return { control: n, button: false };
  }
  return undefined;
}

/**
 * Whether a click on `target`, which is no submit button, sends the form of
 * the password `field`: a button that a script serves, a link or a plain
 * box. The page tells nobody what its script does, so it takes evidence:
 * the control comes after the field, it does not only serve the field or
 * lead elsewhere, no button of the form or nearer to the field does the
 * sending, and a link or box, or a button outside the form, says that it
 * sends.
 */
export function sendsByScript(doc: Document, target: Element, field: HTMLInputElement): boolean {
  const hit = clicked(target, doc, field);
  if (hit === undefined || (hit.button && !acts(hit.control))) return false;
  const { control, button } = hit;
  const form = formOf(field);
  if (!treeOrder(chain(field), chain(control)).after) return false;
  if (form !== null && submitButtons(doc, form).some((b) => acts(b) && seen(b))) return false;
  if (button) {
    if (!(form !== null && contains(form, control)) && !sends(labelOf(control), field, doc)) return false;
    for (let n = up(field); n !== null && !contains(n, control); n = up(n)) if (actingIn(n).length > 0) return false;
    return true;
  }
  // A link or box: any button that says as much is the one that sends.
  for (let n = up(field); n !== null; n = up(n)) {
    if (actingIn(n).some((b) => sends(labelOf(b), field, doc))) return false;
    if (contains(n, control)) return true;
  }
  return false;
}

/** The filled password fields of the page for which `typed` holds. */
export function typedPasswords(doc: Document, typed: (el: HTMLInputElement) => boolean): HTMLInputElement[] {
  return inputsOf(doc).filter((el) => typed(el) && valueOf(el) !== "" && holdsPassword(el));
}

/** The form of a field, or the document for a page without one. */
export const scopeOfField = (field: HTMLInputElement, doc: Document): HTMLFormElement | Document => formOf(field) ?? doc;
