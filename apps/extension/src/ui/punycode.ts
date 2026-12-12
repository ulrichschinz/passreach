// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// A strict ToUnicode for DISPLAY ONLY (ADR 0447). Hosts are compared in
// A-label form (docs/08 §6); the UI shows the readable form beside the
// A-label only when this module can vouch for it. Browsers hand out A-labels
// and have no decoder of their own.
//
// This is security-relevant: a readable form that lies (a label that decodes
// to plain ASCII, to a bidi override, to a dot or slash look-alike, to a
// mix of Latin and Cyrillic) would put a false hostname in front of the
// user. So a label is shown readable only if
//   - it is LDH ASCII of at most 63 characters and starts with "xn--",
//   - it decodes under RFC 3492 with every overflow check,
//   - re-encoding gives back exactly the same label (no leading delimiter,
//     no upper case, no trailing junk),
//   - the result is not empty, not all ASCII, NFC, and unchanged by NFKC
//     and lower-casing (no fullwidth letters, ligatures, long s, ordinal
//     indicators, compatibility jamo; UTS 46 maps all of these), and
//     unchanged by the NFKC case fold apart from the deviations ß and ς,
//   - no code point is Default_Ignorable (combining grapheme joiner,
//     variation selectors, Hangul fillers draw nothing) and none is a
//     conjoining Hangul jamo (IDNA 2008 disallows them),
//   - no base character carries more than two combining marks, nor the
//     same mark twice,
//   - every code point is a letter, a digit or a hyphen, or a combining
//     mark (not enclosing) that does not start the label (this excludes Cc, Cf with bidi
//     controls and zero-width characters, Zs, surrogates, private use,
//     unassigned code points and all punctuation and symbols, among them
//     the dot look-alikes U+3002/FF0E/FF61 and the slash look-alikes
//     U+2044/2215), and no overlay mark that draws a slash,
//   - it uses one script, or Latin with Han and Japanese kana, Han with
//     Bopomofo, or Han with Hangul (UTS 39 "highly restrictive"),
//   - it is not made only of Cyrillic or Greek letters that look like
//     Latin ones ("аррӏе"),
//   - and it passes the Bidi rule of RFC 5893 when it holds a right-to-left
//     character (and then so must every other label of the host).
// Otherwise only the A-label is shown. Valid look-alikes within one script
// ("gọọgle", "ɡoogle", "ѕкуре", "paypa丨") still pass: a known limit of this
// decoder, mitigated by the A-label line and the marking (ADR 0447 names
// the checks later packages owe). The production extension takes
// normalisation and comparison of hostnames from the Rust core (one
// implementation for all clients); this decoder only decides what to show.

const BASE = 36;
const T_MIN = 1;
const T_MAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;
const MAX_INT = 0x7fffffff;
const MAX_CODE_POINT = 0x10ffff;

function adapt(delta: number, points: number, first: boolean): number {
  let d = first ? Math.floor(delta / DAMP) : Math.floor(delta / 2);
  d += Math.floor(d / points);
  let k = 0;
  while (d > Math.floor(((BASE - T_MIN) * T_MAX) / 2)) {
    d = Math.floor(d / (BASE - T_MIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - T_MIN + 1) * d) / (d + SKEW));
}

/** Value of a Punycode digit, or BASE for anything else. */
function digit(code: number): number {
  if (code >= 48 && code <= 57) return code - 22;
  if (code >= 65 && code <= 90) return code - 65;
  if (code >= 97 && code <= 122) return code - 97;
  return BASE;
}

function digitChar(d: number): string {
  return String.fromCharCode(d < 26 ? d + 97 : d + 22);
}

function threshold(k: number, bias: number): number {
  return k <= bias ? T_MIN : k >= bias + T_MAX ? T_MAX : k - bias;
}

/**
 * Decodes one Punycode string (without "xn--") per RFC 3492 §6.2, with its
 * overflow checks; throws on malformed input. Says nothing about whether
 * the result is fit to show: see `readableLabel`.
 */
export function decodeLabel(input: string): string {
  const delimiter = input.lastIndexOf("-");
  const out: number[] = [];
  for (let j = 0; j < Math.max(0, delimiter); j++) {
    const c = input.charCodeAt(j);
    if (c >= 0x80) throw new Error("punycode: non-basic code point");
    out.push(c);
  }
  let n = INITIAL_N;
  let i = 0;
  let bias = INITIAL_BIAS;
  let at = delimiter >= 0 ? delimiter + 1 : 0;
  while (at < input.length) {
    const old = i;
    let w = 1;
    for (let k = BASE; ; k += BASE) {
      if (at >= input.length) throw new Error("punycode: truncated");
      const d = digit(input.charCodeAt(at++));
      if (d >= BASE) throw new Error("punycode: bad digit");
      if (d > Math.floor((MAX_INT - i) / w)) throw new Error("punycode: overflow");
      i += d * w;
      const t = threshold(k, bias);
      if (d < t) break;
      if (w > Math.floor(MAX_INT / (BASE - t))) throw new Error("punycode: overflow");
      w *= BASE - t;
    }
    const length = out.length + 1;
    bias = adapt(i - old, length, old === 0);
    if (Math.floor(i / length) > MAX_INT - n) throw new Error("punycode: overflow");
    n += Math.floor(i / length);
    i %= length;
    if (n > MAX_CODE_POINT || (n >= 0xd800 && n <= 0xdfff)) throw new Error("punycode: not a scalar value");
    out.splice(i, 0, n);
    i++;
  }
  return String.fromCodePoint(...out);
}

/** Encodes a string of code points per RFC 3492 §6.3 (without "xn--"). */
export function encodeLabel(input: string): string {
  const points = Array.from(input, (c) => c.codePointAt(0) ?? 0);
  let out = points
    .filter((c) => c < 0x80)
    .map((c) => String.fromCharCode(c))
    .join("");
  const basic = out.length;
  let handled = basic;
  if (basic > 0) out += "-";
  let n = INITIAL_N;
  let delta = 0;
  let bias = INITIAL_BIAS;
  while (handled < points.length) {
    const m = Math.min(...points.filter((c) => c >= n));
    if (m - n > Math.floor((MAX_INT - delta) / (handled + 1))) throw new Error("punycode: overflow");
    delta += (m - n) * (handled + 1);
    n = m;
    for (const c of points) {
      if (c < n && ++delta > MAX_INT) throw new Error("punycode: overflow");
      if (c !== n) continue;
      let q = delta;
      for (let k = BASE; ; k += BASE) {
        const t = threshold(k, bias);
        if (q < t) break;
        out += digitChar(t + ((q - t) % (BASE - t)));
        q = Math.floor((q - t) / (BASE - t));
      }
      out += digitChar(q);
      bias = adapt(delta, handled + 1, handled === basic);
      delta = 0;
      handled++;
    }
    delta++;
    n++;
  }
  return out;
}

/** Overlay marks that draw a slash or a stroke through the letter before them. */
const OVERLAYS = new Set([0x0334, 0x0335, 0x0336, 0x0337, 0x0338, 0x20d2, 0x20d3, 0x20d8, 0x20e5, 0x20e6, 0x20ea, 0x20eb]);

/** What a readable label may consist of: letters, digits, hyphen, marks. */
const ALLOWED = /^[\p{L}\p{Mn}\p{Mc}\p{Nd}-]$/u;
const UPPER = /^[\p{Lu}\p{Lt}]$/u;
const MARK = /^\p{M}$/u;
const NEUTRAL = /^[\p{Script=Common}\p{Script=Inherited}]$/u;
const IGNORABLE = /^\p{Default_Ignorable_Code_Point}$/u;
const CASE_FOLDED_AWAY = /^\p{Changes_When_NFKC_Casefolded}$/u;
/** The IDNA 2008 deviations a label may keep although the case fold changes them. */
const DEVIATIONS = new Set(["\u00df", "\u03c2"]);
/** Conjoining Hangul jamo (Hangul_Syllable_Type L, V, T), disallowed by IDNA 2008. */
const JAMO = /^[\u1100-\u11ff\ua960-\ua97f\ud7b0-\ud7ff]$/u;
/** Combining marks one base character may carry. */
const MAX_MARKS = 2;

/**
 * Scripts the check can name. A letter of any other script makes the label
 * unreadable for this decoder (the A-label is shown), which is safe.
 */
const SCRIPTS: readonly [string, RegExp][] = [
  "Latin",
  "Greek",
  "Cyrillic",
  "Armenian",
  "Hebrew",
  "Arabic",
  "Syriac",
  "Thaana",
  "Devanagari",
  "Bengali",
  "Gurmukhi",
  "Gujarati",
  "Oriya",
  "Tamil",
  "Telugu",
  "Kannada",
  "Malayalam",
  "Sinhala",
  "Thai",
  "Lao",
  "Tibetan",
  "Myanmar",
  "Georgian",
  "Hangul",
  "Ethiopic",
  "Khmer",
  "Mongolian",
  "Hiragana",
  "Katakana",
  "Bopomofo",
  "Han",
].map((s) => [s, new RegExp(`^\\p{Script=${s}}$`, "u")]);

/** Script sets UTS 39 calls "highly restrictive" besides a single script. */
const MIXES: readonly (readonly string[])[] = [
  ["Latin", "Han", "Hiragana", "Katakana"],
  ["Latin", "Han", "Bopomofo"],
  ["Latin", "Han", "Hangul"],
];

/** Cyrillic and Greek letters that pass for Latin ones (whole-script confusables). */
const LATIN_LOOKALIKES = new Set(Array.from("асԁеһіјӏорԛѕԝхуъьҽпгѵѡаеорсухαικνορτυχ"));

function scriptOf(ch: string): string | undefined {
  if (NEUTRAL.test(ch)) return "";
  return SCRIPTS.find(([, re]) => re.test(ch))?.[0];
}

type Bidi = "L" | "R" | "AL" | "AN" | "EN" | "ES" | "NSM";

/**
 * Bidi_Class of a code point a readable label may hold (letters, digits,
 * hyphen, marks; anything else is refused before this is asked). JavaScript
 * has no Bidi_Class property, so the right-to-left scripts the decoder knows
 * are named: Hebrew is R; Arabic, Syriac and Thaana are AL.
 */
function bidiClass(ch: string): Bidi {
  const cp = ch.codePointAt(0) ?? 0;
  if (cp >= 0x30 && cp <= 0x39) return "EN";
  if (cp === 0x2d) return "ES";
  if (cp >= 0x0660 && cp <= 0x0669) return "AN";
  if (cp >= 0x06f0 && cp <= 0x06f9) return "EN";
  if (/^[\p{Mn}\p{Me}]$/u.test(ch)) return "NSM";
  if (/^\p{Script=Hebrew}$/u.test(ch)) return "R";
  if (/^[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Thaana}]$/u.test(ch)) return "AL";
  return "L";
}

/** True if a label holds a right-to-left character (makes the host a "Bidi domain name"). */
export function isRtlLabel(label: string): boolean {
  return Array.from(label).some((c) => {
    const b = bidiClass(c);
    return b === "R" || b === "AL" || b === "AN";
  });
}

/** Why a label breaks the Bidi rule of RFC 5893 §2, or undefined if it keeps it. */
export function bidiReason(label: string): string | undefined {
  const classes = Array.from(label, bidiClass);
  const first = classes[0];
  // 1. The first character is L, R or AL.
  if (first !== "L" && first !== "R" && first !== "AL") return "bidi: must start with a letter";
  let end = classes.length - 1;
  while (end > 0 && classes[end] === "NSM") end--;
  const last = classes[end];
  if (first === "L") {
    // 5. Only L, EN, ES, CS, ET, ON, BN, NSM; 6. ends with L or EN.
    if (classes.some((c) => c === "R" || c === "AL" || c === "AN")) return "bidi: right-to-left in a left-to-right label";
    if (last !== "L" && last !== "EN") return "bidi: left-to-right label must end with a letter or digit";
    return undefined;
  }
  // 2. Only R, AL, AN, EN, ES, CS, ET, ON, BN, NSM; 3. ends with R, AL, EN or AN; 4. not EN and AN together.
  if (classes.includes("L")) return "bidi: left-to-right in a right-to-left label";
  if (last !== "R" && last !== "AL" && last !== "EN" && last !== "AN") return "bidi: right-to-left label must end with a letter or digit";
  if (classes.includes("EN") && classes.includes("AN")) return "bidi: European and Arabic digits together";
  return undefined;
}

/** Why a decoded label is not fit to show, or undefined if it is. */
export function unreadableReason(label: string): string | undefined {
  const chars = Array.from(label);
  if (chars.length === 0) return "empty";
  if (chars.every((c) => (c.codePointAt(0) ?? 0) < 0x80)) return "all ASCII";
  if (label.normalize("NFC") !== label) return "not NFC";
  if (label.normalize("NFKC").toLowerCase() !== label) return "not NFKC lower case";
  if (label.startsWith("-") || label.endsWith("-")) return "hyphen at an end";
  if (MARK.test(chars[0] ?? "")) return "combining mark at the start";
  const scripts = new Set<string>();
  let marks: string[] = [];
  for (const ch of chars) {
    const cp = ch.codePointAt(0) ?? 0;
    const hex = cp.toString(16).toUpperCase().padStart(4, "0");
    if (!ALLOWED.test(ch)) return `disallowed code point U+${hex}`;
    if (IGNORABLE.test(ch)) return `default ignorable U+${hex}`;
    if (CASE_FOLDED_AWAY.test(ch) && !DEVIATIONS.has(ch)) return `changed by the NFKC case fold U+${hex}`;
    if (JAMO.test(ch)) return `conjoining Hangul jamo U+${hex}`;
    if (UPPER.test(ch)) return "upper case";
    if (OVERLAYS.has(cp)) return "overlay mark";
    if (MARK.test(ch)) {
      if (marks.includes(ch)) return `repeated mark U+${hex}`;
      marks.push(ch);
      if (marks.length > MAX_MARKS) return "more than two marks on one character";
    } else {
      marks = [];
    }
    const script = scriptOf(ch);
    if (script === undefined) return `unknown script at U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
    // Fullwidth digits, modifier letters and the like belong to no script.
    if (script === "" && cp >= 0x80 && !MARK.test(ch)) return `script-neutral U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
    if (script !== "") scripts.add(script);
  }
  if (scripts.size > 1 && !MIXES.some((mix) => [...scripts].every((s) => mix.includes(s)))) return `mixed scripts: ${[...scripts].join(", ")}`;
  const only = [...scripts][0];
  if (scripts.size === 1 && (only === "Cyrillic" || only === "Greek")) {
    const letters = chars.filter((c) => scriptOf(c) === only);
    if (letters.every((c) => LATIN_LOOKALIKES.has(c))) return "looks like Latin";
  }
  if (isRtlLabel(label)) return bidiReason(label);
  return undefined;
}

const LDH = /^[a-z0-9-]{1,63}$/;

/**
 * The readable form of one A-label, or undefined if the label is not an
 * A-label or its readable form is not fit to show. `label` is compared
 * case-insensitively ("XN--" is the same label) when it is all in one case;
 * a label in mixed case carries the case annotations of RFC 3492 §A
 * ("xn--Mnchen-3ya" spells "München", which no valid label holds), so it
 * is not shown readable.
 */
export function readableLabel(label: string): string | undefined {
  const a = label.toLowerCase();
  if (label !== a && label !== label.toUpperCase()) return undefined;
  if (!LDH.test(a) || !a.startsWith("xn--")) return undefined;
  const code = a.slice(4);
  let u: string;
  try {
    u = decodeLabel(code);
    if (encodeLabel(u) !== code) return undefined;
  } catch {
    return undefined;
  }
  return unreadableReason(u) === undefined ? u : undefined;
}

/** How a hostname is shown. */
export type HostDisplay =
  /** A plain ASCII host: shown as it is. */
  | { kind: "ascii"; aLabel: string }
  /** An IDN host this decoder vouches for: readable form and A-label. */
  | { kind: "idn"; aLabel: string; readable: string }
  /** An IDN host it does not vouch for (or junk): only the A-label, escaped. */
  | { kind: "alabel"; aLabel: string };

/** Anything outside printable ASCII, written as \u{…} so it cannot act on the text around it. */
export function escapeHost(host: string): string {
  return Array.from(host, (c) => {
    const cp = c.codePointAt(0) ?? 0;
    return cp > 0x20 && cp < 0x7f ? c : `\\u{${cp.toString(16).toUpperCase()}}`;
  }).join("");
}

/**
 * Decides how to show a hostname given in A-label form. ASCII is lower-cased
 * (hostnames are case-insensitive and browsers report them in lower case).
 * One label that fails makes the whole host show as A-label only.
 */
export function displayHost(host: string): HostDisplay {
  const aLabel = escapeHost(host.replace(/[A-Z]+/g, (s) => s.toLowerCase()));
  if (aLabel !== host.toLowerCase() || !/^[a-z0-9.-]*$/.test(aLabel)) return { kind: "alabel", aLabel };
  const labels = aLabel.split(".");
  if (!labels.some((l) => l.startsWith("xn--"))) return { kind: "ascii", aLabel };
  const given = host.split(".");
  const readable: string[] = [];
  for (const [i, l] of labels.entries()) {
    if (!l.startsWith("xn--")) {
      readable.push(l);
      continue;
    }
    const r = readableLabel(given[i] ?? l);
    if (r === undefined) return { kind: "alabel", aLabel };
    readable.push(r);
  }
  // A host with a right-to-left label is a Bidi domain name: every label,
  // the ASCII ones too, must keep the Bidi rule (RFC 5893 §2).
  if (readable.some(isRtlLabel) && readable.some((l) => l !== "" && bidiReason(l) !== undefined)) return { kind: "alabel", aLabel };
  return { kind: "idn", aLabel, readable: readable.join(".") };
}

/** The readable form of a host where it is safe to show, else its A-label form. */
export function toUnicodeHost(host: string): string {
  const d = displayHost(host);
  return d.kind === "idn" ? d.readable : d.aLabel;
}

/**
 * A host for running text ("Der Eintrag gehört zu …"): "bücher.example
 * (xn--bcher-kva.example)" for an IDN host shown readable, else the A-label.
 */
export function hostForText(host: string): string {
  const d = displayHost(host);
  return d.kind === "idn" ? `${d.readable} (${d.aLabel})` : d.aLabel;
}
