// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The strict display decoder (src/ui/punycode.ts, critique round 3, N1):
// the sample strings of RFC 3492 §7.1 both ways, and every way the critic
// made the readable hostname lie. A host that fails shows only its A-label.
// These tests need no browser; they run once per project like the rest.

import { expect, test } from "@playwright/test";
import { decodeLabel, displayHost, encodeLabel, hostForText, readableLabel, unreadableReason } from "../src/ui/punycode";

const cp = (s: string) => String.fromCodePoint(...s.trim().split(/\s+/).map((x) => parseInt(x, 16)));

/** RFC 3492 §7.1 (A)–(S): Unicode string, Punycode (with the RFC's mixed-case annotations). */
const RFC_3492: readonly (readonly [string, string, string])[] = [
  ["A Arabic (Egyptian)", cp("0644 064A 0647 0645 0627 0628 062A 0643 0644 0645 0648 0634 0639 0631 0628 064A 061F"), "egbpdaj6bu4bxfgehfvwxn"],
  ["B Chinese (simplified)", cp("4ED6 4EEC 4E3A 4EC0 4E48 4E0D 8BF4 4E2D 6587"), "ihqwcrb4cv8a8dqg056pqjye"],
  ["C Chinese (traditional)", cp("4ED6 5011 7232 4EC0 9EBD 4E0D 8AAA 4E2D 6587"), "ihqwctvzc91f659drss3x8bo0yb"],
  ["D Czech", cp("0050 0072 006F 010D 0070 0072 006F 0073 0074 011B 006E 0065 006D 006C 0075 0076 00ED 010D 0065 0073 006B 0079"), "Proprostnemluvesky-uyb24dma41a"],
  ["E Hebrew", cp("05DC 05DE 05D4 05D4 05DD 05E4 05E9 05D5 05D8 05DC 05D0 05DE 05D3 05D1 05E8 05D9 05DD 05E2 05D1 05E8 05D9 05EA"), "4dbcagdahymbxekheh6e0a7fei0b"],
  [
    "F Hindi (Devanagari)",
    cp("092F 0939 0932 094B 0917 0939 093F 0928 094D 0926 0940 0915 094D 092F 094B 0902 0928 0939 0940 0902 092C 094B 0932 0938 0915 0924 0947 0939 0948 0902"),
    "i1baa7eci9glrd9b2ae1bj0hfcgg6iyaf8o0a1dig0cd",
  ],
  ["G Japanese (kanji and hiragana)", cp("306A 305C 307F 3093 306A 65E5 672C 8A9E 3092 8A71 3057 3066 304F 308C 306A 3044 306E 304B"), "n8jok5ay5dzabd5bym9f0cm5685rrjetr6pdxa"],
  [
    "H Korean (Hangul syllables)",
    cp("C138 ACC4 C758 BAA8 B4E0 C0AC B78C B4E4 C774 D55C AD6D C5B4 B97C C774 D574 D55C B2E4 BA74 C5BC B9C8 B098 C88B C744 AE4C"),
    "989aomsvi5e83db1d2a355cv1e0vak1dwrv93d5xbh15a0dt30a5jpsd879ccm6fea98c",
  ],
  ["I Russian (Cyrillic)", cp("043F 043E 0447 0435 043C 0443 0436 0435 043E 043D 0438 043D 0435 0433 043E 0432 043E 0440 044F 0442 043F 043E 0440 0443 0441 0441 043A 0438"), "b1abfaaepdrnnbgefbaDotcwatmq2g4l"],
  ["J Spanish", "PorquénopuedensimplementehablarenEspañol", "PorqunopuedensimplementehablarenEspaol-fmd56a"],
  [
    "K Vietnamese",
    cp("0054 1EA1 0069 0073 0061 006F 0068 1ECD 006B 0068 00F4 006E 0067 0074 0068 1EC3 0063 0068 1EC9 006E 00F3 0069 0074 0069 1EBF 006E 0067 0056 0069 1EC7 0074"),
    "TisaohkhngthchnitingVit-kjcr8268qyxafd2f1b9g",
  ],
  ["L 3<nen>B<gumi><kinpachi><sensei>", cp("0033 5E74 0042 7D44 91D1 516B 5148 751F"), "3B-ww4c5e180e575a65lsy2b"],
  ["M <amuro><namie>-with-SUPER-MONKEYS", `${cp("5B89 5BA4 5948 7F8E 6075")}-with-SUPER-MONKEYS`, "-with-SUPER-MONKEYS-pc58ag80a8qai00g7n9n"],
  ["N Hello-Another-Way-<sorezore><no><basho>", `Hello-Another-Way-${cp("305D 308C 305E 308C 306E 5834 6240")}`, "Hello-Another-Way--fc4qua05auwb3674vfr0b"],
  ["O <hitotsu><yane><no><shita>2", cp("3072 3068 3064 5C4B 6839 306E 4E0B 0032"), "2-u9tlzr9756bt3uc0v"],
  ["P Maji<de>Koi<suru>5<byou><mae>", `Maji${cp("3067")}Koi${cp("3059 308B")}5${cp("79D2 524D")}`, "MajiKoi5-783gue6qz075azm5e"],
  ["Q <pafii>de<runba>", `${cp("30D1 30D5 30A3 30FC")}de${cp("30EB 30F3 30D0")}`, "de-jg4avhby1noc0d"],
  ["R <sono><supiido><de>", cp("305D 306E 30B9 30D4 30FC 30C9 3067"), "d9juau41awczczp"],
  ["S -> $1.00 <-", "-> $1.00 <-", "-> $1.00 <--"],
];

test.describe("RFC 3492 §7.1 sample strings", () => {
  for (const [name, unicode, puny] of RFC_3492) {
    test(`(${name}) decodes and encodes`, () => {
      expect(decodeLabel(puny)).toBe(unicode);
      // The RFC marks letter case on some basic letters; decoding ignores it.
      expect(decodeLabel(puny.toLowerCase()).toLowerCase()).toBe(unicode.toLowerCase());
      expect(encodeLabel(unicode).toLowerCase()).toBe(puny.toLowerCase());
    });
  }
});

test("malformed Punycode throws: bad digit, truncation, overflow, beyond U+10FFFF, non-basic before the delimiter", () => {
  expect(() => decodeLabel("ab!c")).toThrow(/bad digit/);
  expect(() => decodeLabel("a-z")).toThrow(/truncated/);
  expect(() => decodeLabel("99999999999")).toThrow(/overflow|scalar/);
  expect(() => decodeLabel("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")).toThrow(/overflow|scalar/);
  expect(() => decodeLabel("\u00e9-abc")).toThrow(/non-basic/);
});

/** Hosts that must never show a readable form: the critic's attacks and their relatives. */
const ATTACKS: readonly (readonly [string, string])[] = [
  ["xn--abc-.example.com", "decodes to plain ASCII abc"],
  ["xn--paypal-.attacker.example", "decodes to plain ASCII paypal"],
  ["xn--.example.com", "empty label"],
  ["xn--a.example.com", "U+0080, a control character"],
  ["xn---abc.example.com", "leading delimiter: no round trip"],
  ["xn--ab-g4t.attacker.example", "RLO (U+202E) reverses the host"],
  ["xn--abc-7m0a.attacker.example", "zero-width space"],
  [`xn--${encodeLabel("pay\u00adpal")}.attacker.example`, "soft hyphen"],
  [`xn--${encodeLabel("bank\u200d")}.attacker.example`, "zero-width joiner"],
  [`xn--${encodeLabel("a\u200cb")}.attacker.example`, "zero-width non-joiner"],
  ["xn--paypalcom-bk3h.attacker.example", "ideographic full stop U+3002"],
  [`xn--${encodeLabel("paypal\uff0ecom")}.attacker.example`, "fullwidth full stop U+FF0E"],
  [`xn--${encodeLabel("paypal\uff61com")}.attacker.example`, "halfwidth ideographic full stop U+FF61"],
  [`xn--${encodeLabel("google\u2215login")}.attacker.example`, "division slash U+2215"],
  [`xn--${encodeLabel("google\u2044login")}.attacker.example`, "fraction slash U+2044"],
  [`xn--${encodeLabel("a\u00a0b")}.attacker.example`, "no-break space (Zs)"],
  [`xn--${encodeLabel("\u0301abc")}.attacker.example`, "combining mark at the start"],
  [`xn--${encodeLabel("evil\u0338")}.attacker.example`, "slash overlay U+0338"],
  [`xn--${encodeLabel("a\ue000b")}.attacker.example`, "private use"],
  [`xn--${encodeLabel("a\u0378b")}.attacker.example`, "unassigned code point"],
  [`xn--${encodeLabel("\u00dcber")}.de`, "upper case in the Unicode form"],
  ["xn--pypal-4ve.com", "Latin with one Cyrillic a: mixed scripts"],
  [`xn--${encodeLabel("p\u03b1ypal")}.com`, "Latin with Greek alpha: mixed scripts"],
  ["xn--80ak6aa92e.com", "all-Cyrillic look-alike of apple"],
  ["xn--ls8h.la", "emoji (a symbol, not a letter)"],
  [`xn--${encodeLabel("ab\uff11")}.com`, "fullwidth digit"],
  [`xn--${encodeLabel("u\u0308")}.example`, "not NFC"],
  ["xn--99999999999.com", "overflow"],
  ["xn--a\u0301bc.example", "non-ASCII in the A-label itself"],
];

test.describe("a readable form that would lie is never shown", () => {
  for (const [host, why] of ATTACKS) {
    test(`${why}: ${host}`, () => {
      const d = displayHost(host);
      expect(d.kind, JSON.stringify(d)).toBe("alabel");
      // What is shown is printable ASCII only.
      expect(d.aLabel).toMatch(/^[\x21-\x7e]+$/);
      expect(hostForText(host)).toBe(d.aLabel);
    });
  }

  test("a lone surrogate never comes out of the decoder", () => {
    // Punycode for U+D800: the decoder refuses it as not a scalar value.
    const n = 0xd800 - 0x80;
    let s = "";
    let q = n;
    // Single-digit-per-step encoding of delta n for the first code point,
    // using the bias rules of RFC 3492 (bias 72): thresholds 1, 1, 26 …
    for (let k = 36; ; k += 36) {
      const t = k <= 72 ? 1 : k >= 72 + 26 ? 26 : k - 72;
      if (q < t) {
        s += String.fromCharCode(q < 26 ? q + 97 : q + 22);
        break;
      }
      const d = t + ((q - t) % (36 - t));
      s += String.fromCharCode(d < 26 ? d + 97 : d + 22);
      q = Math.floor((q - t) / (36 - t));
    }
    expect(() => decodeLabel(s)).toThrow(/scalar/);
    expect(displayHost(`xn--${s}.example`).kind).toBe("alabel");
  });
});

/**
 * Critique round 4, M1: readable forms that UTS 46 forbids (so a browser
 * maps or refuses them), among them exact visual twins of ASCII names.
 * Every case of the critic's corpus that was shown readable before.
 */
const UTS46_FORBIDDEN: readonly (readonly [string, string])[] = [
  ["micro\u017foft", "long s U+017F (NFKC maps it to s)"],
  ["pro\ufb01le", "ligature fi U+FB01"],
  ["\u01c9ubljana", "lj U+01C9"],
  ["\u0133sselmeer", "ij U+0133"],
  ["\uff47\uff4f\uff4f\uff47\uff4c\uff45", "fullwidth google"],
  ["paypa\uff4c", "paypal with one fullwidth l"],
  ["\u00aapple", "feminine ordinal U+00AA"],
  ["g\u00bagle", "masculine ordinal U+00BA"],
  ["\u02b0ttp", "modifier letter h U+02B0"],
  ["\u03f2\u03bf\u03f2\u03b1", "Greek lunate sigma U+03F2"],
  ["paypa\u3163", "Hangul compatibility jamo U+3163 as l"],
  ["paypa\u1175", "conjoining Hangul jamo U+1175 as l"],
  ["g\u3147\u3147gle", "Hangul compatibility jamo U+3147 as o"],
  ["pay\u3161pal", "Hangul compatibility jamo U+3161 as a dash"],
  ["paypal\u3164", "Hangul filler U+3164 (draws nothing): looks like paypal"],
  ["paypal\u115f", "Hangul choseong filler U+115F"],
  ["paypal\u1160", "Hangul jungseong filler U+1160"],
  ["paypal\uffa0", "halfwidth Hangul filler U+FFA0"],
  ["paypal\u034f", "combining grapheme joiner U+034F: looks like paypal"],
  ["pay\u034fpal", "combining grapheme joiner inside"],
  ["paypal\ufe0f", "variation selector 16: looks like paypal"],
  ["paypal\ufe00", "variation selector 1"],
  ["paypal\u{e0100}", "variation selector 17"],
  ["paypal\u20ea", "leftward arrow overlay U+20EA"],
  ["paypal\u20eb", "long double solidus overlay U+20EB"],
  ["paypal\u0345", "ypogegrammeni U+0345 (case fold maps it to iota)"],
  [`paypal${"\u0300".repeat(20)}`, "twenty stacked graves"],
  ["paypal\u0300\u0300", "the same mark twice"],
  ["paypal\u0300\u0301\u0302", "three marks on one letter"],
  ["\u0660\u0661", "Arabic-Indic digits only (Bidi rule 1)"],
  ["\u0661\u0662\u0663", "Arabic-Indic digits only, three"],
  ["\u1e9b", "long s with dot above U+1E9B"],
  ["\u0587", "Armenian ligature ech yiwn U+0587"],
  ["\u0e33", "Thai sara am U+0E33 (NFKC decomposes it)"],
  ["123\u05e9\u05dc\u05d5\u05dd", "digits before Hebrew (Bidi rule 1)"],
  ["\u05e9\u05dc\u05d5\u05ddabc", "Hebrew with Latin (Bidi rule 2)"],
  ["\u05e9\u05dc\u05d5\u05dd1\u0661", "European and Arabic digits together (Bidi rule 4)"],
];

test.describe("M1: what UTS 46 forbids is never shown readable", () => {
  for (const [raw, why] of UTS46_FORBIDDEN) {
    test(why, () => {
      const host = `xn--${encodeLabel(raw)}.attacker.example`;
      expect(unreadableReason(raw), raw).toBeDefined();
      const d = displayHost(host);
      expect(d.kind, JSON.stringify(d)).toBe("alabel");
      expect(d.aLabel).toBe(host);
      expect(hostForText(host)).toBe(host);
    });
  }

  test("a label in mixed case carries case annotations and is not shown readable", () => {
    expect(displayHost(`xn--${encodeLabel("M\u00fcnchen")}.attacker.example`).kind).toBe("alabel");
    expect(displayHost("Xn--MnChEn-3Ya.De").kind).toBe("alabel");
    // All upper or all lower case is the same label.
    expect(displayHost("XN--MNCHEN-3YA.DE").kind).toBe("idn");
  });

  test("a host with a right-to-left label keeps the Bidi rule in every label", () => {
    const hebrew = `xn--${encodeLabel("\u05e9\u05dc\u05d5\u05dd")}`;
    expect(displayHost(`${hebrew}.com`).kind).toBe("idn");
    expect(displayHost(`login.${hebrew}.com`).kind).toBe("idn");
    // An ASCII label that starts with a digit breaks rule 1 in a Bidi domain name.
    expect(displayHost(`1login.${hebrew}.com`).kind).toBe("alabel");
  });

  test("honest labels stay readable: deviations, final sigma, two marks, right-to-left with digits", () => {
    for (const raw of [
      "fa\u00df",
      "stra\u00dfe",
      "\u03b5\u03bb\u03bb\u03ac\u03c2",
      "caf\u00e9",
      "\u05e9\u05dc\u05d5\u05dd123",
      "\u05e9-\u05dc",
      "\u0645\u062b\u0627\u0644",
      "\u0915\u094d\u0937",
      "\u1ec7a",
    ]) {
      expect(unreadableReason(raw), raw).toBeUndefined();
      expect(displayHost(`xn--${encodeLabel(raw)}.example`).kind, raw).toBe("idn");
    }
  });

  test("every new check names its reason", () => {
    expect(unreadableReason("paypal\u034f")).toBe("default ignorable U+034F");
    expect(unreadableReason("micro\u017foft")).toBe("not NFKC lower case");
    expect(unreadableReason("paypal\u0345")).toBe("changed by the NFKC case fold U+0345");
    expect(unreadableReason("paypa\u1175")).toBe("conjoining Hangul jamo U+1175");
    expect(unreadableReason("paypal\u0300\u0300")).toBe("repeated mark U+0300");
    expect(unreadableReason("paypal\u0300\u0301\u0302")).toBe("more than two marks on one character");
    expect(unreadableReason("paypal\u20eb")).toBe("overlay mark");
    expect(unreadableReason("123\u05e9")).toBe("bidi: must start with a letter");
  });
});

test("real IDN hosts are shown readable, with their A-label", () => {
  for (const [host, readable] of [
    ["xn--bcher-kva.example", "bücher.example"],
    ["xn--mnchen-3ya.de", "münchen.de"],
    ["XN--MNCHEN-3YA.DE", "münchen.de"],
    ["xn--fiqs8s.cn", "中国.cn"],
    ["xn--wgv71a119e.jp", "日本語.jp"],
    ["xn--mgbh0fb.xn--kgbechtv", "مثال.إختبار"],
    [`xn--${encodeLabel("пример")}.xn--p1ai`, "пример.рф"],
    [`xn--${encodeLabel("ελληνικά")}.gr`, "ελληνικά.gr"],
    [`xn--${encodeLabel("東京abc")}.jp`, "東京abc.jp"],
  ] as const) {
    const d = displayHost(host);
    expect(d, host).toEqual({ kind: "idn", aLabel: host.toLowerCase(), readable });
    expect(hostForText(host)).toBe(`${readable} (${host.toLowerCase()})`);
  }
  expect(displayHost("login.example.com")).toEqual({ kind: "ascii", aLabel: "login.example.com" });
});

test("every check names its reason", () => {
  expect(unreadableReason("abc")).toBe("all ASCII");
  expect(unreadableReason("")).toBe("empty");
  expect(unreadableReason("a\u202eb")).toMatch(/disallowed code point U\+202E/);
  expect(unreadableReason("p\u0430ypal")).toMatch(/mixed scripts: Latin, Cyrillic/);
  expect(unreadableReason("\u0430\u0440\u0440\u04cf\u0435")).toBe("looks like Latin");
  expect(unreadableReason("bücher")).toBeUndefined();
  expect(readableLabel("xn--bcher-kva")).toBe("bücher");
  expect(readableLabel("bcher-kva")).toBeUndefined();
});
