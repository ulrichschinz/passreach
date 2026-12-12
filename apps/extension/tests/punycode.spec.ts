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
