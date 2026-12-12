// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Punycode decoding (RFC 3492) for display only. Hosts are compared in
// A-label form (docs/08 §6); the UI shows the readable form and, for hosts
// with non-ASCII characters, the A-label form as well. Browsers hand out
// A-labels and have no decoder of their own.

const BASE = 36;
const T_MIN = 1;
const T_MAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;

function adapt(delta: number, points: number, first: boolean): number {
  let d = first ? Math.floor(delta / DAMP) : delta >> 1;
  d += Math.floor(d / points);
  let k = 0;
  while (d > ((BASE - T_MIN) * T_MAX) >> 1) {
    d = Math.floor(d / (BASE - T_MIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - T_MIN + 1) * d) / (d + SKEW));
}

function digit(code: number): number {
  if (code >= 48 && code <= 57) return code - 22;
  if (code >= 65 && code <= 90) return code - 65;
  if (code >= 97 && code <= 122) return code - 97;
  return BASE;
}

/** Decodes one Punycode label (without "xn--"); throws on malformed input. */
export function decodeLabel(input: string): string {
  const delimiter = input.lastIndexOf("-");
  const out = delimiter > 0 ? Array.from(input.slice(0, delimiter)) : [];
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
      i += d * w;
      const t = k <= bias ? T_MIN : k >= bias + T_MAX ? T_MAX : k - bias;
      if (d < t) break;
      w *= BASE - t;
    }
    const length = out.length + 1;
    bias = adapt(i - old, length, old === 0);
    n += Math.floor(i / length);
    i %= length;
    out.splice(i, 0, String.fromCodePoint(n));
    i++;
  }
  return out.join("");
}

/** The readable (Unicode) form of a hostname; labels that fail to decode stay as they are. */
export function toUnicodeHost(host: string): string {
  return host
    .split(".")
    .map((label) => {
      if (!label.toLowerCase().startsWith("xn--")) return label;
      try {
        return decodeLabel(label.slice(4));
      } catch {
        return label;
      }
    })
    .join(".");
}
