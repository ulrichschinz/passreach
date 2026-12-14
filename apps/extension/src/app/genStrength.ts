// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Entropy estimate of the generator's options (07 §4.4), the same formulas
// as pr-gen's `password_entropy` and `passphrase_entropy`. Describes the
// options only; the value itself comes from the client.

import type { PassphraseOptions, PasswordOptions } from "../shared/core";

const UPPER = 26;
const LOWER = 26;
const DIGITS = 10;
const SYMBOLS = 27;
/** How many of `pr_gen::AMBIGUOUS` (0 O 1 l I | ` ' ") each class loses; SYMBOLS holds none of them. */
const AMBIGUOUS = { upper: 2, lower: 1, digits: 2, symbols: 0 };
const WORDLIST_LEN = 7776;

/**
 * Entropy in bits, the same formulas as pr-gen (`password_entropy`,
 * `passphrase_entropy`): exact inclusion–exclusion for passwords where
 * every chosen class occurs at least once.
 */
export function passwordBits(o: PasswordOptions): number {
  const easy = o.easyToType ? AMBIGUOUS : { upper: 0, lower: 0, digits: 0, symbols: 0 };
  const classes = [
    o.uppercase ? UPPER - easy.upper : 0,
    o.lowercase ? LOWER - easy.lower : 0,
    o.digits ? DIGITS - easy.digits : 0,
    o.symbols ? SYMBOLS - easy.symbols : 0,
  ].filter((n) => n > 0);
  if (classes.length === 0) return 0;
  const n = classes.reduce((a, b) => a + b, 0);
  let fraction = 0;
  for (let mask = 0; mask < 1 << classes.length; mask++) {
    let missing = 0;
    let bits = 0;
    classes.forEach((size, i) => {
      if (mask & (1 << i)) {
        missing += size;
        bits++;
      }
    });
    const term = ((n - missing) / n) ** o.length;
    fraction += bits % 2 === 0 ? term : -term;
  }
  return o.length * Math.log2(n) + Math.log2(fraction);
}

export function passphraseBits(o: PassphraseOptions): number {
  return o.words * Math.log2(WORDLIST_LEN) + (o.includeNumber ? Math.log2(10 * o.words) : 0);
}

export type Strength = "weak" | "fair" | "strong" | "very-strong";

export function strengthOf(bits: number): Strength {
  return bits >= 100 ? "very-strong" : bits >= 75 ? "strong" : bits >= 50 ? "fair" : "weak";
}

