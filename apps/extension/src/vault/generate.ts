// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// A simple password generator for the item editor, until the pr-gen
// generator (lane gen) reaches the extension: 20 characters from letters,
// digits and a few symbols, drawn with crypto.getRandomValues and
// rejection sampling so every character is equally likely (no modulo bias).

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!@#%+=";

/** A random password of `length` characters (about 6 bits each). */
export function generatePassword(length = 20, random: (b: Uint8Array<ArrayBuffer>) => void = (b) => crypto.getRandomValues(b)): string {
  const n = ALPHABET.length;
  const limit = 256 - (256 % n);
  let out = "";
  const buf = new Uint8Array(64);
  while (out.length < length) {
    random(buf);
    for (const b of buf) {
      if (b >= limit) continue;
      out += ALPHABET.charAt(b % n);
      if (out.length === length) break;
    }
  }
  return out;
}

export const GENERATOR_ALPHABET = ALPHABET;
