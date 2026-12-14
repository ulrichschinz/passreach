// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// A rough strength estimate for a master password the person types
// (09 §6.5 step 2). It only guides; the client enforces the minimum length.
// Conservative: character-pool entropy, cut down for repeats, runs and
// common patterns, so a meter never praises "Password1234".

import { strengthOf, type Strength } from "../app/genStrength";

const COMMON = ["password", "passwort", "qwertz", "qwerty", "123456", "letmein", "admin", "welcome", "willkommen", "passreach", "iloveyou", "monkey", "dragon"];

/** Estimated bits for a typed master password. */
export function masterPasswordBits(pw: string): number {
  const chars = Array.from(pw); // code points; emoji sequences may count as several, which only lowers the estimate
  if (chars.length === 0) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  if (/[^\p{ASCII}]/u.test(pw)) pool += 40;
  // Count only "surprising" characters: a repeat of the previous one or a
  // step of +-1 from it (abc, 321) adds little.
  let effective = 0;
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i]?.codePointAt(0) ?? 0;
    const p = i > 0 ? (chars[i - 1]?.codePointAt(0) ?? 0) : -10;
    effective += Math.abs(c - p) <= 1 ? 0.25 : 1;
  }
  const unique = new Set(chars).size;
  effective = Math.min(effective, unique * 2);
  let bits = effective * Math.log2(Math.max(pool, 2));
  const lower = pw.toLowerCase();
  for (const w of COMMON) {
    if (lower.includes(w)) bits -= w.length * Math.log2(Math.max(pool, 2)) - 10;
  }
  return Math.max(0, bits);
}

export function masterPasswordStrength(pw: string): Strength {
  return strengthOf(masterPasswordBits(pw));
}
