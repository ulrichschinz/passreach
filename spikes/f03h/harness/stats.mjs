// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Distribution summary and two-sample Kolmogorov-Smirnov test for the reply
// timing cases (ADR 0311 R-V2). Adopted from the critique's jsonl-stats.mjs.

export const quantile = (a, p) => {
  const s = [...a].sort((x, y) => x - y);
  return s[Math.min(s.length - 1, Math.floor(p * s.length))];
};

export function describe(a) {
  if (!a?.length) return { n: 0 };
  const mean = a.reduce((x, y) => x + y, 0) / a.length;
  return { n: a.length, mean: +mean.toFixed(1), p10: quantile(a, 0.1), p50: quantile(a, 0.5), p90: quantile(a, 0.9), max: Math.max(...a) };
}

/** Two-sample KS: statistic D and the asymptotic p-value. */
export function ks(a, b) {
  if (!a?.length || !b?.length) return { d: null, p: null };
  const all = [...new Set([...a, ...b])].sort((x, y) => x - y);
  const cdf = (s, v) => s.filter((x) => x <= v).length / s.length;
  let d = 0;
  for (const v of all) d = Math.max(d, Math.abs(cdf(a, v) - cdf(b, v)));
  const n = (a.length * b.length) / (a.length + b.length);
  const l = (Math.sqrt(n) + 0.12 + 0.11 / Math.sqrt(n)) * d;
  let p = 0;
  for (let j = 1; j < 100; j++) p += 2 * (-1) ** (j - 1) * Math.exp(-2 * j * j * l * l);
  return { d: +d.toFixed(3), p: +Math.min(1, Math.max(0, p)).toFixed(4) };
}

/** Per-state summaries and pairwise KS for {state: samples[]}. */
export function compare(byState) {
  const keys = Object.keys(byState).filter((k) => byState[k]?.length);
  const out = { states: Object.fromEntries(keys.map((k) => [k, describe(byState[k])])), ks: {} };
  for (let i = 0; i < keys.length; i++) for (let j = i + 1; j < keys.length; j++) out.ks[`${keys[i]}~${keys[j]}`] = ks(byState[keys[i]], byState[keys[j]]);
  return out;
}

/**
 * R-V2 verdict for one channel: at least `minN` samples per state, medians
 * within `maxMedianDiffMs`, and no pairwise KS test with p < 0.01.
 */
export function sameDistribution(byState, { minN = 100, maxMedianDiffMs = 5 } = {}) {
  const c = compare(byState);
  const states = Object.values(c.states);
  if (states.length < 3) return `only ${states.length} states with samples`;
  const small = Object.entries(c.states).filter(([, v]) => v.n < minN);
  if (small.length) return `too few samples: ${small.map(([k, v]) => `${k} ${v.n}`).join(", ")}`;
  const med = states.map((v) => v.p50);
  if (Math.max(...med) - Math.min(...med) > maxMedianDiffMs) return `medians ${med.join("/")} ms differ by more than ${maxMedianDiffMs} ms`;
  const bad = Object.entries(c.ks).filter(([, v]) => v.p !== null && v.p < 0.01);
  return bad.length ? `KS p < 0.01: ${bad.map(([k, v]) => `${k} D=${v.d} p=${v.p}`).join(", ")}` : null;
}
