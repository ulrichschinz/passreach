// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Demo data for the pattern book. Every sigil and home seal here is real
// pr-sigil output (work package D-02), rendered by its example and copied in
// by `just demo-sigils` (design/demo-sigils.mjs, ADR 0445).

import type { SigilSource } from "../ui";
import app from "./sigils/app-com.example.app.svg?raw";
import bbc from "./sigils/bbc.co.uk.svg?raw";
import brand from "./sigils/brand-on-brass.svg?raw";
import buecher from "./sigils/buecher.example.svg?raw";
import example20 from "./sigils/example.com-20.svg?raw";
import example from "./sigils/example.com.svg?raw";
import github from "./sigils/github.com.svg?raw";
import item from "./sigils/item.svg?raw";
import override from "./sigils/override-letters.svg?raw";
import paypa1 from "./sigils/paypa1.com.svg?raw";
import paypal from "./sigils/paypal.com.svg?raw";
import sparkasse20 from "./sigils/sparkasse.de-20.svg?raw";
import sparkasse from "./sigils/sparkasse.de.svg?raw";
import wikipedia from "./sigils/wikipedia.org.svg?raw";

export { homeSeals } from "./sigils/home-seals";

const svg = (s: string): SigilSource => ({ kind: "svg", svg: s });

export const sigils = {
  example: svg(example),
  example20: svg(example20),
  github: svg(github),
  wikipedia: svg(wikipedia),
  buecher: svg(buecher),
  sparkasse: svg(sparkasse),
  sparkasse20: svg(sparkasse20),
  paypal: svg(paypal),
  paypa1: svg(paypa1),
  bbc: svg(bbc),
  app: svg(app),
  item: svg(item),
  override: svg(override),
};

/** The logo: the sigil of "passreach" (kind brand) on a brass tile with ink stroke (docs/09 §5). */
export const brandSigil = svg(brand);

export const commands = ["generieren", "sperren", "neu login", "sync", "gerät hinzufügen"] as const;

/**
 * How long the demo takes to check a master password. Demo data standing in
 * for Argon2id (up to 1.5 s by design, 07 §3), not a design value: the busy
 * state of the lock form has to be visible somewhere.
 */
export const demoUnlockMs = 1200;

export const demoPassword = "vK7#q2Lm-9wR$4tz";
export const demoCodes = ["482913", "107356", "559204", "731068"] as const;
