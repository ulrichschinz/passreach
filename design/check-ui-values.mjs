// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// docs/09 §11 point 5: every colour, length, radius and duration in the
// extension comes from the tokens. Fails on
//   - hex colours, rgb()/hsl()/… colour functions, CSS named colours
//     (in CSS declarations and as string literals in scripts),
//   - absolute lengths px / rem / pt (any letter case),
//   - durations in ms or s,
//   - in scripts, a number literal as a timer delay (setTimeout/setInterval,
//     also with the delay on its own closing line), a number literal
//     assigned to a millisecond name (`*_MS`, `…Ms`, `ms`), and a timer whose
//     delay is a variable of the same file that holds a number literal,
// in .ts/.tsx/.js/.mjs/.css/.html files below the given directories,
// comments excluded. The tokens themselves (design/dist), dependencies,
// build output and the Playwright tests (which assert computed values)
// are never scanned. There is no allow-comment: a value that is needed
// belongs in design/tokens.json (ADR 0444). The exceptions (demo data and
// security limits) are listed in EXCEPTIONS below, by file and name, with
// their reason.
//
// Usage: node design/check-ui-values.mjs <dir>...
//        node design/check-ui-values.mjs --self-test

import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, relative } from "node:path";

// CSS Color Module 4 named colours (without transparent and currentColor,
// which carry no colour of their own).
const NAMED = (
  "aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue blueviolet brown " +
  "burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue darkcyan " +
  "darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange darkorchid " +
  "darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise darkviolet " +
  "deeppink deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite forestgreen fuchsia gainsboro " +
  "ghostwhite gold goldenrod gray green greenyellow grey honeydew hotpink indianred indigo ivory khaki " +
  "lavender lavenderblush lawngreen lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow " +
  "lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen lightskyblue lightslategray " +
  "lightslategrey lightsteelblue lightyellow lime limegreen linen magenta maroon mediumaquamarine " +
  "mediumblue mediumorchid mediumpurple mediumseagreen mediumslateblue mediumspringgreen mediumturquoise " +
  "mediumvioletred midnightblue mintcream mistyrose moccasin navajowhite navy oldlace olive olivedrab " +
  "orange orangered orchid palegoldenrod palegreen paleturquoise palevioletred papayawhip peachpuff peru " +
  "pink plum powderblue purple rebeccapurple red rosybrown royalblue saddlebrown salmon sandybrown " +
  "seagreen seashell sienna silver skyblue slateblue slategray slategrey snow springgreen steelblue tan " +
  "teal thistle tomato turquoise violet wheat white whitesmoke yellow yellowgreen"
).split(" ");
const NAMED_ALT = NAMED.join("|");

const COMMON = [
  { name: "hex colour", re: /(?<![\w&$])#[0-9A-Fa-f]{3,8}(?![\w-])/g },
  { name: "absolute length", re: /(?<![\w-])\d*\.?\d+(?:px|rem|pt)(?![\w-])/gi },
  { name: "duration", re: /(?<![\w.-])\d*\.?\d+m?s(?![\w-])/g },
  { name: "colour function", re: /\b(?:rgba?|hsla?|hwb|oklch|oklab|lab|lch|color)\(/g },
];
// A named colour as the value (or part of the value) of a CSS declaration.
const CSS_NAMED = { name: "named colour", re: new RegExp(`:[^;{}]*?\\b(?:${NAMED_ALT})\\b(?![\\w-])`, "gi") };
// A named colour as a whole string literal or attribute value in a script.
const SCRIPT_NAMED = { name: "named colour", re: new RegExp(`["'\`](?:${NAMED_ALT})["'\`]`, "gi") };
// A raw number as a timer delay or a millisecond constant in a script; the
// delay belongs in motion.* (design/dist/tokens.ts).
const SCRIPT_DELAY = [
  { name: "raw timer delay", re: /(?:set(?:Timeout|Interval)\([^;]*?,|^\s*\}\s*,)\s*\d+(?:\.\d+)?\s*\)/g },
  { name: "raw duration constant", re: /\b(?:\w*_MS|\w*[a-z0-9]Ms|ms)\s*[:=]\s*\d+/g },
];

/**
 * Named numbers that are not design values, by file (relative to the
 * scanned directory) and name. Keep this list short and give the reason.
 */
const EXCEPTIONS = [
  {
    file: "src/patterns/fixtures.ts",
    name: "demoUnlockMs",
    why: "demo data standing in for the Argon2id check of the pattern book's lock screen (07 §3), not a design value",
  },
  {
    file: "src/shared/limits.ts",
    name: "CAPTURE_MS",
    why: "security limit, not a design value (07 §4.3)",
  },
  {
    file: "src/shared/limits.ts",
    name: "CARRY_MS",
    why: "security limit, not a design value (07 §4.2)",
  },
  {
    file: "src/shared/limits.ts",
    name: "CEREMONY_MS",
    why: "security limit, not a design value (E-09)",
  },
  {
    file: "src/shared/limits.ts",
    name: "HOLD_TICK_MS",
    why: "security limit, not a design value (08 §10)",
  },
  {
    file: "src/shared/limits.ts",
    name: "HOLD_GAP_MS",
    why: "security limit, not a design value (spec/protocol.md §11.4)",
  },
  {
    file: "src/shared/limits.ts",
    name: "HOLD_DRIFT_MS",
    why: "security limit, not a design value (spec/protocol.md §11.4)",
  },
  {
    file: "src/shared/limits.ts",
    name: "ACTIVITY_MS",
    why: "security limit, not a design value (ADR 0712)",
  },
];

/** Names in this file that hold a number literal: `const pause = 300`. */
function numberNames(text) {
  return new Set(Array.from(text.matchAll(/\b(?:const|let|var)\s+(\w+)\s*(?::\s*number\s*)?=\s*\d+(?:\.\d+)?\s*[;,\n]/g), (m) => m[1]));
}

/** A timer whose delay is one of `names`. */
function timerWithName(line, names) {
  const out = [];
  for (const m of line.matchAll(/(?:set(?:Timeout|Interval)\([^;]*?,|^\s*\}\s*,)\s*(\w+)\s*\)/g)) {
    if (names.has(m[1])) out.push(m[0]);
  }
  return out;
}

const EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".css", ".html"]);
const SKIP = new Set(["node_modules", "dist", "test-results", "playwright-report", "tests"]);

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    if (SKIP.has(name)) continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) yield* walk(path);
    else if (EXTENSIONS.has(extname(name))) yield path;
  }
}

/** Blanks out comments, keeping line breaks so line numbers stay right. */
function stripComments(text, ext) {
  const blank = (m) => m.replace(/[^\n]/g, " ");
  let out = text.replace(/\/\*[\s\S]*?\*\//g, blank);
  if (ext === ".html") out = out.replace(/<!--[\s\S]*?-->/g, blank);
  if (ext !== ".css" && ext !== ".html") out = out.replace(/(^|[^:"'`\\])\/\/[^\n]*/g, (m, p) => p + blank(m.slice(p.length)));
  return out;
}

export function scan(dirs) {
  const findings = [];
  for (const dir of dirs) {
    for (const file of walk(dir)) {
      const ext = extname(file);
      const script = ext !== ".css" && ext !== ".html";
      const rules = script ? [...COMMON, SCRIPT_NAMED, ...SCRIPT_DELAY] : [...COMMON, CSS_NAMED];
      const text = stripComments(readFileSync(file, "utf8"), ext);
      const names = script ? numberNames(text) : new Set();
      const excepted = EXCEPTIONS.filter((e) => relative(dir, file) === e.file).map((e) => e.name);
      const report = (i, name, found) => {
        findings.push(`${relative(process.cwd(), file)}:${String(i + 1)}: ${name} "${found.trim()}"; use a token from design/tokens.json`);
      };
      text.split("\n").forEach((line, i) => {
        for (const rule of rules) {
          for (const m of line.matchAll(rule.re)) {
            if (rule.name === "raw duration constant" && excepted.some((n) => m[0].startsWith(n))) continue;
            report(i, rule.name, m[0]);
          }
        }
        for (const found of timerWithName(line, names)) report(i, "timer delay from a raw number", found);
      });
    }
  }
  return findings;
}

function selfTest() {
  const dir = mkdtempSync(join(tmpdir(), "pr-design-lint-"));
  try {
    // Each line plants exactly one fault; `expect` counts them.
    const bad = {
      "src/a.css": [
        ".a { color: #F2B03D; }",
        ".b { padding: 12px; }",
        ".c { padding: 12PX; }",
        ".d { font-size: 0.875rem; }",
        ".e { border-width: 2pt; }",
        ".f { transition: opacity 250ms; }",
        ".g { animation-duration: 0.3s; }",
        ".h { background: rgba(0, 0, 0, 0.3); }",
        ".i { color: white; }",
        ".j { border: 1px solid; }",
      ],
      "src/b.tsx": [
        'export const s = { width: "20px" };',
        'export const c = "#fff";',
        'export const f = "tomato";',
        "window.setTimeout(done, 250);",
        "  }, 2000);",
        "const TICK_MS = 250;",
        "const holdMs = 250;",
        "export const timing = { ms: 120 };",
      ],
      // A delay held in a variable of the same file.
      "src/e.ts": ["let pause = 300; window.setTimeout(go, pause);"],
      // A page outside src, like patterns.html.
      "page.html": ['<div style="color: red"></div>'],
    };
    const good = {
      "src/c.css": [
        "/* Comments may say 3 px, 250ms, white or #F2B03D. */",
        ".x { color: var(--pr-brass); padding: var(--pr-space-3); inline-size: 0.6em; }",
        ".y { background: transparent; fill: currentColor; grid-template-columns: minmax(0, 1fr); }",
        "@media (min-width: 45em) { .z { order: 2; } }",
      ],
      "src/d.tsx": [
        '// a 20px comment is fine',
        'export const tag = "#arbeit"; export const id = "#pr-i-copy"; export const n = 20;',
        "window.setTimeout(done, motion.layer); const t = setInterval(f, motion.tick);",
        "const rows = 3; const elapsedMs = Date.now() - start; window.setTimeout(done, elapsedMs);",
        "  }, motion.feedback);",
        'export const word = "Tan und Gold sind keine Farben hier"; export const url = "https://x.example/a";',
      ],
      "good.html": ["<!-- 12px in a comment --><p>Weiß und rot im Text</p>"],
    };
    let expected = 0;
    for (const [n, lines] of Object.entries({ ...bad, ...good })) {
      mkdirSync(join(dir, n, ".."), { recursive: true });
      writeFileSync(join(dir, n), lines.join("\n") + "\n");
      if (n in bad) expected += lines.length;
    }
    const found = scan([dir]);
    const wrong = found.filter((f) => /c\.css|d\.tsx|good\.html/.test(f));
    const perLine = new Set(found.map((f) => f.split(": ")[0]));
    if (found.length !== expected || wrong.length > 0 || perLine.size !== expected) {
      console.error(`self-test failed: expected ${String(expected)} findings, one per planted line, got:\n${found.join("\n")}`);
      process.exit(1);
    }
    console.log(
      `design-lint self-test: ${String(found.length)} planted faults found ` +
        "(hex, px, PX, rem, pt, ms, s, rgba, named colour in CSS, script and HTML, raw timer delays, " +
        "_MS/…Ms/ms constants, a timer fed by a number variable), clean fixtures pass.",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[2] === "--self-test") {
  selfTest();
} else {
  const dirs = process.argv.slice(2);
  if (dirs.length === 0) {
    console.error("usage: check-ui-values.mjs <dir>... | --self-test");
    process.exit(2);
  }
  const findings = scan(dirs);
  for (const f of findings) console.error(f);
  if (findings.length > 0) {
    console.error(`design-lint: ${String(findings.length)} raw value(s) outside the tokens.`);
    process.exit(1);
  }
  console.log(`design-lint: no raw colours, lengths or durations in ${dirs.join(", ")} (tests excluded).`);
}
