// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// docs/09 §11 point 5: every colour, length, radius and duration in the
// extension comes from the tokens. Fails on
//   - hex colours, rgb()/hsl()/… colour functions, CSS named colours
//     (in CSS declarations and as string literals in scripts),
//   - absolute lengths px / rem / pt (any letter case),
//   - durations in ms or s,
//   - in scripts, a number literal as a timer delay (setTimeout/setInterval,
//     also with the delay on its own closing line) or as a `*_MS` constant,
// in .ts/.tsx/.js/.mjs/.css/.html files below the given directories,
// comments excluded. The tokens themselves (design/dist), dependencies,
// build output and the Playwright tests (which assert computed values)
// are never scanned. There is no allow-comment: a value that is needed
// belongs in design/tokens.json (ADR 0444).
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
  { name: "raw duration constant", re: /\b\w*_MS\s*=\s*\d+/g },
];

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
      const rules = ext === ".css" || ext === ".html" ? [...COMMON, CSS_NAMED] : [...COMMON, SCRIPT_NAMED, ...SCRIPT_DELAY];
      const lines = stripComments(readFileSync(file, "utf8"), ext).split("\n");
      lines.forEach((line, i) => {
        for (const rule of rules) {
          for (const m of line.matchAll(rule.re)) {
            findings.push(`${relative(process.cwd(), file)}:${String(i + 1)}: ${rule.name} "${m[0].trim()}"; use a token from design/tokens.json`);
          }
        }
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
      ],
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
        "(hex, px, PX, rem, pt, ms, s, rgba, named colour in CSS, script and HTML, raw timer delays), clean fixtures pass.",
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
