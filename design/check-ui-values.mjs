// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// docs/09 §11 point 5: every colour, length and radius in components comes
// from the tokens. Fails on hex colours, rgb()/hsl() colours and px values
// in .ts/.tsx/.js/.css/.html files below the given directories. The tokens
// themselves (design/dist) are never scanned. There is no allow-comment:
// a value that is needed belongs in design/tokens.json (ADR 0444).
//
// Usage: node design/check-ui-values.mjs <dir>...
//        node design/check-ui-values.mjs --self-test

import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, relative } from "node:path";

const RULES = [
  { name: "hex colour", re: /(?<![\w&$])#[0-9A-Fa-f]{3,8}(?![\w-])/g },
  { name: "px value", re: /(?<![\w-])\d*\.?\d+px(?![\w-])/g },
  { name: "rgb()/hsl() colour", re: /\b(?:rgba?|hsla?|hwb|oklch|oklab|lab|lch)\(/g },
];
const EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".css", ".html"]);

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === "dist") continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) yield* walk(path);
    else if (EXTENSIONS.has(extname(name))) yield path;
  }
}

export function scan(dirs) {
  const findings = [];
  for (const dir of dirs) {
    for (const file of walk(dir)) {
      const lines = readFileSync(file, "utf8").split("\n");
      lines.forEach((line, i) => {
        for (const rule of RULES) {
          for (const m of line.matchAll(rule.re)) {
            findings.push(`${relative(process.cwd(), file)}:${String(i + 1)}: ${rule.name} "${m[0]}"; use a token from design/tokens.json`);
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
    const bad = {
      "a.css": ".x { color: #F2B03D; }\n.y { padding: 12px; }\n.z { background: rgba(0, 0, 0, 0.3); }\n",
      "b.tsx": 'export const s = { width: "20px", color: "#fff" };\n',
    };
    const good = {
      "c.css": ".x { color: var(--pr-brass); padding: var(--pr-space-3); inline-size: 0.6em; }\n",
      "d.tsx": 'export const tag = "#arbeit"; export const id = "#pr-i-copy"; export const n = 20;\n',
    };
    for (const [n, c] of Object.entries({ ...bad, ...good })) writeFileSync(join(dir, n), c);
    const found = scan([dir]);
    const expected = 5;
    const wrong = found.filter((f) => f.includes("c.css") || f.includes("d.tsx"));
    if (found.length !== expected || wrong.length > 0) {
      console.error(`self-test failed: expected ${String(expected)} findings in a.css/b.tsx, got:\n${found.join("\n")}`);
      process.exit(1);
    }
    console.log(`design-lint self-test: ${String(found.length)} planted faults found, clean fixtures pass.`);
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
  console.log(`design-lint: no hex colours or px values in ${dirs.join(", ")}.`);
}
