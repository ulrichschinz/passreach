// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import js from "@eslint/js";
import { defineConfig, globalIgnores } from "eslint/config";
import tseslint from "typescript-eslint";

export default defineConfig(
  globalIgnores(["dist/", "node_modules/", "test-results/", "playwright-report/"]),
  js.configs.recommended,
  tseslint.configs.strictTypeChecked,
  {
    languageOptions: {
      parserOptions: {
        projectService: true,
      },
    },
    linterOptions: {
      reportUnusedDisableDirectives: "error",
    },
    rules: {
      // Secrets must never reach the page or the console by accident.
      "no-console": "error",
      "no-eval": "error",
      eqeqeq: ["error", "always"],
    },
  },
  {
    // No HTML sinks in our own code: texts, host names and item names are
    // rendered as text by Preact, never parsed as HTML. Preact's own use of
    // innerHTML in the bundle is reviewed in tools/web-ext/lint-extension.mjs.
    files: ["src/**"],
    rules: {
      "no-restricted-properties": [
        "error",
        ...["innerHTML", "outerHTML", "insertAdjacentHTML", "srcdoc"].map((property) => ({
          property,
          message: "HTML sink: render text with Preact instead.",
        })),
        { object: "document", property: "write", message: "HTML sink." },
        { object: "document", property: "writeln", message: "HTML sink." },
      ],
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: "HTML sink: render text with Preact instead.",
        },
        {
          selector: "Property[key.name='dangerouslySetInnerHTML']",
          message: "HTML sink: render text with Preact instead.",
        },
        {
          selector: "MemberExpression[property.value=/^(innerHTML|outerHTML|insertAdjacentHTML)$/]",
          message: "HTML sink: render text with Preact instead.",
        },
      ],
    },
  },
);
