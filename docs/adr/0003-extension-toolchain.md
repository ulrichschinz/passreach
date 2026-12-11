# 0003 — Extension toolchain: TypeScript 6.0, no framework plugin, web-ext apart

- Status: accepted; audit consequence replaced by 0007
- Date: 2026-12-11
- Work package: F-01

## Context
D-10 fixes Vite and Preact. The plan asks for few, pinned dependencies and
names `web-ext` as a development tool. Three facts appeared when installing:

1. TypeScript 7.0.2 is current, but typescript-eslint 8.75.0 supports only
   `typescript < 6.1.0`.
2. `@preact/preset-vite` pulls in Babel; Vite 8 already compiles JSX for
   Preact from the `jsx`/`jsxImportSource` settings in `tsconfig.json`.
3. `web-ext` 10.9.0 adds about 270 packages and, on the day of writing,
   eight moderate `npm audit` findings (css-what, minimatch via
   addons-linter).

## Decision
- TypeScript is pinned to 6.0.3 until typescript-eslint supports 7. Type-aware
  linting is worth more to this project than the faster compiler.
- No Vite framework plugin; JSX is configured in `tsconfig.json`.
- `web-ext` lives in its own package, `tools/web-ext`, with its own lockfile.
  It is used only by `just ext-dev` to run the built extension. The
  extension's dependency tree (115 packages, zero audit findings) stays free
  of it, and `just ext-audit` in CI fails on any finding in that tree.
- Both packages set `ignore-scripts=true` and `save-exact=true` in `.npmrc`.
- No `webextension-polyfill` (plan, `04` §6.2).

## Consequences
`tools/web-ext` is not audited in CI; it never takes part in a build or test.
Moving to TypeScript 7 is a separate, small change once the linter allows it.
There is no Preact fast refresh, which a popup built with `vite build
--watch` does not need.
