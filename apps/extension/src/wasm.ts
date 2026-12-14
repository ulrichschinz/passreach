// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// THE switch between the fake and the real client core (E-01, sprint).
// Every other file imports the pr-wasm bindings from here, never from
// target/ directly. The paths below name the fake package (and give the
// types); a build with PR_CLIENT=real PR_WASM_PKG=<dir> (vite.config.ts)
// redirects them to the real package and sets CLIENT_KIND to "real", so
// background/core.ts creates the client with `WasmClient.real()` instead
// of `WasmClient.fake`.

export { default as initWasm, WasmClient, isPassReachError, parseOrigin, registrableDomain, classifyField } from "../../../target/wasm-pkg-fake/pr_wasm.js";
export type * from "../../../target/wasm-pkg-fake/pr_wasm.js";
export { default as wasmUrl } from "../../../target/wasm-pkg-fake/pr_wasm_bg.wasm?url";

/** Set by vite.config.ts `define`; absent outside a Vite build. */
declare const __PR_CLIENT__: string | undefined;

/** Which client the bindings above hold. */
export const CLIENT_KIND: "fake" | "real" = typeof __PR_CLIENT__ !== "undefined" && __PR_CLIENT__ === "real" ? "real" : "fake";
