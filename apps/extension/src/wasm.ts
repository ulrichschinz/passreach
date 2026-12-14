// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// THE switch between the fake and the real client core (E-01, sprint).
// Every other file imports the pr-wasm bindings from here, never from
// target/ directly. To run on the real client (pr-wasm built without the
// `fake` feature, branch sprint-core), point the three paths below at the
// release package and set CLIENT_KIND to "real"; background/core.ts then
// creates the client with `newRealClient` instead of `WasmClient.fake`.

export { default as initWasm, WasmClient, isPassReachError, parseOrigin } from "../../../target/wasm-pkg-fake/pr_wasm.js";
export type * from "../../../target/wasm-pkg-fake/pr_wasm.js";
export { default as wasmUrl } from "../../../target/wasm-pkg-fake/pr_wasm_bg.wasm?url";

/** Which client the bindings above hold. */
export const CLIENT_KIND: "fake" | "real" = "fake";
