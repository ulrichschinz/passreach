// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The page side of the message channel: typed requests to the background
// and the event port. See shared/protocol.ts.

import { PROTOCOL_VERSION, type Failure, type Kind, type Params, type Push, type Reply, type Result } from "./protocol";
import { requireWebext, webext } from "./webext";

/** A refused or failed request, with the background's failure. */
export class RequestFailed extends Error {
  readonly failure: Failure;
  constructor(kind: Kind, failure: Failure) {
    super(`${kind}: ${failure.code}`);
    this.name = "RequestFailed";
    this.failure = failure;
  }
}

function isReply(v: unknown): v is Reply<unknown> {
  if (typeof v !== "object" || v === null) return false;
  const r = v as Record<string, unknown>;
  return r["ok"] === true ? "value" in r || Object.keys(r).length === 1 : r["ok"] === false && typeof r["failure"] === "object";
}

/** Sends one request; resolves with its result or rejects with RequestFailed. */
export async function request<K extends Kind>(kind: K, params: Params<K>): Promise<Result<K>> {
  const reply = await requireWebext().runtime.sendMessage({ v: PROTOCOL_VERSION, kind, params });
  if (!isReply(reply)) throw new RequestFailed(kind, { code: "internal" });
  if (!reply.ok) throw new RequestFailed(kind, reply.failure);
  // Chromium serializes messages as JSON, so a null result arrives as null
  // and an undefined one as a missing key; both read as null here.
  return (reply.value ?? null) as Result<K>;
}

/** Subscribes to the background's pushes; returns the unsubscribe function. */
export function subscribe(onPush: (push: Push) => void): () => void {
  const api = webext();
  // Outside the extension (a page served over HTTP) there is nothing to hear.
  if (api === undefined) return () => undefined;
  const port = api.runtime.connect({ name: "events" });
  port.onMessage.addListener((message) => {
    if (typeof message === "object" && message !== null) onPush(message as Push);
  });
  return () => {
    port.disconnect();
  };
}
