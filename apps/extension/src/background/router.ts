// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The message router (ADR 0601): sender check, allow-table, parameter
// check, then the handler. Every refusal looks the same to the sender
// ("forbidden" or "invalid"), so a content script learns nothing about
// which requests exist. Errors carry the client's code and I-01 message,
// never a stack or a developer message.

import type { ClientError, UserMessage } from "../shared/core";
import { allowed, isKind, parseRequest, type Failure, type Reply } from "../shared/protocol";
import type { MessageSender } from "../shared/webext";
import type { Handlers } from "./handlers";
import { PageChanged } from "./page";
import { classify, type Self } from "./senders";

export type Route = (message: unknown, sender: MessageSender) => Promise<Reply<unknown>>;

/** What a PassReachError of the WASM bindings carries (ADR 0575). */
interface ClientRejection {
  errorCode: string;
  error: ClientError;
  userMessage: UserMessage | undefined;
}

function isClientRejection(e: unknown): e is ClientRejection {
  if (typeof e !== "object" || e === null) return false;
  const r = e as Record<string, unknown>;
  return r["name"] === "PassReachError" && typeof r["errorCode"] === "string" && typeof r["error"] === "object";
}

/** What a page gets for `e`: the client's own words, else nothing in particular. */
export function failureOf(e: unknown): Failure {
  if (!isClientRejection(e)) return { code: "internal" };
  const failure: Failure = { code: e.errorCode, error: e.error };
  if (e.userMessage !== undefined) failure.message = e.userMessage;
  return failure;
}

const refuse = (code: "forbidden" | "invalid"): Reply<never> => ({ ok: false, failure: { code } });

export function createRouter(handlers: Handlers, self: Self): Route {
  return async (message, rawSender) => {
    const who = classify(rawSender, self);
    if (!who.ok) return refuse("forbidden");
    const sender = who.sender;
    // The allow-table before the parameters: a sender learns nothing
    // about the shape of requests it may not send.
    const kind = typeof message === "object" && message !== null ? (message as Record<string, unknown>)["kind"] : undefined;
    if (!isKind(kind) || !allowed(sender.kind, kind)) return refuse("forbidden");
    const request = parseRequest(message);
    if (request === undefined) return refuse("invalid");
    try {
      const handler = handlers[request.kind] as (p: unknown, s: typeof sender) => Promise<unknown>;
      const value = await handler(request.params, sender);
      return { ok: true, value };
    } catch (e) {
      // A handler's own parameter check (handlers.ts `invalid`).
      if (e instanceof Error && (e as Error & { code?: unknown }).code === "invalid") return refuse("invalid");
      // The tab went to another page since the popup named it (page.ts).
      if (e instanceof PageChanged) return { ok: false, failure: { code: "pageChanged" } };
      return { ok: false, failure: failureOf(e) };
    }
  };
}
