import { DEPUTY_PROTOCOL_VERSION } from "@deputy/core";

export function getProtocolVersion(): number {
  return DEPUTY_PROTOCOL_VERSION;
}

export * from "./store.ts";
export * from "./challenge-cache.ts";
export * from "./middleware.ts";
