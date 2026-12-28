/**
 * Bounded in-memory RAM challenge store (60s default TTL, zero disk writes).
 *
 * Keeps non-extractable ephemeral ECDH private keys (`S_eph_priv`) strictly in
 * RAM. On capacity saturation, expired entries are pruned first; if still full,
 * new challenges are rejected (429) rather than evicting live user sessions.
 */

import { CHALLENGE_TTL_MS } from "@deputy-protocol/core";
import { StationError } from "./store.ts";

export type ChallengeKind = "pop" | "audit";

export interface ChallengeEntry {
  readonly kind: ChallengeKind;
  readonly ephemeralPrivateKey?: CryptoKey;
  readonly ephemeralPublicKey?: CryptoKey;
  readonly expiresAtMs: number;
}

export interface ChallengeCacheOptions {
  readonly maxEntries?: number;
  readonly ttlMs?: number;
}

export const DEFAULT_MAX_CHALLENGES = 10_000;

export class ChallengeCache {
  readonly maxEntries: number;
  readonly ttlMs: number;
  readonly #entries = new Map<string, ChallengeEntry>();

  constructor(options?: ChallengeCacheOptions) {
    const maxEntries = options?.maxEntries ?? DEFAULT_MAX_CHALLENGES;
    const ttlMs = options?.ttlMs ?? CHALLENGE_TTL_MS;
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) {
      throw new StationError("INVALID_ARGUMENT", 400, "maxEntries must be >= 1");
    }
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1000 || ttlMs > CHALLENGE_TTL_MS) {
      throw new StationError(
        "INVALID_ARGUMENT",
        400,
        `ttlMs must be between 1000 and ${CHALLENGE_TTL_MS}`,
      );
    }
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
  }

  get size(): number {
    return this.#entries.size;
  }

  pruneExpired(nowMs: number = Date.now()): number {
    let removed = 0;
    for (const [nonce, entry] of this.#entries) {
      if (nowMs > entry.expiresAtMs) {
        this.#entries.delete(nonce);
        removed++;
      }
    }
    return removed;
  }

  put(nonce: string, entry: ChallengeEntry, nowMs: number = Date.now()): void {
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
      throw new StationError(
        "INVALID_ARGUMENT",
        400,
        "nowMs must be a non-negative safe integer",
      );
    }
    if (
      !Number.isSafeInteger(entry.expiresAtMs) ||
      entry.expiresAtMs <= 0 ||
      entry.expiresAtMs - nowMs > this.ttlMs
    ) {
      throw new StationError(
        "INVALID_ARGUMENT",
        400,
        `Challenge expiresAtMs must be a positive safe integer within ttlMs (${this.ttlMs}ms)`,
      );
    }
    this.pruneExpired(nowMs);
    if (this.#entries.has(nonce)) {
      throw new StationError("CHALLENGE_EXISTS", 409, "Challenge nonce collision");
    }
    if (this.#entries.size >= this.maxEntries) {
      throw new StationError(
        "CHALLENGE_CAPACITY_EXCEEDED",
        429,
        "Challenge cache is at capacity; retry later",
      );
    }
    this.#entries.set(nonce, entry);
  }

  /** Phase 1 read-only check — does not delete so failed Phase 1 checks don't burn a nonce. */
  peek(
    nonce: string,
    expectedKind: ChallengeKind,
    nowMs: number = Date.now(),
  ): ChallengeEntry | undefined {
    const entry = this.#entries.get(nonce);
    if (!entry) {
      return undefined;
    }
    if (nowMs > entry.expiresAtMs) {
      this.#entries.delete(nonce);
      return undefined;
    }
    if (entry.kind !== expectedKind) {
      return undefined;
    }
    return entry;
  }

  /** Single-use consume (called in Phase 2 after decrypt + body_sha256 check). */
  consume(
    nonce: string,
    expectedKind: ChallengeKind,
    nowMs: number = Date.now(),
  ): ChallengeEntry | undefined {
    const entry = this.peek(nonce, expectedKind, nowMs);
    if (!entry) {
      return undefined;
    }
    this.#entries.delete(nonce);
    return entry;
  }
}
