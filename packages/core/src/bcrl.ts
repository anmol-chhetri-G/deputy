/**
 * Sheriff-signed full-snapshot Badge Revocation List (`deputy-bcrl+jws`).
 *
 * Pure WebCrypto (zero `node:*`, `@peculiar/x509`, or `jose` imports).
 * Reuses `signJws` and `verifyJws` from `./jws.ts` for ES256, `typ` separation,
 * and RFC 7638 `kid` thumbprint binding.
 */

import { constantTimeEqualString } from "./crypto.ts";
import { signJws, verifyJws } from "./jws.ts";
import {
  CLOCK_SKEW_SECONDS,
  DEFAULT_BADGE_CRL_MAX_JWS_LENGTH,
  DEFAULT_BADGE_CRL_VALID_SECONDS,
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  JWS_TYPES,
} from "./types.ts";
import type {
  BadgeCrlClaims,
  BadgeCrlEntry,
  JwsProtectedHeader,
} from "./types.ts";

const BCRL_KEYS = new Set([
  "v",
  "iss",
  "version",
  "issued_at",
  "expires_at",
  "revoked",
]);
const BCRL_ENTRY_REQUIRED_KEYS = new Set(["jti", "revoked_at"]);
const BCRL_ENTRY_ALLOWED_KEYS = new Set(["jti", "revoked_at", "reason"]);
const ID_RE = /^[\x21-\x7e]{1,128}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const MAX_REASON_LENGTH = 256;

export interface IssueBadgeCrlParams {
  readonly sheriffPrivateKey: CryptoKey;
  readonly sheriffKid: string;
  readonly version: number;
  readonly entries?: readonly BadgeCrlEntry[];
  readonly previousBcrl?: VerifiedBadgeCrl;
  readonly validSeconds?: number;
  readonly now?: Date;
  readonly maxLength?: number;
  readonly x5c?: readonly string[];
}

export interface IssuedBadgeCrl {
  readonly jws: string;
  readonly claims: BadgeCrlClaims;
}

export interface VerifyBadgeCrlParams {
  readonly bcrlJws: string;
  readonly sheriffPublicKey: CryptoKey;
  readonly expectedSheriffKid?: string;
  readonly minVersion?: number;
  readonly now?: Date;
  readonly clockSkewSeconds?: number;
  readonly maxLength?: number;
}

export interface VerifiedBadgeCrl {
  readonly header: JwsProtectedHeader;
  readonly claims: BadgeCrlClaims;
  readonly issuerKid: string;
  readonly version: number;
  readonly revokedJtis: ReadonlySet<string>;
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

function failBcrl(message: string): never {
  throw new DeputyError(DEPUTY_ERROR_CODES.INVALID_BCRL, message);
}

function nowEpochSeconds(now?: Date): number {
  const date = now ?? new Date();
  if (!(date instanceof Date) || !Number.isFinite(date.getTime())) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Invalid 'now' date",
    );
  }
  return Math.floor(date.getTime() / 1000);
}

function resolveSkew(skew?: number): number {
  const val = skew ?? CLOCK_SKEW_SECONDS;
  if (!Number.isFinite(val) || val < 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "clockSkewSeconds must be a non-negative finite number",
    );
  }
  return val;
}

function validateEntry(entry: unknown, index: number): BadgeCrlEntry {
  if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
    failBcrl(`Badge CRL revoked[${index}] must be a plain object`);
  }
  const proto = Object.getPrototypeOf(entry);
  if (proto !== Object.prototype && proto !== null) {
    failBcrl(`Badge CRL revoked[${index}] must be a plain object`);
  }
  const rec = entry as Record<string, unknown>;
  for (const key of Object.keys(rec)) {
    if (!BCRL_ENTRY_ALLOWED_KEYS.has(key)) {
      failBcrl(`Badge CRL revoked[${index}] has unexpected field: ${key}`);
    }
  }
  for (const key of BCRL_ENTRY_REQUIRED_KEYS) {
    if (!Object.hasOwn(rec, key)) {
      failBcrl(`Badge CRL revoked[${index}] is missing required field: ${key}`);
    }
  }
  if (typeof rec.jti !== "string" || !ID_RE.test(rec.jti)) {
    failBcrl(`Badge CRL revoked[${index}].jti is invalid`);
  }
  if (
    typeof rec.revoked_at !== "number" ||
    !Number.isSafeInteger(rec.revoked_at) ||
    rec.revoked_at < 0
  ) {
    failBcrl(`Badge CRL revoked[${index}].revoked_at must be a non-negative integer`);
  }
  if (Object.hasOwn(rec, "reason")) {
    if (
      typeof rec.reason !== "string" ||
      rec.reason.length === 0 ||
      rec.reason.length > MAX_REASON_LENGTH ||
      CONTROL_CHAR_RE.test(rec.reason)
    ) {
      failBcrl(`Badge CRL revoked[${index}].reason is invalid`);
    }
    return {
      jti: rec.jti,
      revoked_at: rec.revoked_at,
      reason: rec.reason,
    };
  }
  return { jti: rec.jti, revoked_at: rec.revoked_at };
}

function validateBadgeCrlClaims(raw: Record<string, unknown>): BadgeCrlClaims {
  const keys = Object.keys(raw);
  if (keys.length !== BCRL_KEYS.size || keys.some((k) => !BCRL_KEYS.has(k))) {
    failBcrl("Badge CRL claims have missing or unexpected fields");
  }
  if (raw.v !== DEPUTY_PROTOCOL_VERSION) {
    failBcrl(`Unsupported Badge CRL version: ${String(raw.v)}`);
  }
  if (typeof raw.iss !== "string" || !ID_RE.test(raw.iss)) {
    failBcrl("Badge CRL 'iss' is invalid");
  }
  if (
    typeof raw.version !== "number" ||
    !Number.isSafeInteger(raw.version) ||
    raw.version < 1
  ) {
    failBcrl("Badge CRL 'version' must be a positive safe integer");
  }
  if (
    typeof raw.issued_at !== "number" ||
    !Number.isSafeInteger(raw.issued_at) ||
    raw.issued_at < 0 ||
    typeof raw.expires_at !== "number" ||
    !Number.isSafeInteger(raw.expires_at) ||
    raw.expires_at <= raw.issued_at
  ) {
    failBcrl("Badge CRL has an invalid issued_at/expires_at window");
  }
  if (!Array.isArray(raw.revoked)) {
    failBcrl("Badge CRL 'revoked' must be an array");
  }
  const seen = new Set<string>();
  const revoked: BadgeCrlEntry[] = [];
  for (let i = 0; i < raw.revoked.length; i++) {
    const entry = validateEntry(raw.revoked[i], i);
    if (seen.has(entry.jti)) {
      failBcrl(`Badge CRL contains duplicate revoked jti: ${entry.jti}`);
    }
    seen.add(entry.jti);
    revoked.push(entry);
  }
  return {
    v: DEPUTY_PROTOCOL_VERSION,
    iss: raw.iss,
    version: raw.version,
    issued_at: raw.issued_at,
    expires_at: raw.expires_at,
    revoked,
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Signs a full-snapshot `sheriff-badges.crl.jws` with strictly monotonic
 * `version` and short `expires_at`, preserving prior entries from `previousBcrl`.
 */
export async function issueBadgeCrl(
  params: IssueBadgeCrlParams,
): Promise<IssuedBadgeCrl> {
  if (!Number.isSafeInteger(params.version) || params.version < 1) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Badge CRL version must be a positive safe integer",
    );
  }
  const validSeconds = params.validSeconds ?? DEFAULT_BADGE_CRL_VALID_SECONDS;
  if (!Number.isSafeInteger(validSeconds) || validSeconds <= 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "validSeconds must be a positive safe integer",
    );
  }
  const issuedAt = nowEpochSeconds(params.now);

  const entryMap = new Map<string, BadgeCrlEntry>();
  if (params.previousBcrl !== undefined) {
    if (!constantTimeEqualString(params.previousBcrl.issuerKid, params.sheriffKid)) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.KID_MISMATCH,
        "previousBcrl issuer does not match sheriffKid",
      );
    }
    if (params.version <= params.previousBcrl.version) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.BCRL_ROLLBACK,
        `New Badge CRL version (${params.version}) must exceed previous (${params.previousBcrl.version})`,
      );
    }
    for (const entry of params.previousBcrl.claims.revoked) {
      entryMap.set(entry.jti, entry);
    }
  }
  const incoming = new Set<string>();
  for (const entry of params.entries ?? []) {
    if (incoming.has(entry.jti)) {
      failBcrl(`Badge CRL contains duplicate revoked jti: ${entry.jti}`);
    }
    incoming.add(entry.jti);
    entryMap.set(entry.jti, entry);
  }

  const claims = validateBadgeCrlClaims({
    v: DEPUTY_PROTOCOL_VERSION,
    iss: params.sheriffKid,
    version: params.version,
    issued_at: issuedAt,
    expires_at: issuedAt + validSeconds,
    revoked: [...entryMap.values()],
  });
  const jws = await signJws(claims, params.sheriffPrivateKey, {
    typ: JWS_TYPES.BADGE_CRL,
    kid: params.sheriffKid,
    x5c: params.x5c,
    maxLength: params.maxLength ?? DEFAULT_BADGE_CRL_MAX_JWS_LENGTH,
  });
  return { jws, claims };
}

/**
 * Verifies a `sheriff-badges.crl.jws` fail-closed: ES256 signature, `typ`,
 * `iss === header.kid === thumbprint(sheriffPublicKey)`, `±30s` window, and
 * `version >= minVersion` rollback protection.
 */
export async function verifyBadgeCrl(
  params: VerifyBadgeCrlParams,
): Promise<VerifiedBadgeCrl> {
  const nowSec = nowEpochSeconds(params.now);
  const skew = resolveSkew(params.clockSkewSeconds);
  if (params.minVersion !== undefined) {
    if (!Number.isSafeInteger(params.minVersion) || params.minVersion < 0) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
        "minVersion must be a non-negative safe integer",
      );
    }
  }

  const { header, payload } = await verifyJws(
    params.bcrlJws,
    params.sheriffPublicKey,
    {
      expectedTyp: JWS_TYPES.BADGE_CRL,
      expectedKid: params.expectedSheriffKid,
      maxLength: params.maxLength ?? DEFAULT_BADGE_CRL_MAX_JWS_LENGTH,
      validatePayload: validateBadgeCrlClaims,
    },
  );
  if (!constantTimeEqualString(payload.iss, header.kid)) {
    failBcrl("Badge CRL 'iss' claim does not match JWS header 'kid'");
  }
  if (nowSec < payload.issued_at - skew) {
    failBcrl("Badge CRL is not yet valid");
  }
  if (nowSec > payload.expires_at + skew) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.BCRL_EXPIRED,
      "Badge CRL has expired",
    );
  }
  if (params.minVersion !== undefined && payload.version < params.minVersion) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.BCRL_ROLLBACK,
      `Badge CRL version ${payload.version} is older than required watermark ${params.minVersion}`,
    );
  }

  return {
    header,
    claims: payload,
    issuerKid: header.kid,
    version: payload.version,
    revokedJtis: new Set(payload.revoked.map((e) => e.jti)),
  };
}
