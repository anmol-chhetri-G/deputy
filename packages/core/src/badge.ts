/**
 * Scoped, expiring, single-audience Deputy Badges (`deputy-badge+jws`) plus
 * `.seal` convenience wrappers.
 *
 * Pure WebCrypto (zero `node:*`, `@peculiar/x509`, or `jose` imports).
 * Reuses `signJws`/`verifyJws` (`jws.ts`) and `sealData`/`unsealData` (`seal.ts`).
 */

import {
  constantTimeEqualString,
  randomNonce,
  utf8Decode,
  utf8Encode,
} from "./crypto.ts";
import { signJws, verifyJws } from "./jws.ts";
import { sealData, unsealData } from "./seal.ts";
import {
  CLOCK_SKEW_SECONDS,
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  JWS_TYPES,
} from "./types.ts";
import type {
  BadgeClaims,
  JwsProtectedHeader,
  SealedEnvelope,
} from "./types.ts";
import type { VerifiedBadgeCrl } from "./bcrl.ts";

const BADGE_KEYS = new Set([
  "v",
  "jti",
  "iss",
  "sub",
  "aud",
  "actions",
  "iat",
  "nbf",
  "exp",
  "max_uses",
]);
const ID_RE = /^[\x21-\x7e]{1,128}$/;
// Explicitly excludes wildcards (*, ?), slashes, and whitespace
const ACTION_RE = /^[a-zA-Z0-9][a-zA-Z0-9:._-]{0,127}$/;
const MAX_BADGE_ACTIONS = 64;

export interface IssueBadgeParams {
  readonly sheriffPrivateKey: CryptoKey;
  readonly sheriffKid: string;
  readonly deputySignKid: string;
  readonly aud: string;
  readonly actions: readonly string[];
  readonly maxUses: number;
  readonly exp: number;
  readonly nbf?: number;
  readonly iat?: number;
  readonly jti?: string;
  readonly now?: Date;
  readonly x5c?: readonly string[];
}

export interface IssuedBadge {
  readonly jws: string;
  readonly claims: BadgeClaims;
}

export interface VerifyBadgeParams {
  readonly badgeJws: string;
  readonly sheriffPublicKey: CryptoKey;
  readonly expectedSheriffKid?: string;
  readonly expectedDeputyKid?: string;
  readonly expectedAud: string;
  readonly requiredAction: string;
  readonly verifiedBcrl?: VerifiedBadgeCrl;
  readonly now?: Date;
  readonly clockSkewSeconds?: number;
}

export interface VerifiedBadge {
  readonly header: JwsProtectedHeader;
  readonly claims: BadgeClaims;
}

export interface SealBadgeParams {
  readonly badgeJws: string;
  readonly deputyEncPublicKey: CryptoKey;
  readonly sheriffKid?: string;
}

export interface UnsealBadgeParams {
  readonly envelope: SealedEnvelope | string;
  readonly deputyEncPrivateKey: CryptoKey;
  readonly deputyEncPublicKey: CryptoKey;
  readonly expectedSenderKid?: string;
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

function failBadge(message: string): never {
  throw new DeputyError(DEPUTY_ERROR_CODES.INVALID_BADGE, message);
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

function validateBadgeClaims(raw: Record<string, unknown>): BadgeClaims {
  const keys = Object.keys(raw);
  if (keys.length !== BADGE_KEYS.size || keys.some((k) => !BADGE_KEYS.has(k))) {
    failBadge("Badge claims have missing or unexpected fields");
  }
  if (raw.v !== DEPUTY_PROTOCOL_VERSION) {
    failBadge(`Unsupported Badge version: ${String(raw.v)}`);
  }
  for (const field of ["jti", "iss", "sub", "aud"] as const) {
    const val = raw[field];
    if (typeof val !== "string" || !ID_RE.test(val)) {
      failBadge(`Badge '${field}' must be 1-128 printable ASCII characters`);
    }
  }
  if (
    !Array.isArray(raw.actions) ||
    raw.actions.length === 0 ||
    raw.actions.length > MAX_BADGE_ACTIONS
  ) {
    failBadge(`Badge 'actions' must contain 1-${MAX_BADGE_ACTIONS} exact action names`);
  }
  const seen = new Set<string>();
  const actions: string[] = [];
  for (let i = 0; i < raw.actions.length; i++) {
    const action: unknown = raw.actions[i];
    if (typeof action !== "string" || !ACTION_RE.test(action)) {
      failBadge(`Badge actions[${i}] is invalid or contains disallowed wildcards`);
    }
    if (seen.has(action)) {
      failBadge(`Badge contains duplicate action: ${action}`);
    }
    seen.add(action);
    actions.push(action);
  }
  for (const field of ["iat", "nbf", "exp"] as const) {
    const val = raw[field];
    if (typeof val !== "number" || !Number.isSafeInteger(val) || val < 0) {
      failBadge(`Badge '${field}' must be a non-negative safe integer`);
    }
  }
  if ((raw.exp as number) <= (raw.nbf as number)) {
    failBadge("Badge 'exp' must be strictly greater than 'nbf'");
  }
  if (
    typeof raw.max_uses !== "number" ||
    !Number.isSafeInteger(raw.max_uses) ||
    raw.max_uses < 1
  ) {
    failBadge("Badge 'max_uses' must be a positive safe integer");
  }

  return {
    v: DEPUTY_PROTOCOL_VERSION,
    jti: raw.jti as string,
    iss: raw.iss as string,
    sub: raw.sub as string,
    aud: raw.aud as string,
    actions,
    iat: raw.iat as number,
    nbf: raw.nbf as number,
    exp: raw.exp as number,
    max_uses: raw.max_uses as number,
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Mints and signs a scoped, expiring Deputy Badge (`deputy-badge+jws`).
 */
export async function issueBadge(
  params: IssueBadgeParams,
): Promise<IssuedBadge> {
  const iat = params.iat ?? nowEpochSeconds(params.now);
  const nbf = params.nbf ?? iat;
  const jti = params.jti ?? randomNonce();

  const claims = validateBadgeClaims({
    v: DEPUTY_PROTOCOL_VERSION,
    jti,
    iss: params.sheriffKid,
    sub: params.deputySignKid,
    aud: params.aud,
    actions: params.actions,
    iat,
    nbf,
    exp: params.exp,
    max_uses: params.maxUses,
  });
  const jws = await signJws(claims, params.sheriffPrivateKey, {
    typ: JWS_TYPES.BADGE,
    kid: params.sheriffKid,
    x5c: params.x5c,
  });
  return { jws, claims };
}

/**
 * Verifies a Badge fail-closed: ES256 signature, `typ`, `iss === header.kid`,
 * optional Deputy `sub` binding, exact single `aud`, exact `action` (no
 * wildcards), `±30s` validity window, and optional `sheriff-badges.crl.jws` check.
 */
export async function verifyBadge(
  params: VerifyBadgeParams,
): Promise<VerifiedBadge> {
  const nowSec = nowEpochSeconds(params.now);
  const skew = resolveSkew(params.clockSkewSeconds);

  const { header, payload } = await verifyJws(
    params.badgeJws,
    params.sheriffPublicKey,
    {
      expectedTyp: JWS_TYPES.BADGE,
      expectedKid: params.expectedSheriffKid,
      validatePayload: validateBadgeClaims,
    },
  );
  if (!constantTimeEqualString(payload.iss, header.kid)) {
    failBadge("Badge 'iss' claim does not match JWS header 'kid'");
  }
  if (
    params.expectedDeputyKid !== undefined &&
    !constantTimeEqualString(payload.sub, params.expectedDeputyKid)
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.KID_MISMATCH,
      "Badge 'sub' does not match presenting Deputy signing key",
    );
  }
  if (!constantTimeEqualString(payload.aud, params.expectedAud)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.BADGE_AUD_MISMATCH,
      "Badge audience does not match target Station",
    );
  }
  if (!payload.actions.includes(params.requiredAction)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.BADGE_ACTION_DENIED,
      `Badge does not authorize action '${params.requiredAction}'`,
    );
  }
  if (nowSec < payload.nbf - skew) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.BADGE_NOT_YET_VALID,
      "Badge is not yet valid",
    );
  }
  if (nowSec > payload.exp + skew) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.BADGE_EXPIRED,
      "Badge has expired",
    );
  }
  if (params.verifiedBcrl !== undefined) {
    if (!constantTimeEqualString(params.verifiedBcrl.issuerKid, payload.iss)) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_BCRL,
        "Badge CRL issuer does not match Badge issuer",
      );
    }
    if (params.verifiedBcrl.revokedJtis.has(payload.jti)) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.BADGE_REVOKED,
        "Badge has been revoked",
      );
    }
  }

  return { header, claims: payload };
}

/**
 * Seals a compact Badge JWS to the Deputy's ECDH encryption public key.
 */
export async function sealBadge(params: SealBadgeParams): Promise<SealedEnvelope> {
  return sealData({
    plaintext: utf8Encode(params.badgeJws),
    kind: "badge",
    recipientPublicKey: params.deputyEncPublicKey,
    senderKid: params.sheriffKid,
  });
}

/**
 * Unseals a `.seal` Badge envelope. Callers must still call `verifyBadge`
 * (and verify the Sheriff's certificate) before trusting the returned JWS.
 */
export async function unsealBadge(params: UnsealBadgeParams): Promise<string> {
  const opened = await unsealData({
    envelope: params.envelope,
    recipientPrivateKey: params.deputyEncPrivateKey,
    recipientPublicKey: params.deputyEncPublicKey,
    expectedKind: "badge",
    expectedSenderKid: params.expectedSenderKid,
  });
  return utf8Decode(opened.plaintext);
}
