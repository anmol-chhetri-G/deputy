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
  MAX_CLOCK_SKEW_SECONDS,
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
const SET_SIZE_GETTER = Object.getOwnPropertyDescriptor(
  Set.prototype,
  "size",
)!.get!;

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
  readonly expectedDeputyKid: string;
  readonly expectedAud: string;
  readonly requiredAction: string;
  readonly verifiedBcrl: VerifiedBadgeCrl;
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
  const val = skew === undefined ? CLOCK_SKEW_SECONDS : skew;
  if (
    typeof val !== "number" ||
    !Number.isFinite(val) ||
    val < 0 ||
    val > MAX_CLOCK_SKEW_SECONDS
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `clockSkewSeconds must be a finite number between 0 and ${MAX_CLOCK_SKEW_SECONDS}`,
    );
  }
  return val === 0 ? 0 : val;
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

function failBcrl(message: string): never {
  throw new DeputyError(DEPUTY_ERROR_CODES.INVALID_BCRL, message);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

interface VerifiedBcrlSnapshot {
  readonly issuerKid: string;
  readonly expectedRevoked: ReadonlySet<string>;
}

function snapshotAndValidateVerifiedBcrl(
  input: VerifiedBadgeCrl,
  nowSec: number,
  skew: number,
): VerifiedBcrlSnapshot {
  const vcrl = input;
  if (vcrl === null || typeof vcrl !== "object") {
    failBcrl("Verified Badge CRL must be an object");
  }
  const issuerKid = vcrl.issuerKid;
  const version = vcrl.version;
  const claims = vcrl.claims;
  const revokedJtis = vcrl.revokedJtis;

  if (typeof issuerKid !== "string" || !ID_RE.test(issuerKid)) {
    failBcrl("Verified Badge CRL issuerKid is invalid");
  }
  if (typeof version !== "number" || !Number.isSafeInteger(version) || version < 1) {
    failBcrl("Verified Badge CRL version must be a positive safe integer");
  }
  if (!isPlainObject(claims)) {
    failBcrl("Verified Badge CRL claims must be a plain object");
  }
  const claimsV = claims.v;
  const claimsIss = claims.iss;
  const claimsVersion = claims.version;
  const issuedAt = claims.issued_at;
  const expiresAt = claims.expires_at;
  const claimsRevoked = claims.revoked;

  if (claimsV !== DEPUTY_PROTOCOL_VERSION) {
    failBcrl(`Unsupported Badge CRL version: ${String(claimsV)}`);
  }
  if (
    typeof claimsIss !== "string" ||
    !ID_RE.test(claimsIss) ||
    !constantTimeEqualString(claimsIss, issuerKid)
  ) {
    failBcrl("Verified Badge CRL claims.iss does not match issuerKid");
  }
  if (
    typeof claimsVersion !== "number" ||
    !Number.isSafeInteger(claimsVersion) ||
    claimsVersion !== version
  ) {
    failBcrl("Verified Badge CRL claims.version does not match version");
  }
  if (
    typeof issuedAt !== "number" ||
    !Number.isSafeInteger(issuedAt) ||
    issuedAt < 0 ||
    typeof expiresAt !== "number" ||
    !Number.isSafeInteger(expiresAt) ||
    expiresAt < 0 ||
    expiresAt <= issuedAt
  ) {
    failBcrl("Verified Badge CRL has an invalid issued_at/expires_at window");
  }
  if (!Array.isArray(claimsRevoked)) {
    failBcrl("Verified Badge CRL claims.revoked must be an array");
  }
  if (nowSec < issuedAt - skew) {
    failBcrl("Badge CRL is not yet valid");
  }
  if (nowSec > expiresAt + skew) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.BCRL_EXPIRED,
      "Badge CRL has expired",
    );
  }

  const expectedRevoked = new Set<string>();
  const len = claimsRevoked.length;
  for (let i = 0; i < len; i++) {
    const entry: unknown = claimsRevoked[i];
    if (!isPlainObject(entry)) {
      failBcrl(`Verified Badge CRL revoked[${i}] must be a plain object`);
    }
    const jti = entry.jti;
    if (typeof jti !== "string" || !ID_RE.test(jti)) {
      failBcrl(`Verified Badge CRL revoked[${i}].jti is invalid`);
    }
    if (expectedRevoked.has(jti)) {
      failBcrl(`Verified Badge CRL contains duplicate revoked jti: ${jti}`);
    }
    expectedRevoked.add(jti);
  }

  try {
    if (!(revokedJtis instanceof Set)) {
      failBcrl("Verified Badge CRL revokedJtis must be a Set");
    }
    if (SET_SIZE_GETTER.call(revokedJtis) !== expectedRevoked.size) {
      failBcrl("Verified Badge CRL revokedJtis does not match claims.revoked");
    }
    for (const jti of expectedRevoked) {
      if (!Set.prototype.has.call(revokedJtis, jti)) {
        failBcrl("Verified Badge CRL revokedJtis does not match claims.revoked");
      }
    }
  } catch (err) {
    if (err instanceof DeputyError) {
      throw err;
    }
    failBcrl("Verified Badge CRL revokedJtis must be a valid Set");
  }

  return { issuerKid, expectedRevoked };
}

/**
 * Verifies a Badge fail-closed: ES256 signature, `typ`, `iss === header.kid`,
 * required Deputy `sub` binding, exact single `aud`, exact `action` (no
 * wildcards), `±30s` validity window, and required fresh `sheriff-badges.crl.jws`
 * cross-checked against its embedded claims.
 */
export async function verifyBadge(
  params: VerifyBadgeParams,
): Promise<VerifiedBadge> {
  const nowSec = nowEpochSeconds(params.now);
  const skew = resolveSkew(params.clockSkewSeconds);
  const expectedDeputyKid = params.expectedDeputyKid;
  if (typeof expectedDeputyKid !== "string" || !ID_RE.test(expectedDeputyKid)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "expectedDeputyKid must be 1-128 printable ASCII characters",
    );
  }
  const bcrl = snapshotAndValidateVerifiedBcrl(params.verifiedBcrl, nowSec, skew);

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
  if (!constantTimeEqualString(payload.sub, expectedDeputyKid)) {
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
  if (!constantTimeEqualString(bcrl.issuerKid, payload.iss)) {
    failBcrl("Badge CRL issuer does not match Badge issuer");
  }
  if (bcrl.expectedRevoked.has(payload.jti)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.BADGE_REVOKED,
      "Badge has been revoked",
    );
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
