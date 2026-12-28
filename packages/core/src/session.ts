/**
 * Two-round Proof-of-Possession (PoP) sessions & dedicated audit challenges.
 *
 * Pure WebCrypto (zero `node:*`, `@peculiar/x509`, or `jose` imports).
 * Reuses `crypto.ts` and `jws.ts` for non-extractable ephemeral ECDH keys,
 * transcript-salted directional HKDF (`DEPUTY:v1:REQ`, `DEPUTY:v1:RES`),
 * `transcriptJws`-bound AES-256-GCM AEAD, and strict `typ` domain separation.
 */

import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  computeSessionSalt,
  constantTimeEqualString,
  deriveSessionKeys,
  exportPublicKeyJwk,
  generateAgreementKeyPair,
  importAgreementPublicKeyJwk,
  randomNonce,
  sha256Base64Url,
  utf8Encode,
} from "./crypto.ts";
import { signJws, verifyJws } from "./jws.ts";
import {
  CHALLENGE_TTL_MS,
  CLOCK_SKEW_SECONDS,
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  JWS_TYPES,
  MAX_CLOCK_SKEW_SECONDS,
} from "./types.ts";
import type {
  AuditChallengeClaims,
  Bytes,
  ChallengeClaims,
  EcPublicJwk,
  EncryptedPayload,
  EncryptedPayloadInput,
  JwsProtectedHeader,
  PoPTranscriptClaims,
} from "./types.ts";

const DEFAULT_CHALLENGE_TTL_SECONDS = Math.floor(CHALLENGE_TTL_MS / 1000);
const CHALLENGE_KEYS = new Set(["v", "iss", "aud", "nonce", "epk", "iat", "exp"]);
const AUDIT_CHALLENGE_KEYS = new Set(["v", "iss", "nonce", "iat", "exp"]);
const TRANSCRIPT_KEYS = new Set([
  "v",
  "nonce",
  "s_eph_pub",
  "d_eph_pub",
  "station_kid",
  "badge_jti",
  "method",
  "path",
  "body_sha256",
  "iat",
]);
const EPK_KEYS = new Set(["kty", "crv", "x", "y"]);

const ID_RE = /^[\x21-\x7e]{1,128}$/;
const METHOD_RE = /^[A-Z]{3,16}$/;
const PATH_RE = /^\/[\x21-\x7e]{0,2047}$/;
const SHA256_B64URL_RE = /^[A-Za-z0-9_-]{43}$/;

export interface IssueChallengeParams {
  readonly stationPrivateKey: CryptoKey;
  readonly stationKid: string;
  readonly aud: string;
  readonly ttlSeconds?: number;
  readonly now?: Date;
  readonly x5c?: readonly string[];
}

export interface IssuedChallenge {
  readonly jws: string;
  readonly claims: ChallengeClaims;
  readonly nonce: string;
  readonly ephemeralPrivateKey: CryptoKey;
  readonly ephemeralPublicKey: CryptoKey;
  readonly expiresAtMs: number;
}

export interface VerifyChallengeParams {
  readonly challengeJws: string;
  readonly stationPublicKey: CryptoKey;
  readonly expectedStationKid?: string;
  readonly expectedAud: string;
  readonly now?: Date;
  readonly clockSkewSeconds?: number;
}

export interface VerifiedChallenge {
  readonly header: JwsProtectedHeader;
  readonly claims: ChallengeClaims;
  readonly stationKid: string;
  readonly nonce: string;
  readonly stationEphemeralPub: CryptoKey;
}

export interface IssueAuditChallengeParams {
  readonly stationPrivateKey: CryptoKey;
  readonly stationKid: string;
  readonly ttlSeconds?: number;
  readonly now?: Date;
  readonly x5c?: readonly string[];
}

export interface IssuedAuditChallenge {
  readonly jws: string;
  readonly claims: AuditChallengeClaims;
  readonly nonce: string;
  readonly expiresAtMs: number;
}

export interface VerifyAuditChallengeParams {
  readonly challengeJws: string;
  readonly stationPublicKey: CryptoKey;
  readonly expectedStationKid?: string;
  readonly now?: Date;
  readonly clockSkewSeconds?: number;
}

export interface VerifiedAuditChallenge {
  readonly header: JwsProtectedHeader;
  readonly claims: AuditChallengeClaims;
  readonly stationKid: string;
  readonly nonce: string;
}

export interface CreatePopRequestParams {
  readonly deputySignPrivateKey: CryptoKey;
  readonly deputySignKid: string;
  readonly verifiedChallenge: VerifiedChallenge;
  readonly badgeJti: string;
  readonly method: string;
  readonly path: string;
  readonly body: Uint8Array;
  readonly now?: Date;
  readonly x5c?: readonly string[];
}

export interface PopRequest {
  readonly transcriptJws: string;
  readonly claims: PoPTranscriptClaims;
  readonly bodySha256: string;
  readonly encryptedBody: EncryptedPayload;
  readonly resKey: CryptoKey;
}

export interface VerifyPopRequestParams {
  readonly transcriptJws: string;
  readonly encryptedBody: EncryptedPayloadInput;
  readonly deputySignPublicKey: CryptoKey;
  readonly expectedDeputyKid?: string;
  readonly expectedNonce: string;
  readonly expectedStationKid: string;
  readonly expectedBadgeJti: string;
  readonly expectedMethod: string;
  readonly expectedPath: string;
  readonly stationEphemeralPrivateKey: CryptoKey;
  readonly stationEphemeralPublicKey: CryptoKey;
  readonly challengeExpiresAtMs: number;
  readonly challengeTtlSeconds?: number;
  readonly now?: Date;
  readonly clockSkewSeconds?: number;
}

export interface VerifiedPopRequest {
  readonly header: JwsProtectedHeader;
  readonly claims: PoPTranscriptClaims;
  readonly plaintext: Bytes;
  readonly bodySha256: string;
  readonly resKey: CryptoKey;
}

// ---------------------------------------------------------------------------
// Internal validation helpers
// ---------------------------------------------------------------------------

function nowEpochMs(now?: Date): number {
  const date = now ?? new Date();
  if (!(date instanceof Date)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Invalid 'now' date",
    );
  }
  const ms = date.getTime();
  if (!Number.isFinite(ms)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Invalid 'now' date",
    );
  }
  return ms;
}

function nowEpochSeconds(now?: Date): number {
  return Math.floor(nowEpochMs(now) / 1000);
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

function resolveTtlSeconds(ttl?: number): number {
  const val = ttl ?? DEFAULT_CHALLENGE_TTL_SECONDS;
  if (
    typeof val !== "number" ||
    !Number.isSafeInteger(val) ||
    val <= 0 ||
    val > DEFAULT_CHALLENGE_TTL_SECONDS
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `ttlSeconds must be an integer between 1 and ${DEFAULT_CHALLENGE_TTL_SECONDS}`,
    );
  }
  return val;
}

function validateEpkObject(
  value: unknown,
  errorCode:
    | typeof DEPUTY_ERROR_CODES.INVALID_CHALLENGE
    | typeof DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
  label: string,
): EcPublicJwk {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new DeputyError(errorCode, `${label} must be a JWK object`);
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new DeputyError(errorCode, `${label} must be a plain JWK object`);
  }
  const rec = value as Record<string, unknown>;
  const keys = Object.keys(rec);
  if (keys.length !== EPK_KEYS.size || keys.some((k) => !EPK_KEYS.has(k))) {
    throw new DeputyError(errorCode, `${label} must contain exactly kty, crv, x, y`);
  }
  if (
    rec.kty !== "EC" ||
    rec.crv !== "P-256" ||
    typeof rec.x !== "string" ||
    typeof rec.y !== "string"
  ) {
    throw new DeputyError(errorCode, `${label} must be a P-256 EC public JWK`);
  }
  return { kty: "EC", crv: "P-256", x: rec.x, y: rec.y };
}

function validateRequestTarget(method: string, path: string): void {
  if (typeof method !== "string" || !METHOD_RE.test(method)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      "HTTP method must be an uppercase ASCII verb",
    );
  }
  if (typeof path !== "string" || !PATH_RE.test(path) || path.includes("#")) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      "HTTP path must start with '/' and contain no whitespace or fragments",
    );
  }
}

function validateChallengeClaims(raw: Record<string, unknown>): ChallengeClaims {
  const keys = Object.keys(raw);
  if (
    keys.length !== CHALLENGE_KEYS.size ||
    keys.some((k) => !CHALLENGE_KEYS.has(k))
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      "Challenge claims have missing or unexpected fields",
    );
  }
  if (raw.v !== DEPUTY_PROTOCOL_VERSION) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      `Unsupported challenge version: ${String(raw.v)}`,
    );
  }
  if (typeof raw.iss !== "string" || !ID_RE.test(raw.iss)) {
    throw new DeputyError(DEPUTY_ERROR_CODES.INVALID_CHALLENGE, "Invalid challenge 'iss'");
  }
  if (typeof raw.aud !== "string" || !ID_RE.test(raw.aud)) {
    throw new DeputyError(DEPUTY_ERROR_CODES.INVALID_CHALLENGE, "Invalid challenge 'aud'");
  }
  if (typeof raw.nonce !== "string" || !ID_RE.test(raw.nonce)) {
    throw new DeputyError(DEPUTY_ERROR_CODES.INVALID_CHALLENGE, "Invalid challenge 'nonce'");
  }
  if (
    typeof raw.iat !== "number" ||
    !Number.isSafeInteger(raw.iat) ||
    raw.iat < 0 ||
    typeof raw.exp !== "number" ||
    !Number.isSafeInteger(raw.exp) ||
    raw.exp <= raw.iat
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      "Invalid challenge iat/exp window",
    );
  }
  if (raw.exp - raw.iat > DEFAULT_CHALLENGE_TTL_SECONDS) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      `Challenge lifetime must not exceed ${DEFAULT_CHALLENGE_TTL_SECONDS} seconds`,
    );
  }
  const epk = validateEpkObject(raw.epk, DEPUTY_ERROR_CODES.INVALID_CHALLENGE, "Challenge 'epk'");
  return {
    v: DEPUTY_PROTOCOL_VERSION,
    iss: raw.iss,
    aud: raw.aud,
    nonce: raw.nonce,
    epk,
    iat: raw.iat,
    exp: raw.exp,
  };
}

function validateAuditChallengeClaims(
  raw: Record<string, unknown>,
): AuditChallengeClaims {
  const keys = Object.keys(raw);
  if (
    keys.length !== AUDIT_CHALLENGE_KEYS.size ||
    keys.some((k) => !AUDIT_CHALLENGE_KEYS.has(k))
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      "Audit challenge claims have missing or unexpected fields",
    );
  }
  if (raw.v !== DEPUTY_PROTOCOL_VERSION) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      `Unsupported audit challenge version: ${String(raw.v)}`,
    );
  }
  if (typeof raw.iss !== "string" || !ID_RE.test(raw.iss)) {
    throw new DeputyError(DEPUTY_ERROR_CODES.INVALID_CHALLENGE, "Invalid audit challenge 'iss'");
  }
  if (typeof raw.nonce !== "string" || !ID_RE.test(raw.nonce)) {
    throw new DeputyError(DEPUTY_ERROR_CODES.INVALID_CHALLENGE, "Invalid audit challenge 'nonce'");
  }
  if (
    typeof raw.iat !== "number" ||
    !Number.isSafeInteger(raw.iat) ||
    raw.iat < 0 ||
    typeof raw.exp !== "number" ||
    !Number.isSafeInteger(raw.exp) ||
    raw.exp <= raw.iat
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      "Invalid audit challenge iat/exp window",
    );
  }
  if (raw.exp - raw.iat > DEFAULT_CHALLENGE_TTL_SECONDS) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      `Audit challenge lifetime must not exceed ${DEFAULT_CHALLENGE_TTL_SECONDS} seconds`,
    );
  }
  return {
    v: DEPUTY_PROTOCOL_VERSION,
    iss: raw.iss,
    nonce: raw.nonce,
    iat: raw.iat,
    exp: raw.exp,
  };
}

function validateTranscriptClaims(
  raw: Record<string, unknown>,
): PoPTranscriptClaims {
  const keys = Object.keys(raw);
  if (
    keys.length !== TRANSCRIPT_KEYS.size ||
    keys.some((k) => !TRANSCRIPT_KEYS.has(k))
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      "PoP transcript claims have missing or unexpected fields",
    );
  }
  if (raw.v !== DEPUTY_PROTOCOL_VERSION) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      `Unsupported transcript version: ${String(raw.v)}`,
    );
  }
  for (const field of ["nonce", "station_kid", "badge_jti"] as const) {
    const val = raw[field];
    if (typeof val !== "string" || !ID_RE.test(val)) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
        `Invalid transcript '${field}'`,
      );
    }
  }
  if (typeof raw.method !== "string" || typeof raw.path !== "string") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      "Transcript method and path must be strings",
    );
  }
  validateRequestTarget(raw.method, raw.path);
  if (typeof raw.body_sha256 !== "string" || !SHA256_B64URL_RE.test(raw.body_sha256)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      "Invalid transcript 'body_sha256'",
    );
  }
  if (typeof raw.iat !== "number" || !Number.isSafeInteger(raw.iat) || raw.iat < 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      "Invalid transcript 'iat'",
    );
  }
  const sEphPub = validateEpkObject(
    raw.s_eph_pub,
    DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
    "Transcript 's_eph_pub'",
  );
  const dEphPub = validateEpkObject(
    raw.d_eph_pub,
    DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
    "Transcript 'd_eph_pub'",
  );
  return {
    v: DEPUTY_PROTOCOL_VERSION,
    nonce: raw.nonce as string,
    s_eph_pub: sEphPub,
    d_eph_pub: dEphPub,
    station_kid: raw.station_kid as string,
    badge_jti: raw.badge_jti as string,
    method: raw.method,
    path: raw.path,
    body_sha256: raw.body_sha256,
    iat: raw.iat,
  };
}

function jwkCoordsEqual(a: EcPublicJwk, b: EcPublicJwk): boolean {
  return (
    constantTimeEqualString(a.x, b.x) && constantTimeEqualString(a.y, b.y)
  );
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Station creates a signed, single-use PoP challenge (`deputy-challenge+jws`)
 * paired with a non-extractable ephemeral ECDH P-256 keypair (`S_eph`).
 */
export async function issueChallenge(
  params: IssueChallengeParams,
): Promise<IssuedChallenge> {
  const iat = nowEpochSeconds(params.now);
  const ttlSeconds = resolveTtlSeconds(params.ttlSeconds);
  const aud = params.aud;
  if (typeof aud !== "string" || !ID_RE.test(aud)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "aud must be 1-128 printable ASCII characters",
    );
  }
  const exp = iat + ttlSeconds;
  const nonce = randomNonce();
  const ephemeral = await generateAgreementKeyPair(); // non-extractable by default
  const epk = await exportPublicKeyJwk(ephemeral.publicKey);

  const claims = validateChallengeClaims({
    v: DEPUTY_PROTOCOL_VERSION,
    iss: params.stationKid,
    aud,
    nonce,
    epk,
    iat,
    exp,
  });
  const jws = await signJws(claims, params.stationPrivateKey, {
    typ: JWS_TYPES.CHALLENGE,
    kid: params.stationKid,
    x5c: params.x5c,
  });
  return {
    jws,
    claims,
    nonce,
    ephemeralPrivateKey: ephemeral.privateKey,
    ephemeralPublicKey: ephemeral.publicKey,
    expiresAtMs: exp * 1000,
  };
}

/**
 * Deputy verifies the Station's signed challenge (`deputy-challenge+jws`) and
 * imports its validated ephemeral ECDH public key (`S_eph_pub`).
 */
export async function verifyChallenge(
  params: VerifyChallengeParams,
): Promise<VerifiedChallenge> {
  const nowSec = nowEpochSeconds(params.now);
  const skew = resolveSkew(params.clockSkewSeconds);
  const expectedAud = params.expectedAud;
  if (typeof expectedAud !== "string" || !ID_RE.test(expectedAud)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "expectedAud must be 1-128 printable ASCII characters",
    );
  }

  const { header, payload } = await verifyJws(
    params.challengeJws,
    params.stationPublicKey,
    {
      expectedTyp: JWS_TYPES.CHALLENGE,
      expectedKid: params.expectedStationKid,
      validatePayload: validateChallengeClaims,
    },
  );
  if (!constantTimeEqualString(payload.iss, header.kid)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      "Challenge 'iss' claim does not match JWS header 'kid'",
    );
  }
  if (!constantTimeEqualString(payload.aud, expectedAud)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      "Challenge 'aud' does not match expected Station audience",
    );
  }
  if (payload.exp - payload.iat > DEFAULT_CHALLENGE_TTL_SECONDS) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      `Challenge lifetime must not exceed ${DEFAULT_CHALLENGE_TTL_SECONDS} seconds`,
    );
  }
  if (nowSec < payload.iat - skew) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      "Challenge is not yet valid",
    );
  }
  if (
    nowSec > payload.exp + skew ||
    nowSec - payload.iat > DEFAULT_CHALLENGE_TTL_SECONDS + skew
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.CHALLENGE_EXPIRED,
      "Challenge has expired",
    );
  }

  const stationEphemeralPub = await importAgreementPublicKeyJwk(payload.epk);
  return {
    header,
    claims: payload,
    stationKid: header.kid,
    nonce: payload.nonce,
    stationEphemeralPub,
  };
}

/**
 * Station creates a dedicated audit challenge (`deputy-audit-challenge+jws`),
 * domain-separated from PoP challenges via `typ`.
 */
export async function issueAuditChallenge(
  params: IssueAuditChallengeParams,
): Promise<IssuedAuditChallenge> {
  const iat = nowEpochSeconds(params.now);
  const ttlSeconds = resolveTtlSeconds(params.ttlSeconds);
  const exp = iat + ttlSeconds;
  const nonce = randomNonce();

  const claims = validateAuditChallengeClaims({
    v: DEPUTY_PROTOCOL_VERSION,
    iss: params.stationKid,
    nonce,
    iat,
    exp,
  });
  const jws = await signJws(claims, params.stationPrivateKey, {
    typ: JWS_TYPES.AUDIT_CHALLENGE,
    kid: params.stationKid,
    x5c: params.x5c,
  });
  return { jws, claims, nonce, expiresAtMs: exp * 1000 };
}

/**
 * Sheriff verifies a dedicated audit challenge (`deputy-audit-challenge+jws`).
 */
export async function verifyAuditChallenge(
  params: VerifyAuditChallengeParams,
): Promise<VerifiedAuditChallenge> {
  const nowSec = nowEpochSeconds(params.now);
  const skew = resolveSkew(params.clockSkewSeconds);

  const { header, payload } = await verifyJws(
    params.challengeJws,
    params.stationPublicKey,
    {
      expectedTyp: JWS_TYPES.AUDIT_CHALLENGE,
      expectedKid: params.expectedStationKid,
      validatePayload: validateAuditChallengeClaims,
    },
  );
  if (!constantTimeEqualString(payload.iss, header.kid)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      "Audit challenge 'iss' claim does not match JWS header 'kid'",
    );
  }
  if (payload.exp - payload.iat > DEFAULT_CHALLENGE_TTL_SECONDS) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      `Audit challenge lifetime must not exceed ${DEFAULT_CHALLENGE_TTL_SECONDS} seconds`,
    );
  }
  if (nowSec < payload.iat - skew) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CHALLENGE,
      "Audit challenge is not yet valid",
    );
  }
  if (
    nowSec > payload.exp + skew ||
    nowSec - payload.iat > DEFAULT_CHALLENGE_TTL_SECONDS + skew
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.CHALLENGE_EXPIRED,
      "Audit challenge has expired",
    );
  }
  return { header, claims: payload, stationKid: header.kid, nonce: payload.nonce };
}

/**
 * Deputy generates an ephemeral keypair (`D_eph`), signs a request- and
 * badge-bound PoP transcript (`deputy-transcript+jws`), derives directional
 * session keys (`K_req`, `K_res`), and encrypts the request body with
 * `transcriptJws` bound in AAD.
 */
export async function createPopRequest(
  params: CreatePopRequestParams,
): Promise<PopRequest> {
  validateRequestTarget(params.method, params.path);
  const iat = nowEpochSeconds(params.now);
  const deputyEph = await generateAgreementKeyPair();
  const [sEphJwk, dEphJwk, bodySha256] = await Promise.all([
    exportPublicKeyJwk(params.verifiedChallenge.stationEphemeralPub),
    exportPublicKeyJwk(deputyEph.publicKey),
    sha256Base64Url(params.body),
  ]);

  const claims = validateTranscriptClaims({
    v: DEPUTY_PROTOCOL_VERSION,
    nonce: params.verifiedChallenge.nonce,
    s_eph_pub: sEphJwk,
    d_eph_pub: dEphJwk,
    station_kid: params.verifiedChallenge.stationKid,
    badge_jti: params.badgeJti,
    method: params.method,
    path: params.path,
    body_sha256: bodySha256,
    iat,
  });
  const transcriptJws = await signJws(claims, params.deputySignPrivateKey, {
    typ: JWS_TYPES.TRANSCRIPT,
    kid: params.deputySignKid,
    x5c: params.x5c,
  });

  const salt = await computeSessionSalt({
    nonce: params.verifiedChallenge.nonce,
    stationEphemeralPub: params.verifiedChallenge.stationEphemeralPub,
    deputyEphemeralPub: deputyEph.publicKey,
  });
  const { reqKey, resKey } = await deriveSessionKeys({
    ownPrivateKey: deputyEph.privateKey,
    peerPublicKey: params.verifiedChallenge.stationEphemeralPub,
    salt,
    role: "deputy",
  });
  const encryptedBody = await aesGcmEncrypt(
    reqKey,
    params.body,
    utf8Encode(transcriptJws),
  );
  return { transcriptJws, claims, bodySha256, encryptedBody, resKey };
}

/**
 * Station RAM-only Phases 1–2 verification:
 * verifies transcript signature & exact bindings (`nonce`, `station_kid`,
 * `badge_jti`, `method`, `path`, `s_eph_pub`), derives `(K_req, K_res)`,
 * decrypts `Enc(K_req)` with `transcriptJws` as AAD, and asserts
 * `SHA-256(plaintext) === body_sha256`.
 */
export async function verifyAndDecryptPopRequest(
  params: VerifyPopRequestParams,
): Promise<VerifiedPopRequest> {
  const nowMs = nowEpochMs(params.now);
  const nowSec = Math.floor(nowMs / 1000);
  const skew = resolveSkew(params.clockSkewSeconds);
  const challengeExpiresAtMs = params.challengeExpiresAtMs;
  if (
    typeof challengeExpiresAtMs !== "number" ||
    !Number.isSafeInteger(challengeExpiresAtMs) ||
    challengeExpiresAtMs <= 0
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "challengeExpiresAtMs must be a positive safe integer",
    );
  }
  const challengeTtlSeconds = resolveTtlSeconds(params.challengeTtlSeconds);
  if (nowMs > challengeExpiresAtMs) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.CHALLENGE_EXPIRED,
      "Challenge has expired",
    );
  }

  const { header, payload } = await verifyJws(
    params.transcriptJws,
    params.deputySignPublicKey,
    {
      expectedTyp: JWS_TYPES.TRANSCRIPT,
      expectedKid: params.expectedDeputyKid,
      validatePayload: validateTranscriptClaims,
    },
  );
  if (!constantTimeEqualString(payload.nonce, params.expectedNonce)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      "Transcript nonce does not match issued challenge",
    );
  }
  if (!constantTimeEqualString(payload.station_kid, params.expectedStationKid)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      "Transcript station_kid does not match Station identity",
    );
  }
  if (!constantTimeEqualString(payload.badge_jti, params.expectedBadgeJti)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      "Transcript badge_jti does not match presented Badge",
    );
  }
  if (
    !constantTimeEqualString(payload.method, params.expectedMethod) ||
    !constantTimeEqualString(payload.path, params.expectedPath)
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      "Transcript method/path does not match HTTP request",
    );
  }
  const payloadIatMs = payload.iat * 1000;
  if (
    payload.iat > nowSec + skew ||
    payload.iat < nowSec - (challengeTtlSeconds + skew) ||
    payloadIatMs > challengeExpiresAtMs + skew * 1000 ||
    payloadIatMs < challengeExpiresAtMs - (challengeTtlSeconds + skew) * 1000
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      "Transcript timestamp is outside allowed challenge window",
    );
  }

  const expectedStationJwk = await exportPublicKeyJwk(
    params.stationEphemeralPublicKey,
  );
  if (!jwkCoordsEqual(payload.s_eph_pub, expectedStationJwk)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT,
      "Transcript s_eph_pub does not match Station ephemeral public key",
    );
  }

  const deputyEphemeralPub = await importAgreementPublicKeyJwk(payload.d_eph_pub);
  const salt = await computeSessionSalt({
    nonce: params.expectedNonce,
    stationEphemeralPub: params.stationEphemeralPublicKey,
    deputyEphemeralPub,
  });
  const { reqKey, resKey } = await deriveSessionKeys({
    ownPrivateKey: params.stationEphemeralPrivateKey,
    peerPublicKey: deputyEphemeralPub,
    salt,
    role: "station",
  });
  const plaintext = await aesGcmDecrypt(
    reqKey,
    params.encryptedBody,
    utf8Encode(params.transcriptJws),
  );
  const actualHash = await sha256Base64Url(plaintext);
  if (!constantTimeEqualString(actualHash, payload.body_sha256)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.BODY_HASH_MISMATCH,
      "Decrypted request body hash does not match signed transcript",
    );
  }

  return {
    header,
    claims: payload,
    plaintext,
    bodySha256: actualHash,
    resKey,
  };
}

/** Encrypts a Station response body under directional `K_res` bound to `transcriptJws`. */
export async function encryptSessionResponse(
  resKey: CryptoKey,
  responseBody: Uint8Array,
  transcriptJws: string,
): Promise<EncryptedPayload> {
  return aesGcmEncrypt(resKey, responseBody, utf8Encode(transcriptJws));
}

/** Decrypts a Station response body under directional `K_res` bound to `transcriptJws`. */
export async function decryptSessionResponse(
  resKey: CryptoKey,
  encryptedResponse: EncryptedPayloadInput,
  transcriptJws: string,
): Promise<Bytes> {
  return aesGcmDecrypt(resKey, encryptedResponse, utf8Encode(transcriptJws));
}
