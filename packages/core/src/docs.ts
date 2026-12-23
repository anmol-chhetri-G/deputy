/**
 * Detached document signing under a delegated Badge (`deputy-doc+jws`).
 *
 * Pure WebCrypto (zero `node:*`, `@peculiar/x509`, or `jose` imports).
 * Reuses `crypto.ts` and `jws.ts`. The document itself remains detached; the
 * signed JWS commits to `SHA-256(documentBytes)` plus authorizing Badge context.
 */

import {
  constantTimeEqualString,
  sha256Base64Url,
} from "./crypto.ts";
import { signJws, verifyJws } from "./jws.ts";
import {
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  JWS_TYPES,
} from "./types.ts";
import type { DetachedDocClaims, JwsProtectedHeader } from "./types.ts";
import type { VerifiedBadge } from "./badge.ts";

const DOC_REQUIRED_KEYS = new Set([
  "v",
  "iss",
  "sheriff_kid",
  "badge_jti",
  "action",
  "doc_sha256",
  "iat",
]);
const DOC_ALLOWED_KEYS = new Set([...DOC_REQUIRED_KEYS, "filename", "mime_type"]);

const ID_RE = /^[\x21-\x7e]{1,128}$/;
const ACTION_RE = /^[a-zA-Z0-9][a-zA-Z0-9:._-]{0,127}$/;
const SHA256_B64URL_RE = /^[A-Za-z0-9_-]{43}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const MIME_TYPE_RE = /^[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,63}\/[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,63}$/;
const MAX_FILENAME_LENGTH = 255;

export interface SignDocumentParams {
  readonly deputySignPrivateKey: CryptoKey;
  readonly deputySignKid: string;
  readonly sheriffKid: string;
  readonly badgeJti: string;
  readonly action: string;
  readonly documentBytes: Uint8Array;
  readonly filename?: string;
  readonly mimeType?: string;
  readonly iat?: number;
  readonly now?: Date;
  readonly x5c?: readonly string[];
}

export interface SignedDocument {
  readonly jws: string;
  readonly claims: DetachedDocClaims;
  readonly docSha256: string;
}

export interface VerifyDocumentParams {
  readonly docJws: string;
  readonly documentBytes: Uint8Array;
  readonly deputySignPublicKey: CryptoKey;
  readonly expectedDeputyKid?: string;
  readonly expectedSheriffKid?: string;
  readonly expectedBadgeJti?: string;
  readonly expectedAction?: string;
  /**
   * Optional already-verified Badge proving the Deputy was authorized for this
   * exact `sheriff_kid`, `badge_jti`, and `action`.
   */
  readonly authorizingBadge?: VerifiedBadge;
}

export interface VerifiedDocument {
  readonly header: JwsProtectedHeader;
  readonly claims: DetachedDocClaims;
  readonly docSha256: string;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function failDoc(message: string): never {
  throw new DeputyError(DEPUTY_ERROR_CODES.INVALID_DOC, message);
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

function validateFilename(filename: unknown): string {
  if (
    typeof filename !== "string" ||
    filename.length === 0 ||
    filename.length > MAX_FILENAME_LENGTH ||
    CONTROL_CHAR_RE.test(filename) ||
    filename.includes("/") ||
    filename.includes("\\") ||
    filename.includes("..")
  ) {
    failDoc("Document 'filename' must be a safe basename without path separators or traversal");
  }
  return filename;
}

function validateDetachedDocClaims(
  raw: Record<string, unknown>,
): DetachedDocClaims {
  for (const key of Object.keys(raw)) {
    if (!DOC_ALLOWED_KEYS.has(key)) {
      failDoc(`Document claims contain unexpected field: ${key}`);
    }
  }
  for (const key of DOC_REQUIRED_KEYS) {
    if (!Object.hasOwn(raw, key)) {
      failDoc(`Document claims missing required field: ${key}`);
    }
  }
  if (raw.v !== DEPUTY_PROTOCOL_VERSION) {
    failDoc(`Unsupported document signature version: ${String(raw.v)}`);
  }
  for (const field of ["iss", "sheriff_kid", "badge_jti"] as const) {
    const val = raw[field];
    if (typeof val !== "string" || !ID_RE.test(val)) {
      failDoc(`Document '${field}' must be 1-128 printable ASCII characters`);
    }
  }
  if (typeof raw.action !== "string" || !ACTION_RE.test(raw.action)) {
    failDoc("Document 'action' is invalid or contains disallowed wildcards");
  }
  if (
    typeof raw.doc_sha256 !== "string" ||
    !SHA256_B64URL_RE.test(raw.doc_sha256)
  ) {
    failDoc("Document 'doc_sha256' must be a SHA-256 base64url digest");
  }
  if (
    typeof raw.iat !== "number" ||
    !Number.isSafeInteger(raw.iat) ||
    raw.iat < 0
  ) {
    failDoc("Document 'iat' must be a non-negative safe integer");
  }

  const filename = Object.hasOwn(raw, "filename")
    ? validateFilename(raw.filename)
    : undefined;
  let mimeType: string | undefined;
  if (Object.hasOwn(raw, "mime_type")) {
    if (typeof raw.mime_type !== "string" || !MIME_TYPE_RE.test(raw.mime_type)) {
      failDoc("Document 'mime_type' must be a valid media type");
    }
    mimeType = raw.mime_type;
  }

  return {
    v: DEPUTY_PROTOCOL_VERSION,
    iss: raw.iss as string,
    sheriff_kid: raw.sheriff_kid as string,
    badge_jti: raw.badge_jti as string,
    action: raw.action,
    doc_sha256: raw.doc_sha256,
    iat: raw.iat,
    ...(filename !== undefined ? { filename } : {}),
    ...(mimeType !== undefined ? { mime_type: mimeType } : {}),
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Signs a detached document hash (`deputy-doc+jws`) bound to the authorizing
 * Sheriff, Badge `jti`, and exact `action`.
 */
export async function signDocument(
  params: SignDocumentParams,
): Promise<SignedDocument> {
  const iat = params.iat ?? nowEpochSeconds(params.now);
  const docSha256 = await sha256Base64Url(params.documentBytes);
  const claims = validateDetachedDocClaims({
    v: DEPUTY_PROTOCOL_VERSION,
    iss: params.deputySignKid,
    sheriff_kid: params.sheriffKid,
    badge_jti: params.badgeJti,
    action: params.action,
    doc_sha256: docSha256,
    iat,
    ...(params.filename !== undefined ? { filename: params.filename } : {}),
    ...(params.mimeType !== undefined ? { mime_type: params.mimeType } : {}),
  });
  const jws = await signJws(claims, params.deputySignPrivateKey, {
    typ: JWS_TYPES.DOCUMENT,
    kid: params.deputySignKid,
    x5c: params.x5c,
  });
  return { jws, claims, docSha256 };
}

/**
 * Verifies a detached `deputy-doc+jws` signature against the exact document
 * bytes, Deputy key/thumbprint, optional expected bindings, and optional
 * already-verified authorizing Badge.
 */
export async function verifyDocument(
  params: VerifyDocumentParams,
): Promise<VerifiedDocument> {
  const { header, payload } = await verifyJws(
    params.docJws,
    params.deputySignPublicKey,
    {
      expectedTyp: JWS_TYPES.DOCUMENT,
      expectedKid: params.expectedDeputyKid,
      validatePayload: validateDetachedDocClaims,
    },
  );
  if (!constantTimeEqualString(payload.iss, header.kid)) {
    failDoc("Document 'iss' claim does not match JWS header 'kid'");
  }
  if (
    params.expectedSheriffKid !== undefined &&
    !constantTimeEqualString(payload.sheriff_kid, params.expectedSheriffKid)
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.KID_MISMATCH,
      "Document sheriff_kid does not match expected Sheriff",
    );
  }
  if (
    params.expectedBadgeJti !== undefined &&
    !constantTimeEqualString(payload.badge_jti, params.expectedBadgeJti)
  ) {
    failDoc("Document badge_jti does not match expected Badge");
  }
  if (
    params.expectedAction !== undefined &&
    !constantTimeEqualString(payload.action, params.expectedAction)
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.BADGE_ACTION_DENIED,
      `Document action '${payload.action}' does not match expected '${params.expectedAction}'`,
    );
  }
  if (params.authorizingBadge !== undefined) {
    const b = params.authorizingBadge.claims;
    if (
      !constantTimeEqualString(b.sub, header.kid) ||
      !constantTimeEqualString(b.iss, payload.sheriff_kid) ||
      !constantTimeEqualString(b.jti, payload.badge_jti)
    ) {
      failDoc("Authorizing Badge does not match detached document bindings");
    }
    if (!b.actions.includes(payload.action)) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.BADGE_ACTION_DENIED,
        `Authorizing Badge does not permit action '${payload.action}'`,
      );
    }
  }

  const actualHash = await sha256Base64Url(params.documentBytes);
  if (!constantTimeEqualString(actualHash, payload.doc_sha256)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.DOC_HASH_MISMATCH,
      "Document bytes do not match signed SHA-256 digest",
    );
  }

  return { header, claims: payload, docSha256: actualHash };
}
