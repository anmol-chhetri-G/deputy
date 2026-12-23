/**
 * Station-signed, hash-chained Use Log receipts (`deputy-receipt+jws`).
 *
 * Pure WebCrypto (zero `node:*`, `@peculiar/x509`, or `jose` imports).
 * Reuses `crypto.ts` and `jws.ts`. Genesis receipt has `seq: 1` and
 * `prev_hash: null`; each subsequent receipt sets `prev_hash` to the SHA-256
 * base64url digest of the previous compact JWS string.
 */

import {
  constantTimeEqualString,
  sha256Base64Url,
  utf8Encode,
} from "./crypto.ts";
import { signJws, verifyJws } from "./jws.ts";
import {
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  JWS_TYPES,
} from "./types.ts";
import type { JwsProtectedHeader, UseReceiptClaims } from "./types.ts";

const RECEIPT_KEYS = new Set([
  "v",
  "seq",
  "prev_hash",
  "badge_jti",
  "sheriff_kid",
  "deputy_kid",
  "owner_account_id",
  "action",
  "method",
  "path",
  "body_sha256",
  "use_count",
  "iat",
]);

const ID_RE = /^[\x21-\x7e]{1,128}$/;
const ACTION_RE = /^[a-zA-Z0-9][a-zA-Z0-9:._-]{0,127}$/;
const METHOD_RE = /^[A-Z]{3,16}$/;
const PATH_RE = /^\/[\x21-\x7e]{0,2047}$/;
const SHA256_B64URL_RE = /^[A-Za-z0-9_-]{43}$/;

export interface ReceiptChainAnchor {
  readonly seq: number;
  readonly hash: string;
}

export interface IssueUseReceiptParams {
  readonly stationPrivateKey: CryptoKey;
  readonly stationKid: string;
  readonly seq: number;
  readonly prevHash: string | null;
  readonly badgeJti: string;
  readonly sheriffKid: string;
  readonly deputyKid: string;
  readonly ownerAccountId: string;
  readonly action: string;
  readonly method: string;
  readonly path: string;
  readonly bodySha256: string;
  readonly useCount: number;
  readonly iat?: number;
  readonly now?: Date;
  readonly x5c?: readonly string[];
}

export interface IssuedUseReceipt {
  readonly jws: string;
  readonly claims: UseReceiptClaims;
  readonly hash: string;
}

export interface VerifyUseReceiptParams {
  readonly receiptJws: string;
  readonly stationPublicKey: CryptoKey;
  readonly expectedStationKid?: string;
  readonly expectedSheriffKid?: string;
}

export interface VerifiedUseReceipt {
  readonly jws: string;
  readonly header: JwsProtectedHeader;
  readonly claims: UseReceiptClaims;
  readonly hash: string;
}

export interface VerifyReceiptChainParams {
  readonly receiptJwsList: readonly string[];
  readonly stationPublicKey: CryptoKey;
  readonly expectedStationKid?: string;
  readonly expectedSheriffKid?: string;
  /**
   * Optional locally pinned starting point for incremental pulls.
   * When omitted, the chain must start at genesis (`seq === 1`, `prev_hash === null`).
   */
  readonly startAfter?: ReceiptChainAnchor;
  /**
   * Optional Sheriff-pinned head anchor to detect log truncation or forks.
   * Chain must reach at least `pinnedHead.seq`, and the receipt at that `seq`
   * must match `pinnedHead.hash` exactly.
   */
  readonly pinnedHead?: ReceiptChainAnchor;
}

export interface VerifiedReceiptChain {
  readonly receipts: readonly VerifiedUseReceipt[];
  readonly headSeq: number;
  readonly headHash: string | null;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function failReceipt(message: string): never {
  throw new DeputyError(DEPUTY_ERROR_CODES.INVALID_RECEIPT, message);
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

function validateAnchor(anchor: ReceiptChainAnchor, label: string): void {
  if (
    !Number.isSafeInteger(anchor.seq) ||
    anchor.seq < 1 ||
    typeof anchor.hash !== "string" ||
    !SHA256_B64URL_RE.test(anchor.hash)
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `${label} must have a positive safe integer seq and SHA-256 base64url hash`,
    );
  }
}

function validateUseReceiptClaims(
  raw: Record<string, unknown>,
): UseReceiptClaims {
  const keys = Object.keys(raw);
  if (
    keys.length !== RECEIPT_KEYS.size ||
    keys.some((k) => !RECEIPT_KEYS.has(k))
  ) {
    failReceipt("Receipt claims have missing or unexpected fields");
  }
  if (raw.v !== DEPUTY_PROTOCOL_VERSION) {
    failReceipt(`Unsupported receipt version: ${String(raw.v)}`);
  }
  if (
    typeof raw.seq !== "number" ||
    !Number.isSafeInteger(raw.seq) ||
    raw.seq < 1
  ) {
    failReceipt("Receipt 'seq' must be a positive safe integer");
  }
  if (raw.seq === 1) {
    if (raw.prev_hash !== null) {
      failReceipt("Genesis receipt (seq=1) must have prev_hash=null");
    }
  } else if (
    typeof raw.prev_hash !== "string" ||
    !SHA256_B64URL_RE.test(raw.prev_hash)
  ) {
    failReceipt("Receipt 'prev_hash' must be a SHA-256 base64url digest when seq > 1");
  }
  for (const field of [
    "badge_jti",
    "sheriff_kid",
    "deputy_kid",
    "owner_account_id",
  ] as const) {
    const val = raw[field];
    if (typeof val !== "string" || !ID_RE.test(val)) {
      failReceipt(`Receipt '${field}' must be 1-128 printable ASCII characters`);
    }
  }
  if (typeof raw.action !== "string" || !ACTION_RE.test(raw.action)) {
    failReceipt("Receipt 'action' is invalid");
  }
  if (typeof raw.method !== "string" || !METHOD_RE.test(raw.method)) {
    failReceipt("Receipt 'method' must be an uppercase ASCII HTTP verb");
  }
  if (
    typeof raw.path !== "string" ||
    !PATH_RE.test(raw.path) ||
    raw.path.includes("#")
  ) {
    failReceipt("Receipt 'path' must start with '/' and contain no whitespace or fragments");
  }
  if (
    typeof raw.body_sha256 !== "string" ||
    !SHA256_B64URL_RE.test(raw.body_sha256)
  ) {
    failReceipt("Receipt 'body_sha256' must be a SHA-256 base64url digest");
  }
  if (
    typeof raw.use_count !== "number" ||
    !Number.isSafeInteger(raw.use_count) ||
    raw.use_count < 1
  ) {
    failReceipt("Receipt 'use_count' must be a positive safe integer");
  }
  if (
    typeof raw.iat !== "number" ||
    !Number.isSafeInteger(raw.iat) ||
    raw.iat < 0
  ) {
    failReceipt("Receipt 'iat' must be a non-negative safe integer");
  }

  return {
    v: DEPUTY_PROTOCOL_VERSION,
    seq: raw.seq,
    prev_hash: raw.prev_hash as string | null,
    badge_jti: raw.badge_jti as string,
    sheriff_kid: raw.sheriff_kid as string,
    deputy_kid: raw.deputy_kid as string,
    owner_account_id: raw.owner_account_id as string,
    action: raw.action,
    method: raw.method,
    path: raw.path,
    body_sha256: raw.body_sha256,
    use_count: raw.use_count,
    iat: raw.iat,
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/** Computes the SHA-256 base64url link hash of a compact receipt JWS string. */
export async function computeReceiptHash(receiptJws: string): Promise<string> {
  if (typeof receiptJws !== "string" || receiptJws.length === 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "receiptJws must be a non-empty string",
    );
  }
  return sha256Base64Url(utf8Encode(receiptJws));
}

/**
 * Station mints and signs a single hash-chained `UseReceipt` (`deputy-receipt+jws`).
 */
export async function issueUseReceipt(
  params: IssueUseReceiptParams,
): Promise<IssuedUseReceipt> {
  const iat = params.iat ?? nowEpochSeconds(params.now);
  const claims = validateUseReceiptClaims({
    v: DEPUTY_PROTOCOL_VERSION,
    seq: params.seq,
    prev_hash: params.prevHash,
    badge_jti: params.badgeJti,
    sheriff_kid: params.sheriffKid,
    deputy_kid: params.deputyKid,
    owner_account_id: params.ownerAccountId,
    action: params.action,
    method: params.method,
    path: params.path,
    body_sha256: params.bodySha256,
    use_count: params.useCount,
    iat,
  });
  const jws = await signJws(claims, params.stationPrivateKey, {
    typ: JWS_TYPES.RECEIPT,
    kid: params.stationKid,
    x5c: params.x5c,
  });
  const hash = await computeReceiptHash(jws);
  return { jws, claims, hash };
}

/**
 * Verifies one `deputy-receipt+jws` signature, header bindings, and claims.
 */
export async function verifyUseReceipt(
  params: VerifyUseReceiptParams,
): Promise<VerifiedUseReceipt> {
  const { header, payload } = await verifyJws(
    params.receiptJws,
    params.stationPublicKey,
    {
      expectedTyp: JWS_TYPES.RECEIPT,
      expectedKid: params.expectedStationKid,
      validatePayload: validateUseReceiptClaims,
    },
  );
  if (
    params.expectedSheriffKid !== undefined &&
    !constantTimeEqualString(payload.sheriff_kid, params.expectedSheriffKid)
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.KID_MISMATCH,
      "Receipt sheriff_kid does not match expected Sheriff",
    );
  }
  const hash = await computeReceiptHash(params.receiptJws);
  return { jws: params.receiptJws, header, claims: payload, hash };
}

/**
 * Verifies a contiguous list of Station-signed receipts: checks every signature,
 * enforces monotonic `seq` + `prev_hash` links (from genesis or `startAfter`),
 * and detects truncation or forks against a Sheriff-pinned `pinnedHead`.
 */
export async function verifyReceiptChain(
  params: VerifyReceiptChainParams,
): Promise<VerifiedReceiptChain> {
  if (params.startAfter !== undefined) {
    validateAnchor(params.startAfter, "startAfter");
  }
  if (params.pinnedHead !== undefined) {
    validateAnchor(params.pinnedHead, "pinnedHead");
  }

  let expectedSeq = params.startAfter !== undefined ? params.startAfter.seq + 1 : 1;
  let expectedPrevHash: string | null =
    params.startAfter !== undefined ? params.startAfter.hash : null;
  let headSeq = params.startAfter?.seq ?? 0;
  let headHash: string | null = params.startAfter?.hash ?? null;
  let pinnedMatched =
    params.pinnedHead === undefined ||
    (params.startAfter !== undefined &&
      params.startAfter.seq === params.pinnedHead.seq &&
      constantTimeEqualString(params.startAfter.hash, params.pinnedHead.hash));

  const receipts: VerifiedUseReceipt[] = [];
  for (let i = 0; i < params.receiptJwsList.length; i++) {
    const receiptJws = params.receiptJwsList[i] ?? "";
    const verified = await verifyUseReceipt({
      receiptJws,
      stationPublicKey: params.stationPublicKey,
      expectedStationKid: params.expectedStationKid,
      expectedSheriffKid: params.expectedSheriffKid,
    });
    if (verified.claims.seq !== expectedSeq) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.RECEIPT_CHAIN_BROKEN,
        `Receipt chain seq mismatch at index ${i}: expected ${expectedSeq}, got ${verified.claims.seq}`,
      );
    }
    const prevMatches =
      expectedPrevHash === null
        ? verified.claims.prev_hash === null
        : verified.claims.prev_hash !== null &&
          constantTimeEqualString(verified.claims.prev_hash, expectedPrevHash);
    if (!prevMatches) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.RECEIPT_CHAIN_BROKEN,
        `Receipt chain prev_hash mismatch at seq=${verified.claims.seq}`,
      );
    }
    if (
      params.pinnedHead !== undefined &&
      verified.claims.seq === params.pinnedHead.seq
    ) {
      if (!constantTimeEqualString(verified.hash, params.pinnedHead.hash)) {
        throw new DeputyError(
          DEPUTY_ERROR_CODES.RECEIPT_CHAIN_BROKEN,
          `Receipt chain forks from pinned head at seq=${params.pinnedHead.seq}`,
        );
      }
      pinnedMatched = true;
    }

    receipts.push(verified);
    expectedSeq = verified.claims.seq + 1;
    expectedPrevHash = verified.hash;
    headSeq = verified.claims.seq;
    headHash = verified.hash;
  }

  if (params.pinnedHead !== undefined) {
    if (headSeq < params.pinnedHead.seq) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.RECEIPT_TRUNCATED,
        `Receipt log truncated: head seq ${headSeq} < pinned seq ${params.pinnedHead.seq}`,
      );
    }
    if (!pinnedMatched) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.RECEIPT_CHAIN_BROKEN,
        `Receipt chain did not include pinned anchor seq=${params.pinnedHead.seq}`,
      );
    }
  }

  return { receipts, headSeq, headHash };
}
