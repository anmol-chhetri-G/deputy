/**
 * Hybrid `.seal` and file encryption (pure WebCrypto, zero `node:*` imports).
 *
 * Construction: ephemeral ECDH P-256 + 32-byte random salt + HKDF-SHA256
 * (`DEPUTY:v1:SEAL`) + AES-256-GCM (random 12-byte IV, 128-bit tag), with all
 * non-IV envelope metadata bound in AAD.
 *
 * Security note: ephemeral ECDH provides confidentiality, NOT sender
 * authentication. `sender_kid` is unauthenticated routing metadata until an
 * inner signed artifact (such as a Sheriff-signed `deputy-badge+jws`) is verified.
 */

import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  base64UrlToBytes,
  bytesToBase64Url,
  computeJwkThumbprint,
  constantTimeEqualString,
  deriveSealKey,
  exportPublicKeyJwk,
  generateAgreementKeyPair,
  importAgreementPublicKeyJwk,
  randomBytes,
  utf8Encode,
} from "./crypto.ts";
import { parseJsonObjectStrict } from "./jws.ts";
import {
  AES_GCM_IV_BYTES,
  AES_GCM_TAG_BITS,
  DEFAULT_MAX_SEAL_BYTES,
  DEFAULT_MAX_SEAL_ENVELOPE_BYTES,
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  HKDF_SALT_BYTES,
} from "./types.ts";
import type {
  Bytes,
  EcPublicJwk,
  SealedEnvelope,
  SealedEnvelopeKind,
} from "./types.ts";

const SEAL_AAD_PREFIX = "DEPUTY:v1:SEAL_ENVELOPE\n";
const ALLOWED_KINDS = new Set<string>(["badge", "file"]);
const REQUIRED_ENVELOPE_KEYS = new Set([
  "v",
  "kind",
  "recipient_kid",
  "epk",
  "salt",
  "iv",
  "ciphertext",
]);
const ALLOWED_ENVELOPE_KEYS = new Set([...REQUIRED_ENVELOPE_KEYS, "sender_kid"]);
const ALLOWED_EPK_KEYS = new Set(["kty", "crv", "x", "y"]);
const KID_RE = /^[\x21-\x7e]{1,128}$/;

export interface SealDataParams {
  readonly plaintext: Uint8Array;
  readonly kind: SealedEnvelopeKind;
  readonly recipientPublicKey: CryptoKey;
  readonly senderKid?: string;
  readonly maxPlaintextBytes?: number;
}

export interface UnsealDataParams {
  readonly envelope: SealedEnvelope | string;
  readonly recipientPrivateKey: CryptoKey;
  readonly recipientPublicKey: CryptoKey;
  readonly expectedKind?: SealedEnvelopeKind;
  readonly expectedSenderKid?: string;
  readonly maxEnvelopeBytes?: number;
}

export interface UnsealedData {
  readonly kind: SealedEnvelopeKind;
  readonly recipientKid: string;
  readonly senderKid?: string;
  readonly plaintext: Bytes;
}

// ---------------------------------------------------------------------------
// Internal validation & AAD helpers
// ---------------------------------------------------------------------------

function failFormat(message: string, cause?: unknown): never {
  throw new DeputyError(
    DEPUTY_ERROR_CODES.INVALID_SEAL_FORMAT,
    message,
    cause !== undefined ? { cause } : undefined,
  );
}

function resolvePositiveLimit(
  value: number | undefined,
  fallback: number,
  name: string,
): number {
  const limit = value ?? fallback;
  if (!Number.isSafeInteger(limit) || limit <= 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `${name} must be a positive safe integer`,
    );
  }
  return limit;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertValidKid(value: unknown, label: string, code: typeof DEPUTY_ERROR_CODES.INVALID_ARGUMENT | typeof DEPUTY_ERROR_CODES.INVALID_SEAL_FORMAT): string {
  if (typeof value !== "string" || !KID_RE.test(value)) {
    throw new DeputyError(
      code,
      `${label} must be 1-128 printable ASCII characters without whitespace`,
    );
  }
  return value;
}

function decodeFieldBytes(value: unknown, field: string): Bytes {
  if (typeof value !== "string" || value.length === 0) {
    failFormat(`Sealed envelope '${field}' must be a non-empty base64url string`);
  }
  try {
    return base64UrlToBytes(value);
  } catch (cause) {
    failFormat(`Sealed envelope '${field}' is not valid canonical base64url`, cause);
  }
}

/**
 * Deterministic AAD binding all non-IV envelope metadata.
 * `iv` is omitted because `aesGcmEncrypt` generates it internally and GCM
 * authenticates the IV natively via GHASH.
 */
function buildSealAad(meta: {
  readonly v: typeof DEPUTY_PROTOCOL_VERSION;
  readonly kind: SealedEnvelopeKind;
  readonly recipient_kid: string;
  readonly sender_kid?: string;
  readonly epk: EcPublicJwk;
  readonly salt: string;
}): Uint8Array {
  const payload =
    meta.sender_kid !== undefined
      ? {
          v: meta.v,
          kind: meta.kind,
          recipient_kid: meta.recipient_kid,
          sender_kid: meta.sender_kid,
          epk: {
            kty: meta.epk.kty,
            crv: meta.epk.crv,
            x: meta.epk.x,
            y: meta.epk.y,
          },
          salt: meta.salt,
        }
      : {
          v: meta.v,
          kind: meta.kind,
          recipient_kid: meta.recipient_kid,
          epk: {
            kty: meta.epk.kty,
            crv: meta.epk.crv,
            x: meta.epk.x,
            y: meta.epk.y,
          },
          salt: meta.salt,
        };
  return utf8Encode(SEAL_AAD_PREFIX + JSON.stringify(payload));
}

function validateEnvelopeShape(
  raw: unknown,
): {
  kind: SealedEnvelopeKind;
  recipientKid: string;
  senderKid?: string;
  epk: EcPublicJwk;
  salt: string;
  saltBytes: Bytes;
  ivBytes: Bytes;
  ciphertextBytes: Bytes;
} {
  if (!isPlainObject(raw)) {
    failFormat("Sealed envelope must be a plain object");
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_ENVELOPE_KEYS.has(key)) {
      failFormat(`Sealed envelope contains unexpected field: ${key}`);
    }
  }
  for (const key of REQUIRED_ENVELOPE_KEYS) {
    if (!Object.hasOwn(raw, key)) {
      failFormat(`Sealed envelope is missing required field: ${key}`);
    }
  }
  if (raw.v !== DEPUTY_PROTOCOL_VERSION) {
    failFormat(`Unsupported sealed envelope version: ${String(raw.v)}`);
  }
  if (typeof raw.kind !== "string" || !ALLOWED_KINDS.has(raw.kind)) {
    failFormat(`Invalid sealed envelope kind: ${String(raw.kind)}`);
  }
  const recipientKid = assertValidKid(
    raw.recipient_kid,
    "Sealed envelope 'recipient_kid'",
    DEPUTY_ERROR_CODES.INVALID_SEAL_FORMAT,
  );
  const senderKid = Object.hasOwn(raw, "sender_kid")
    ? assertValidKid(
        raw.sender_kid,
        "Sealed envelope 'sender_kid'",
        DEPUTY_ERROR_CODES.INVALID_SEAL_FORMAT,
      )
    : undefined;

  if (!isPlainObject(raw.epk)) {
    failFormat("Sealed envelope 'epk' must be a plain JWK object");
  }
  const epkKeys = Object.keys(raw.epk);
  if (epkKeys.length !== ALLOWED_EPK_KEYS.size) {
    failFormat("Sealed envelope 'epk' must contain exactly kty, crv, x, y");
  }
  for (const key of epkKeys) {
    if (!ALLOWED_EPK_KEYS.has(key)) {
      failFormat(`Sealed envelope 'epk' contains unexpected field: ${key}`);
    }
  }
  if (
    raw.epk.kty !== "EC" ||
    raw.epk.crv !== "P-256" ||
    typeof raw.epk.x !== "string" ||
    typeof raw.epk.y !== "string"
  ) {
    failFormat("Sealed envelope 'epk' must be a P-256 EC public JWK");
  }
  const epk: EcPublicJwk = {
    kty: "EC",
    crv: "P-256",
    x: raw.epk.x,
    y: raw.epk.y,
  };

  const saltBytes = decodeFieldBytes(raw.salt, "salt");
  if (saltBytes.byteLength !== HKDF_SALT_BYTES) {
    failFormat(`Sealed envelope salt must be exactly ${HKDF_SALT_BYTES} bytes`);
  }
  const ivBytes = decodeFieldBytes(raw.iv, "iv");
  if (ivBytes.byteLength !== AES_GCM_IV_BYTES) {
    failFormat(`Sealed envelope IV must be exactly ${AES_GCM_IV_BYTES} bytes`);
  }
  const ciphertextBytes = decodeFieldBytes(raw.ciphertext, "ciphertext");
  if (ciphertextBytes.byteLength < AES_GCM_TAG_BITS / 8) {
    failFormat("Sealed envelope ciphertext is truncated");
  }

  return {
    kind: raw.kind as SealedEnvelopeKind,
    recipientKid,
    ...(senderKid !== undefined ? { senderKid } : {}),
    epk,
    salt: raw.salt as string,
    saltBytes,
    ivBytes,
    ciphertextBytes,
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Seals a Badge JWS (`kind: "badge"`) or arbitrary file bytes (`kind: "file"`)
 * to a recipient's ECDH P-256 public key using ephemeral ECDH + HKDF-SHA256
 * (`DEPUTY:v1:SEAL`) + AES-256-GCM with metadata bound in AAD.
 */
export async function sealData(params: SealDataParams): Promise<SealedEnvelope> {
  if (typeof params.kind !== "string" || !ALLOWED_KINDS.has(params.kind)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `Invalid seal kind: ${String(params.kind)}`,
    );
  }
  const maxPlaintextBytes = resolvePositiveLimit(
    params.maxPlaintextBytes,
    DEFAULT_MAX_SEAL_BYTES,
    "maxPlaintextBytes",
  );
  if (params.plaintext.byteLength > maxPlaintextBytes) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `Plaintext exceeds maximum length of ${maxPlaintextBytes} bytes`,
    );
  }
  if (
    params.recipientPublicKey.type !== "public" ||
    params.recipientPublicKey.algorithm.name !== "ECDH" ||
    (params.recipientPublicKey.algorithm as EcKeyAlgorithm).namedCurve !== "P-256"
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Recipient public key must be ECDH P-256",
    );
  }
  const senderKid =
    params.senderKid !== undefined
      ? assertValidKid(
          params.senderKid,
          "senderKid",
          DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
        )
      : undefined;

  const recipientKid = await computeJwkThumbprint(params.recipientPublicKey);
  const ephemeral = await generateAgreementKeyPair();
  const epk = await exportPublicKeyJwk(ephemeral.publicKey);
  const saltBytes = randomBytes(HKDF_SALT_BYTES);
  const salt = bytesToBase64Url(saltBytes);

  const sealKey = await deriveSealKey(
    ephemeral.privateKey,
    params.recipientPublicKey,
    saltBytes,
    "encrypt",
  );
  const aad = buildSealAad({
    v: DEPUTY_PROTOCOL_VERSION,
    kind: params.kind,
    recipient_kid: recipientKid,
    ...(senderKid !== undefined ? { sender_kid: senderKid } : {}),
    epk,
    salt,
  });
  const encrypted = await aesGcmEncrypt(sealKey, params.plaintext, aad);

  return {
    v: DEPUTY_PROTOCOL_VERSION,
    kind: params.kind,
    recipient_kid: recipientKid,
    ...(senderKid !== undefined ? { sender_kid: senderKid } : {}),
    epk,
    salt,
    iv: bytesToBase64Url(encrypted.iv),
    ciphertext: bytesToBase64Url(encrypted.ciphertext),
  };
}

/**
 * Validates, authenticates, and decrypts a `.seal` envelope (object or JSON
 * string) using the recipient's ECDH P-256 keypair. Fails closed on any
 * metadata tamper, wrong recipient, wrong kind, or invalid ephemeral key.
 */
export async function unsealData(
  params: UnsealDataParams,
): Promise<UnsealedData> {
  const maxEnvelopeBytes = resolvePositiveLimit(
    params.maxEnvelopeBytes,
    DEFAULT_MAX_SEAL_ENVELOPE_BYTES,
    "maxEnvelopeBytes",
  );
  if (
    params.expectedKind !== undefined &&
    !ALLOWED_KINDS.has(params.expectedKind)
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `Invalid expectedKind: ${String(params.expectedKind)}`,
    );
  }
  if (
    params.recipientPublicKey.type !== "public" ||
    params.recipientPublicKey.algorithm.name !== "ECDH" ||
    (params.recipientPublicKey.algorithm as EcKeyAlgorithm).namedCurve !== "P-256"
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Recipient public key must be ECDH P-256",
    );
  }

  let raw: unknown = params.envelope;
  if (typeof params.envelope === "string") {
    if (
      params.envelope.length === 0 ||
      params.envelope.length > maxEnvelopeBytes
    ) {
      failFormat(
        `Sealed envelope JSON length must be between 1 and ${maxEnvelopeBytes}`,
      );
    }
    try {
      raw = parseJsonObjectStrict(params.envelope);
    } catch (cause) {
      failFormat("Malformed sealed envelope JSON", cause);
    }
  }

  const parsed = validateEnvelopeShape(raw);
  if (
    params.expectedKind !== undefined &&
    parsed.kind !== params.expectedKind
  ) {
    failFormat(
      `Sealed envelope kind mismatch: expected '${params.expectedKind}', got '${parsed.kind}'`,
    );
  }

  const actualRecipientKid = await computeJwkThumbprint(
    params.recipientPublicKey,
  );
  if (!constantTimeEqualString(parsed.recipientKid, actualRecipientKid)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.KID_MISMATCH,
      "Sealed envelope recipient_kid does not match recipient public key",
    );
  }
  if (params.expectedSenderKid !== undefined) {
    if (
      parsed.senderKid === undefined ||
      !constantTimeEqualString(parsed.senderKid, params.expectedSenderKid)
    ) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.KID_MISMATCH,
        "Sealed envelope sender_kid does not match expected sender",
      );
    }
  }

  // Importing via WebCrypto validates P-256 curve-point membership
  const epkKey = await importAgreementPublicKeyJwk(parsed.epk);
  const sealKey = await deriveSealKey(
    params.recipientPrivateKey,
    epkKey,
    parsed.saltBytes,
    "decrypt",
  );
  const aad = buildSealAad({
    v: DEPUTY_PROTOCOL_VERSION,
    kind: parsed.kind,
    recipient_kid: parsed.recipientKid,
    ...(parsed.senderKid !== undefined ? { sender_kid: parsed.senderKid } : {}),
    epk: parsed.epk,
    salt: parsed.salt,
  });
  const plaintext = await aesGcmDecrypt(
    sealKey,
    { iv: parsed.ivBytes, ciphertext: parsed.ciphertextBytes },
    aad,
  );

  return {
    kind: parsed.kind,
    recipientKid: parsed.recipientKid,
    ...(parsed.senderKid !== undefined ? { senderKid: parsed.senderKid } : {}),
    plaintext,
  };
}
