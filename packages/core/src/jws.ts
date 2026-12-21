/**
 * Strict compact JWS ES256 signer, verifier, and untrusted header peek helper.
 *
 * Portability: zero `node:*` imports, zero `@peculiar/x509` imports, zero `jose` imports.
 * Reuses existing pure WebCrypto primitives and strict canonical codecs from `./crypto.ts`.
 *
 * Security invariants:
 * - Only `alg: "ES256"` and `typ` in `JWS_TYPES` are accepted.
 * - Protected header allows only `alg`, `typ`, `kid`, and optional `x5c` (no `jwk`/`jku`/`crit`/`b64`).
 * - `x5c` shape is validated strictly, but NEVER trusted to verify its own signature.
 * - `verifyJws` verifies the 64-byte IEEE P1363 signature BEFORE decoding/parsing the payload.
 * - `verifyJws` binds `header.kid` to the RFC 7638 thumbprint of `publicKey` by default.
 * - Strict RFC 8259 JSON parser rejects duplicate keys (including `\uXXXX`-escaped collisions),
 *   `__proto__`/`constructor`/`prototype`, lone UTF-16 surrogates, non-finite numbers, and deep nesting.
 */

import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64Url,
  computeJwkThumbprint,
  constantTimeEqualString,
  ecdsaSign,
  ecdsaVerify,
  utf8Decode,
  utf8Encode,
} from "./crypto.ts";
import {
  DEFAULT_MAX_JWS_LENGTH,
  DEFAULT_MAX_X5C_LENGTH,
  DEPUTY_ERROR_CODES,
  DeputyError,
  ECDSA_P1363_SIGNATURE_BYTES,
  JWS_ALGORITHMS,
  JWS_TYPES,
  MAX_JWS_JSON_DEPTH,
} from "./types.ts";
import type { JwsProtectedHeader, JwsType } from "./types.ts";

const ALLOWED_HEADER_KEYS = new Set(["alg", "typ", "kid", "x5c"]);
const ALLOWED_JWS_ALGS = new Set<string>(JWS_ALGORITHMS);
const ALLOWED_JWS_TYPES = new Set<string>(Object.values(JWS_TYPES));
const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const KID_RE = /^[\x21-\x7e]{1,128}$/;
const WHITESPACE_OR_BOM_RE = /[\s\ufeff]/;
const HEX_QUAD_RE = /^[0-9a-fA-F]{4}$/;
// '.' + base64url(64-byte IEEE P1363 ES256 signature) = 1 + 86 chars
const ES256_SIG_SEGMENT_CHARS = 87;

export interface SignJwsOptions {
  readonly typ: JwsType;
  readonly kid: string;
  readonly x5c?: readonly string[];
  readonly maxLength?: number;
  readonly maxX5cLength?: number;
}

export interface PeekJwsHeaderOptions {
  readonly maxLength?: number;
  readonly maxX5cLength?: number;
}

export interface VerifyJwsOptions<T = Record<string, unknown>> {
  readonly expectedTyp: JwsType;
  readonly expectedKid?: string;
  /**
   * When `true` (default), enforces `header.kid === computeJwkThumbprint(publicKey)`.
   * Set to `false` only for non-thumbprint legacy or test key identifiers.
   */
  readonly verifyKidMatchesKey?: boolean;
  readonly maxLength?: number;
  readonly maxX5cLength?: number;
  readonly validatePayload?: (payload: Record<string, unknown>) => T;
}

export interface VerifiedJws<T = Record<string, unknown>> {
  readonly header: JwsProtectedHeader;
  readonly payload: T;
}

interface CompactParts {
  readonly headerB64: string;
  readonly payloadB64: string;
  readonly sigB64: string;
}

// ---------------------------------------------------------------------------
// Internal validation helpers
// ---------------------------------------------------------------------------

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

function validateKid(value: unknown): string {
  if (typeof value !== "string" || !KID_RE.test(value)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_HEADER,
      "JWS header 'kid' must be 1-128 printable ASCII characters without whitespace",
    );
  }
  return value;
}

function validateX5c(value: unknown, maxX5cLength: number): string[] {
  if (!Array.isArray(value)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_HEADER,
      "JWS header 'x5c' must be an array of base64 DER strings",
    );
  }
  if (value.length === 0 || value.length > maxX5cLength) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_HEADER,
      `JWS header 'x5c' length must be between 1 and ${maxX5cLength}`,
    );
  }
  const out: string[] = [];
  for (let i = 0; i < value.length; i++) {
    const entry: unknown = value[i];
    if (typeof entry !== "string" || entry.length === 0) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_JWS_HEADER,
        `JWS header 'x5c[${i}]' must be a non-empty base64 string`,
      );
    }
    let decodedLen = 0;
    try {
      decodedLen = base64ToBytes(entry).byteLength;
    } catch (cause) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_JWS_HEADER,
        `JWS header 'x5c[${i}]' is not valid canonical standard base64`,
        { cause },
      );
    }
    if (decodedLen === 0) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_JWS_HEADER,
        `JWS header 'x5c[${i}]' decoded to empty bytes`,
      );
    }
    out.push(entry);
  }
  return out;
}

function splitCompactJws(compact: string, maxLength: number): CompactParts {
  if (typeof compact !== "string" || compact.length === 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT,
      "Compact JWS must be a non-empty string",
    );
  }
  // Check length before regex scan or byte allocation
  if (compact.length > maxLength) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT,
      `Compact JWS exceeds maximum length of ${maxLength}`,
    );
  }
  if (WHITESPACE_OR_BOM_RE.test(compact)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT,
      "Compact JWS must not contain whitespace or BOM characters",
    );
  }
  const parts = compact.split(".");
  if (parts.length !== 3) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT,
      "Compact JWS must have exactly 3 dot-separated segments",
    );
  }
  const headerB64 = parts[0] ?? "";
  const payloadB64 = parts[1] ?? "";
  const sigB64 = parts[2] ?? "";
  if (headerB64.length === 0 || payloadB64.length === 0 || sigB64.length === 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT,
      "Compact JWS segments must be non-empty",
    );
  }
  return { headerB64, payloadB64, sigB64 };
}

// ---------------------------------------------------------------------------
// Strict RFC 8259 JSON parser (single pass, duplicate/pollution/depth guard)
// ---------------------------------------------------------------------------

function failJson(message: string): never {
  throw new DeputyError(DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT, message);
}

/** @internal Reused by `keystore.ts`; intentionally not re-exported from `@deputy/core`. */
export function parseJsonObjectStrict(
  raw: string,
  maxDepth: number = MAX_JWS_JSON_DEPTH,
): Record<string, unknown> {
  const len = raw.length;
  let pos = 0;

  const skipWs = (): void => {
    while (pos < len) {
      const code = raw.charCodeAt(pos);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  };

  const readHexQuad = (): number => {
    const hex = raw.slice(pos, pos + 4);
    if (!HEX_QUAD_RE.test(hex)) {
      failJson("Invalid Unicode escape in JSON");
    }
    pos += 4;
    return Number.parseInt(hex, 16);
  };

  const parseString = (): string => {
    if (raw.charCodeAt(pos) !== 0x22 /* " */) {
      failJson("Expected JSON string");
    }
    const start = pos;
    pos++;
    while (pos < len) {
      const code = raw.charCodeAt(pos);
      if (code === 0x22 /* " */) {
        pos++;
        return JSON.parse(raw.slice(start, pos)) as string;
      }
      if (code < 0x20) {
        failJson("Unescaped control character in JSON string");
      }
      if (code === 0x5c /* \ */) {
        pos++;
        if (pos >= len) {
          failJson("Unterminated escape sequence in JSON string");
        }
        const esc = raw.charCodeAt(pos);
        pos++;
        if (esc === 0x75 /* u */) {
          const u = readHexQuad();
          if (u >= 0xd800 && u <= 0xdbff) {
            if (raw.charCodeAt(pos) !== 0x5c || raw.charCodeAt(pos + 1) !== 0x75) {
              failJson("Unpaired high surrogate escape in JSON string");
            }
            pos += 2;
            const low = readHexQuad();
            if (low < 0xdc00 || low > 0xdfff) {
              failJson("Invalid low surrogate escape in JSON string");
            }
          } else if (u >= 0xdc00 && u <= 0xdfff) {
            failJson("Unpaired low surrogate escape in JSON string");
          }
        } else if (
          esc !== 0x22 &&
          esc !== 0x5c &&
          esc !== 0x2f &&
          esc !== 0x62 &&
          esc !== 0x66 &&
          esc !== 0x6e &&
          esc !== 0x72 &&
          esc !== 0x74
        ) {
          failJson("Invalid escape character in JSON string");
        }
      } else if (code >= 0xd800 && code <= 0xdbff) {
        const next = raw.charCodeAt(pos + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) {
          failJson("Unpaired high surrogate in JSON string");
        }
        pos += 2;
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        failJson("Unpaired low surrogate in JSON string");
      } else {
        pos++;
      }
    }
    failJson("Unterminated JSON string");
  };

  const parseNumber = (): number => {
    const start = pos;
    if (raw.charCodeAt(pos) === 0x2d /* - */) {
      pos++;
    }
    const firstDigit = raw.charCodeAt(pos);
    if (firstDigit === 0x30 /* 0 */) {
      pos++;
    } else if (firstDigit >= 0x31 && firstDigit <= 0x39) {
      pos++;
      while (pos < len) {
        const c = raw.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos++;
        } else {
          break;
        }
      }
    } else {
      failJson("Invalid JSON number");
    }

    if (raw.charCodeAt(pos) === 0x2e /* . */) {
      pos++;
      const fracStart = pos;
      while (pos < len) {
        const c = raw.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos++;
        } else {
          break;
        }
      }
      if (pos === fracStart) {
        failJson("Invalid JSON fraction");
      }
    }

    const expChar = raw.charCodeAt(pos);
    if (expChar === 0x65 /* e */ || expChar === 0x45 /* E */) {
      pos++;
      const sign = raw.charCodeAt(pos);
      if (sign === 0x2b /* + */ || sign === 0x2d /* - */) {
        pos++;
      }
      const expStart = pos;
      while (pos < len) {
        const c = raw.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos++;
        } else {
          break;
        }
      }
      if (pos === expStart) {
        failJson("Invalid JSON exponent");
      }
    }

    const num = Number(raw.slice(start, pos));
    if (!Number.isFinite(num)) {
      failJson("Non-finite JSON number");
    }
    return num;
  };

  const parseArray = (depth: number): unknown[] => {
    if (depth > maxDepth) {
      failJson(`JSON exceeds maximum nesting depth of ${maxDepth}`);
    }
    pos++; // skip '['
    const out: unknown[] = [];
    skipWs();
    if (raw.charCodeAt(pos) === 0x5d /* ] */) {
      pos++;
      return out;
    }
    while (pos < len) {
      out.push(parseValue(depth));
      skipWs();
      const ch = raw.charCodeAt(pos);
      if (ch === 0x2c /* , */) {
        pos++;
        skipWs();
      } else if (ch === 0x5d /* ] */) {
        pos++;
        return out;
      } else {
        failJson("Expected ',' or ']' in JSON array");
      }
    }
    failJson("Unterminated JSON array");
  };

  const parseObject = (depth: number): Record<string, unknown> => {
    if (depth > maxDepth) {
      failJson(`JSON exceeds maximum nesting depth of ${maxDepth}`);
    }
    pos++; // skip '{'
    const out: Record<string, unknown> = {};
    const seen = new Set<string>();
    skipWs();
    if (raw.charCodeAt(pos) === 0x7d /* } */) {
      pos++;
      return out;
    }
    while (pos < len) {
      if (raw.charCodeAt(pos) !== 0x22 /* " */) {
        failJson("Expected JSON object key string");
      }
      const key = parseString();
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        failJson(`Forbidden JSON object key: ${key}`);
      }
      if (seen.has(key)) {
        failJson(`Duplicate JSON object key: ${key}`);
      }
      seen.add(key);
      skipWs();
      if (raw.charCodeAt(pos) !== 0x3a /* : */) {
        failJson("Expected ':' after JSON object key");
      }
      pos++;
      skipWs();
      out[key] = parseValue(depth);
      skipWs();
      const ch = raw.charCodeAt(pos);
      if (ch === 0x2c /* , */) {
        pos++;
        skipWs();
      } else if (ch === 0x7d /* } */) {
        pos++;
        return out;
      } else {
        failJson("Expected ',' or '}' in JSON object");
      }
    }
    failJson("Unterminated JSON object");
  };

  const parseValue = (depth: number): unknown => {
    skipWs();
    if (pos >= len) {
      failJson("Unexpected end of JSON input");
    }
    const code = raw.charCodeAt(pos);
    if (code === 0x7b /* { */) {
      return parseObject(depth + 1);
    }
    if (code === 0x5b /* [ */) {
      return parseArray(depth + 1);
    }
    if (code === 0x22 /* " */) {
      return parseString();
    }
    if (code === 0x74 /* t */ && raw.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (code === 0x66 /* f */ && raw.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (code === 0x6e /* n */ && raw.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    if (code === 0x2d /* - */ || (code >= 0x30 && code <= 0x39)) {
      return parseNumber();
    }
    failJson("Unexpected token in JSON");
  };

  skipWs();
  if (raw.charCodeAt(pos) !== 0x7b /* { */) {
    failJson("JSON root must be a plain object");
  }
  const result = parseObject(1);
  skipWs();
  if (pos !== len) {
    failJson("Trailing characters after JSON object");
  }
  return result;
}

/**
 * Validates and snapshots a JS payload object before `JSON.stringify` so getters,
 * `toJSON`, cycles, non-finite numbers, forbidden keys, and deep nesting cannot
 * silently alter or break the signed JWS payload.
 */
function snapshotPlainJsonObject(
  input: unknown,
  maxDepth: number = MAX_JWS_JSON_DEPTH,
): Record<string, unknown> {
  if (!isPlainObject(input)) {
    failJson("JWS payload must be a plain object");
  }
  const active = new WeakSet<object>();

  const cloneValue = (value: unknown, depth: number): unknown => {
    if (value === null || typeof value === "boolean" || typeof value === "string") {
      return value;
    }
    if (typeof value === "number") {
      if (!Number.isFinite(value)) {
        failJson("JWS payload must not contain non-finite numbers");
      }
      return value;
    }
    if (typeof value !== "object") {
      failJson(`JWS payload contains unsupported value type: ${typeof value}`);
    }
    if (depth > maxDepth) {
      failJson(`JWS payload exceeds maximum nesting depth of ${maxDepth}`);
    }
    if (active.has(value)) {
      failJson("JWS payload must not contain circular references");
    }
    if (Array.isArray(value)) {
      active.add(value);
      try {
        const out: unknown[] = [];
        for (let i = 0; i < value.length; i++) {
          out.push(cloneValue(value[i], depth + 1));
        }
        return out;
      } finally {
        active.delete(value);
      }
    }
    if (!isPlainObject(value)) {
      failJson("JWS payload must contain only plain objects, arrays, and JSON primitives");
    }
    if (Object.hasOwn(value, "toJSON")) {
      failJson("JWS payload objects must not define 'toJSON'");
    }
    active.add(value);
    try {
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(value)) {
        if (FORBIDDEN_JSON_KEYS.has(key)) {
          failJson(`Forbidden JWS payload key: ${key}`);
        }
        const prop = value[key];
        // Skip optional undefined properties (matches normal TS optional claim fields)
        if (prop === undefined) {
          continue;
        }
        out[key] = cloneValue(prop, depth + 1);
      }
      return out;
    } finally {
      active.delete(value);
    }
  };

  return cloneValue(input, 1) as Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Strict protected header validator
// ---------------------------------------------------------------------------

interface ValidateHeaderOptions {
  readonly expectedTyp?: JwsType;
  readonly expectedKid?: string;
  readonly maxX5cLength: number;
}

function validateProtectedHeader(
  rawHeader: Record<string, unknown>,
  options: ValidateHeaderOptions,
): JwsProtectedHeader {
  // 1. Key allowlist first so forbidden headers (jwk, jku, crit, b64, etc.) always report INVALID_JWS_HEADER
  for (const key of Object.keys(rawHeader)) {
    if (!ALLOWED_HEADER_KEYS.has(key)) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_JWS_HEADER,
        `Forbidden or unknown JWS header parameter: ${key}`,
      );
    }
  }

  // 2. Algorithm allowlist (strictly "ES256")
  const alg = rawHeader.alg;
  if (typeof alg !== "string" || !ALLOWED_JWS_ALGS.has(alg)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.UNSUPPORTED_JWS_ALG,
      "Unsupported or missing JWS alg; only 'ES256' is permitted",
    );
  }

  // 3. Domain-separation typ allowlist + expectedTyp match
  const typ = rawHeader.typ;
  if (typeof typ !== "string" || !ALLOWED_JWS_TYPES.has(typ)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_TYP,
      "Missing or unknown JWS typ header",
    );
  }
  if (
    options.expectedTyp !== undefined &&
    !constantTimeEqualString(typ, options.expectedTyp)
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_TYP,
      `JWS typ mismatch: expected '${options.expectedTyp}'`,
    );
  }

  // 4. Key identifier format + optional expectedKid match
  const kid = validateKid(rawHeader.kid);
  if (
    options.expectedKid !== undefined &&
    !constantTimeEqualString(kid, options.expectedKid)
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.KID_MISMATCH,
      "JWS header 'kid' does not match expected kid",
    );
  }

  // 5. Optional x5c shape validation (never trusted for self-verification)
  if (Object.hasOwn(rawHeader, "x5c")) {
    const x5c = validateX5c(rawHeader.x5c, options.maxX5cLength);
    return {
      alg: "ES256",
      typ: typ as JwsType,
      kid,
      x5c,
    };
  }

  return {
    alg: "ES256",
    typ: typ as JwsType,
    kid,
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Signs a plain JSON object as a compact JWS ES256 string with strict header
 * domain separation (`typ` in `JWS_TYPES`).
 *
 * Note: WebCrypto cannot derive the public JWK thumbprint from a non-extractable
 * private key, so callers must pass the key's genuine RFC 7638 `kid`.
 */
export async function signJws<T extends object>(
  payload: T,
  privateKey: CryptoKey,
  options: SignJwsOptions,
): Promise<string> {
  if (!ALLOWED_JWS_TYPES.has(options.typ)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_TYP,
      "Unknown JWS typ passed to signJws",
    );
  }
  const maxLength = resolvePositiveLimit(
    options.maxLength,
    DEFAULT_MAX_JWS_LENGTH,
    "maxLength",
  );
  const maxX5cLength = resolvePositiveLimit(
    options.maxX5cLength,
    DEFAULT_MAX_X5C_LENGTH,
    "maxX5cLength",
  );
  const kid = validateKid(options.kid);
  const x5c =
    options.x5c !== undefined
      ? validateX5c(options.x5c, maxX5cLength)
      : undefined;

  const snapshot = snapshotPlainJsonObject(payload);
  let serializedPayload: string;
  try {
    serializedPayload = JSON.stringify(snapshot);
  } catch (cause) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT,
      "Failed to serialize JWS payload as JSON",
      { cause },
    );
  }
  if (serializedPayload.length > maxLength) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT,
      `Serialized JWS payload exceeds maximum length of ${maxLength}`,
    );
  }

  const header: JwsProtectedHeader =
    x5c !== undefined
      ? { alg: "ES256", typ: options.typ, kid, x5c }
      : { alg: "ES256", typ: options.typ, kid };

  const headerB64 = bytesToBase64Url(utf8Encode(JSON.stringify(header)));
  const payloadB64 = bytesToBase64Url(utf8Encode(serializedPayload));
  const signingInput = `${headerB64}.${payloadB64}`;
  if (signingInput.length + ES256_SIG_SEGMENT_CHARS > maxLength) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT,
      `Compact JWS exceeds maximum length of ${maxLength}`,
    );
  }

  const signature = await ecdsaSign(privateKey, utf8Encode(signingInput));
  return `${signingInput}.${bytesToBase64Url(signature)}`;
}

/**
 * Parses and validates ONLY the protected header of a compact JWS so callers
 * can look up which trusted key or certificate to verify with.
 *
 * WARNING: The returned header is UNTRUSTED until `verifyJws` succeeds.
 * Does NOT verify the signature and does NOT decode or parse the payload.
 */
export function peekJwsHeader(
  compact: string,
  options?: PeekJwsHeaderOptions,
): JwsProtectedHeader {
  const maxLength = resolvePositiveLimit(
    options?.maxLength,
    DEFAULT_MAX_JWS_LENGTH,
    "maxLength",
  );
  const maxX5cLength = resolvePositiveLimit(
    options?.maxX5cLength,
    DEFAULT_MAX_X5C_LENGTH,
    "maxX5cLength",
  );
  const { headerB64 } = splitCompactJws(compact, maxLength);
  const rawHeader = parseJsonObjectStrict(utf8Decode(base64UrlToBytes(headerB64)));
  return validateProtectedHeader(rawHeader, { maxX5cLength });
}

/**
 * Verifies a compact JWS ES256 string fail-closed in strict verify-before-parse order:
 * 1. Length cap, whitespace/BOM check, and 3 non-empty segments.
 * 2. Strict base64url decode of signature and exact 64-byte IEEE P1363 length check.
 * 3. Strict decode, JSON parse, and allowlist validation of protected header (`alg`, `typ`, `kid`, optional `x5c`).
 * 4. ECDSA P-256 verification over raw UTF-8 bytes of `${headerB64}.${payloadB64}` using caller-supplied `publicKey`.
 * 5. RFC 7638 thumbprint check binding `header.kid` to `publicKey` (enabled by default).
 * 6. Only after verification succeeds: decode, strictly parse, and optionally validate payload.
 */
export async function verifyJws<T = Record<string, unknown>>(
  compact: string,
  publicKey: CryptoKey,
  options: VerifyJwsOptions<T>,
): Promise<VerifiedJws<T>> {
  if (!ALLOWED_JWS_TYPES.has(options.expectedTyp)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_JWS_TYP,
      "Unknown expectedTyp passed to verifyJws",
    );
  }
  const maxLength = resolvePositiveLimit(
    options.maxLength,
    DEFAULT_MAX_JWS_LENGTH,
    "maxLength",
  );
  const maxX5cLength = resolvePositiveLimit(
    options.maxX5cLength,
    DEFAULT_MAX_X5C_LENGTH,
    "maxX5cLength",
  );
  const verifyKidMatchesKey = options.verifyKidMatchesKey ?? true;

  // 1. Framing check
  const { headerB64, payloadB64, sigB64 } = splitCompactJws(compact, maxLength);

  // 2. Signature segment decode + exact 64-byte P1363 check
  const sigBytes = base64UrlToBytes(sigB64);
  if (sigBytes.byteLength !== ECDSA_P1363_SIGNATURE_BYTES) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_SIGNATURE,
      `Invalid ES256 signature length: expected ${ECDSA_P1363_SIGNATURE_BYTES} bytes`,
    );
  }

  // 3. Header decode + strict allowlist validation (do NOT touch payloadB64 yet)
  const rawHeader = parseJsonObjectStrict(utf8Decode(base64UrlToBytes(headerB64)));
  const header = validateProtectedHeader(rawHeader, {
    expectedTyp: options.expectedTyp,
    expectedKid: options.expectedKid,
    maxX5cLength,
  });

  // 4. Verify signature over exact raw signing input bytes
  const signingInput = utf8Encode(`${headerB64}.${payloadB64}`);
  const valid = await ecdsaVerify(publicKey, sigBytes, signingInput);
  if (!valid) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_SIGNATURE,
      "JWS signature verification failed",
    );
  }

  // 5. Bind header.kid to caller's verified publicKey (RFC 7638 thumbprint) by default
  if (verifyKidMatchesKey) {
    const actualKid = await computeJwkThumbprint(publicKey);
    if (!constantTimeEqualString(header.kid, actualKid)) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.KID_MISMATCH,
        "JWS header 'kid' does not match public key thumbprint",
      );
    }
  }

  // 6. Decode and strictly parse payload ONLY after signature verification succeeds
  const rawPayload = parseJsonObjectStrict(
    utf8Decode(base64UrlToBytes(payloadB64)),
  );
  const payload =
    options.validatePayload !== undefined
      ? options.validatePayload(rawPayload)
      : (rawPayload as T);

  return { header, payload };
}
