/**
 * Native WebCrypto primitives and strict pure-JS binary/encoding codecs for `@deputy/core`.
 *
 * Portability: zero `node:*` imports and zero `@peculiar/x509` imports.
 * Uses `globalThis.crypto` exclusively so the library runs identically on Node 24+/26
 * and in browsers (e.g., Manifest V3 extensions).
 */

import {
  AES_GCM_IV_BYTES,
  AES_GCM_KEY_BITS,
  AES_GCM_TAG_BITS,
  DEPUTY_ERROR_CODES,
  DeputyError,
  ECDH_SHARED_SECRET_BYTES,
  ECDSA_P1363_SIGNATURE_BYTES,
  EC_COORDINATE_BYTES,
  EC_UNCOMPRESSED_POINT_BYTES,
  HKDF_INFO,
  HKDF_MAX_BYTES,
  HKDF_SALT_BYTES,
  MAX_PBKDF2_ITERATIONS,
  MIN_NONCE_BYTES,
  MIN_SALT_BYTES,
  NONCE_BYTES,
  PBKDF2_ITERATIONS,
} from "./types.ts";
import type {
  Bytes,
  ComputeSessionSaltParams,
  DerivePasswordKeyOptions,
  DeriveSessionKeysParams,
  DirectionalSessionKeys,
  EcPublicJwk,
  EncryptedPayload,
  EncryptedPayloadInput,
  EncryptionKeyPair,
  KeyGenOptions,
  KeyImportOptions,
  SigningKeyPair,
  SymmetricCipherUsage,
} from "./types.ts";

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

const MAX_GET_RANDOM_VALUES_BYTES = 65_536;
const AES_GCM_TAG_BYTES = AES_GCM_TAG_BITS / 8;

const BASE64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HEX_ALPHABET = "0123456789abcdef";

const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const HEX_RE = /^[0-9a-fA-F]*$/;

function buildDecodeTable(alphabet: string): Uint8Array {
  const table = new Uint8Array(128);
  table.fill(255);
  for (let i = 0; i < alphabet.length; i++) {
    table[alphabet.charCodeAt(i)] = i;
  }
  return table;
}

const BASE64URL_DECODE = buildDecodeTable(BASE64URL_ALPHABET);
const BASE64_DECODE = buildDecodeTable(BASE64_ALPHABET);

// ---------------------------------------------------------------------------
// Internal guards & helpers
// ---------------------------------------------------------------------------

function getCrypto(): Crypto {
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== "function" || !c.subtle) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.CRYPTO_UNAVAILABLE,
      "WebCrypto API (globalThis.crypto.subtle) is unavailable",
    );
  }
  return c;
}

function getSubtle(): SubtleCrypto {
  return getCrypto().subtle;
}

/**
 * Produces an exact-bounds `ArrayBuffer` (never `SharedArrayBuffer`) from any
 * `Uint8Array` view, avoiding `byteOffset`/`byteLength` over-reads and ensuring
 * compatibility with TS 5.9 DOM `BufferSource`.
 */
function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes.buffer;
  }
  return bytes.slice().buffer;
}

function copyBytes(bytes: Uint8Array): Bytes {
  const out = new Uint8Array(bytes.byteLength);
  out.set(bytes);
  return out;
}

function isCryptoKey(value: unknown): value is CryptoKey {
  return typeof CryptoKey !== "undefined" && value instanceof CryptoKey;
}

function assertEcKey(
  key: CryptoKey,
  expectedAlgorithm: "ECDSA" | "ECDH",
  expectedType: "public" | "private",
  requiredUsage?: KeyUsage,
): void {
  if (key.type !== expectedType) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected ${expectedType} ${expectedAlgorithm} key, got ${key.type}`,
    );
  }
  if (key.algorithm.name !== expectedAlgorithm) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected ${expectedAlgorithm} key, got ${key.algorithm.name}`,
    );
  }
  const namedCurve = (key.algorithm as EcKeyAlgorithm).namedCurve;
  if (namedCurve !== "P-256") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected P-256 curve, got ${namedCurve}`,
    );
  }
  if (requiredUsage !== undefined && !key.usages.includes(requiredUsage)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Key lacks required usage: ${requiredUsage}`,
    );
  }
}

function assertAesGcm256Key(
  key: CryptoKey,
  requiredUsage: SymmetricCipherUsage,
): void {
  if (key.type !== "secret") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected secret AES-GCM key, got ${key.type}`,
    );
  }
  if (key.algorithm.name !== "AES-GCM") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected AES-GCM key, got ${key.algorithm.name}`,
    );
  }
  const length = (key.algorithm as AesKeyAlgorithm).length;
  if (length !== AES_GCM_KEY_BITS) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected ${AES_GCM_KEY_BITS}-bit AES-GCM key, got ${length}-bit`,
    );
  }
  if (!key.usages.includes(requiredUsage)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `AES-GCM key lacks required usage: ${requiredUsage}`,
    );
  }
}

function assertValidEcPublicJwk(input: unknown): EcPublicJwk {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Expected EC public JWK object",
    );
  }
  const obj = input as Record<string, unknown>;
  if ("d" in obj) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Private JWK parameter 'd' is not permitted in a public key",
    );
  }
  if (obj.kty !== "EC" || obj.crv !== "P-256") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Expected JWK with kty='EC' and crv='P-256'",
    );
  }
  const x = obj.x;
  const y = obj.y;
  if (typeof x !== "string" || typeof y !== "string") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "JWK coordinates 'x' and 'y' must be strings",
    );
  }
  const xBytes = base64UrlToBytes(x);
  const yBytes = base64UrlToBytes(y);
  if (
    xBytes.byteLength !== EC_COORDINATE_BYTES ||
    yBytes.byteLength !== EC_COORDINATE_BYTES
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `JWK coordinates must decode to exactly ${EC_COORDINATE_BYTES} bytes each`,
    );
  }
  return { kty: "EC", crv: "P-256", x, y };
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i++) {
    acc |= bytes[i] ?? 0;
  }
  return acc === 0;
}

function encodeLengthPrefixed(...parts: readonly Uint8Array[]): Bytes {
  let total = 0;
  for (const part of parts) {
    total += 4 + part.byteLength;
  }
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  let offset = 0;
  for (const part of parts) {
    view.setUint32(offset, part.byteLength, false);
    offset += 4;
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function decodeBase64Core(
  input: string,
  table: Uint8Array,
  label: string,
): Bytes {
  const len = input.length;
  if (len === 0) {
    return new Uint8Array(0);
  }
  const rem = len % 4;
  if (rem === 1) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ENCODING,
      `Invalid ${label} length`,
    );
  }

  const outLen = Math.floor((len * 3) / 4);
  const out = new Uint8Array(outLen);
  let inIdx = 0;
  let outIdx = 0;

  while (inIdx + 4 <= len) {
    const c0 = table[input.charCodeAt(inIdx)] ?? 255;
    const c1 = table[input.charCodeAt(inIdx + 1)] ?? 255;
    const c2 = table[input.charCodeAt(inIdx + 2)] ?? 255;
    const c3 = table[input.charCodeAt(inIdx + 3)] ?? 255;
    if ((c0 | c1 | c2 | c3) === 255) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ENCODING,
        `Invalid ${label} character`,
      );
    }
    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outIdx] = (triple >> 16) & 0xff;
    out[outIdx + 1] = (triple >> 8) & 0xff;
    out[outIdx + 2] = triple & 0xff;
    inIdx += 4;
    outIdx += 3;
  }

  if (rem === 2) {
    const c0 = table[input.charCodeAt(inIdx)] ?? 255;
    const c1 = table[input.charCodeAt(inIdx + 1)] ?? 255;
    if ((c0 | c1) === 255) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ENCODING,
        `Invalid ${label} character`,
      );
    }
    // RFC 4648 §3.5: unused lower 4 bits must be zero
    if ((c1 & 0x0f) !== 0) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ENCODING,
        `Non-canonical ${label}: non-zero trailing padding bits`,
      );
    }
    out[outIdx] = ((c0 << 2) | (c1 >> 4)) & 0xff;
  } else if (rem === 3) {
    const c0 = table[input.charCodeAt(inIdx)] ?? 255;
    const c1 = table[input.charCodeAt(inIdx + 1)] ?? 255;
    const c2 = table[input.charCodeAt(inIdx + 2)] ?? 255;
    if ((c0 | c1 | c2) === 255) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ENCODING,
        `Invalid ${label} character`,
      );
    }
    // RFC 4648 §3.5: unused lower 2 bits must be zero
    if ((c2 & 0x03) !== 0) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ENCODING,
        `Non-canonical ${label}: non-zero trailing padding bits`,
      );
    }
    const triple = (c0 << 12) | (c1 << 6) | c2;
    out[outIdx] = (triple >> 10) & 0xff;
    out[outIdx + 1] = (triple >> 2) & 0xff;
  }

  return out;
}

function encodeBase64Core(
  bytes: Uint8Array,
  alphabet: string,
  pad: boolean,
): string {
  const len = bytes.byteLength;
  if (len === 0) {
    return "";
  }
  const parts: string[] = [];
  let i = 0;

  // Flush chunks to bound intermediate string allocations for large payloads
  const CHUNK_TRIPLE_BYTES = 24_576; // multiple of 3
  while (i < len) {
    const end = Math.min(i + CHUNK_TRIPLE_BYTES, len);
    let chunk = "";
    while (i + 3 <= end) {
      const b0 = bytes[i] ?? 0;
      const b1 = bytes[i + 1] ?? 0;
      const b2 = bytes[i + 2] ?? 0;
      const triple = (b0 << 16) | (b1 << 8) | b2;
      chunk +=
        alphabet[(triple >> 18) & 0x3f]! +
        alphabet[(triple >> 12) & 0x3f]! +
        alphabet[(triple >> 6) & 0x3f]! +
        alphabet[triple & 0x3f]!;
      i += 3;
    }
    if (i < end && end === len) {
      const rem = len - i;
      const b0 = bytes[i] ?? 0;
      if (rem === 1) {
        chunk += alphabet[(b0 >> 2) & 0x3f]! + alphabet[(b0 << 4) & 0x3f]!;
        if (pad) {
          chunk += "==";
        }
      } else {
        const b1 = bytes[i + 1] ?? 0;
        chunk +=
          alphabet[(b0 >> 2) & 0x3f]! +
          alphabet[((b0 << 4) | (b1 >> 4)) & 0x3f]! +
          alphabet[(b1 << 2) & 0x3f]!;
        if (pad) {
          chunk += "=";
        }
      }
      i = len;
    }
    parts.push(chunk);
  }

  return parts.join("");
}

// ---------------------------------------------------------------------------
// Binary, encoding & randomness utilities
// ---------------------------------------------------------------------------

export function utf8Encode(input: string): Bytes {
  return TEXT_ENCODER.encode(input) as Bytes;
}

/**
 * Decodes UTF-8 strictly (`fatal: true`); invalid byte sequences throw `DeputyError`.
 */
export function utf8Decode(bytes: Uint8Array): string {
  try {
    return TEXT_DECODER.decode(bytes);
  } catch (cause) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ENCODING,
      "Invalid UTF-8 byte sequence",
      { cause },
    );
  }
}

export function concatBytes(...parts: readonly Uint8Array[]): Bytes {
  let total = 0;
  for (const part of parts) {
    total += part.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/**
 * Best-effort erasure of a mutable byte view.
 * Note: JavaScript engines and GC may still retain copies of immutable strings
 * or transient runtime buffers.
 */
export function zeroize(bytes: Uint8Array): void {
  bytes.fill(0);
}

/** RFC 4648 §5 unpadded base64url encoder. */
export function bytesToBase64Url(bytes: Uint8Array): string {
  return encodeBase64Core(bytes, BASE64URL_ALPHABET, false);
}

/**
 * Strict canonical RFC 4648 §5 base64url decoder.
 * Rejects `+`, `/`, `=`, whitespace, `len % 4 === 1`, and non-zero trailing bits.
 */
export function base64UrlToBytes(input: string): Bytes {
  if (!BASE64URL_RE.test(input)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ENCODING,
      "Invalid base64url character",
    );
  }
  return decodeBase64Core(input, BASE64URL_DECODE, "base64url");
}

/** RFC 4648 §4 padded standard base64 encoder (for PEM and JWS `x5c`). */
export function bytesToBase64(bytes: Uint8Array): string {
  return encodeBase64Core(bytes, BASE64_ALPHABET, true);
}

/**
 * Strict canonical RFC 4648 §4 padded standard base64 decoder.
 * Rejects whitespace, missing/invalid padding, and non-zero trailing bits.
 */
export function base64ToBytes(input: string): Bytes {
  if (input.length === 0) {
    return new Uint8Array(0);
  }
  if (input.length % 4 !== 0 || !BASE64_RE.test(input)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ENCODING,
      "Invalid base64 format",
    );
  }
  let end = input.length;
  if (input.endsWith("==")) {
    end -= 2;
  } else if (input.endsWith("=")) {
    end -= 1;
  }
  return decodeBase64Core(input.slice(0, end), BASE64_DECODE, "base64");
}

/** Lowercase hexadecimal encoder (2 chars per byte). */
export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    const b = bytes[i] ?? 0;
    out += HEX_ALPHABET[b >> 4]! + HEX_ALPHABET[b & 0x0f]!;
  }
  return out;
}

/** Strict even-length hexadecimal decoder (rejects `0x`, whitespace, odd length). */
export function hexToBytes(input: string): Bytes {
  if (input.length % 2 !== 0 || !HEX_RE.test(input)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ENCODING,
      "Invalid hex string",
    );
  }
  const out = new Uint8Array(input.length / 2);
  for (let i = 0; i < out.byteLength; i++) {
    out[i] = Number.parseInt(input.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Generates cryptographically strong random bytes, chunking across the
 * WebCrypto 65,536-byte `getRandomValues` quota limit.
 */
export function randomBytes(length: number): Bytes {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Random byte length must be a non-negative safe integer",
    );
  }
  const c = getCrypto();
  const out = new Uint8Array(length);
  for (let offset = 0; offset < length; offset += MAX_GET_RANDOM_VALUES_BYTES) {
    const chunkEnd = Math.min(offset + MAX_GET_RANDOM_VALUES_BYTES, length);
    c.getRandomValues(out.subarray(offset, chunkEnd));
  }
  return out;
}

/**
 * Generates a base64url-encoded CSPRNG nonce (default 32 bytes / 256 bits).
 * Enforces a minimum of 16 bytes (128 bits) of entropy.
 */
export function randomNonce(byteLength: number = NONCE_BYTES): string {
  if (!Number.isSafeInteger(byteLength) || byteLength < MIN_NONCE_BYTES) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `Nonce length must be an integer >= ${MIN_NONCE_BYTES} bytes`,
    );
  }
  return bytesToBase64Url(randomBytes(byteLength));
}

/**
 * Constant-time byte-slice comparison (XOR accumulation without early exit).
 * Note: like `node:crypto.timingSafeEqual`, length mismatch itself is not hidden.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export function constantTimeEqualString(a: string, b: string): boolean {
  return constantTimeEqual(utf8Encode(a), utf8Encode(b));
}

// ---------------------------------------------------------------------------
// Hashing (SHA-256)
// ---------------------------------------------------------------------------

export async function sha256(data: Uint8Array): Promise<Bytes> {
  const digest = await getSubtle().digest("SHA-256", toArrayBuffer(data));
  return new Uint8Array(digest);
}

export async function sha256Base64Url(data: Uint8Array): Promise<string> {
  return bytesToBase64Url(await sha256(data));
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  return bytesToHex(await sha256(data));
}

// ---------------------------------------------------------------------------
// ECDSA P-256 & RFC 7638 JWK Thumbprints
// ---------------------------------------------------------------------------

/**
 * Generates an ECDSA P-256 signing keypair.
 * Private key `extractable` defaults to `false` (fail-closed); callers that
 * persist to an encrypted keystore must explicitly pass `{ extractable: true }`.
 */
export async function generateSigningKeyPair(
  options?: KeyGenOptions,
): Promise<SigningKeyPair> {
  const pair = await getSubtle().generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    options?.extractable ?? false,
    ["sign", "verify"],
  );
  return { publicKey: pair.publicKey, privateKey: pair.privateKey };
}

/**
 * Exports an ECDSA or ECDH P-256 public key as a minimal 4-field RFC 7517 JWK.
 */
export async function exportPublicKeyJwk(key: CryptoKey): Promise<EcPublicJwk> {
  if (key.type !== "public") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected public EC key, got ${key.type}`,
    );
  }
  if (key.algorithm.name !== "ECDSA" && key.algorithm.name !== "ECDH") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected ECDSA or ECDH key, got ${key.algorithm.name}`,
    );
  }
  const namedCurve = (key.algorithm as EcKeyAlgorithm).namedCurve;
  if (namedCurve !== "P-256") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected P-256 curve, got ${namedCurve}`,
    );
  }
  const exported = await getSubtle().exportKey("jwk", key);
  const { kty, crv, x, y } = exported;
  return assertValidEcPublicJwk({ kty, crv, x, y });
}

export async function exportPublicKeySpki(key: CryptoKey): Promise<Bytes> {
  if (key.type !== "public") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected public EC key, got ${key.type}`,
    );
  }
  if (key.algorithm.name !== "ECDSA" && key.algorithm.name !== "ECDH") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected ECDSA or ECDH key, got ${key.algorithm.name}`,
    );
  }
  const namedCurve = (key.algorithm as EcKeyAlgorithm).namedCurve;
  if (namedCurve !== "P-256") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected P-256 curve, got ${namedCurve}`,
    );
  }
  const spki = await getSubtle().exportKey("spki", key);
  return new Uint8Array(spki);
}

export async function exportPrivateKeyPkcs8(key: CryptoKey): Promise<Bytes> {
  if (key.type !== "private") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected private EC key, got ${key.type}`,
    );
  }
  if (key.algorithm.name !== "ECDSA" && key.algorithm.name !== "ECDH") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected ECDSA or ECDH key, got ${key.algorithm.name}`,
    );
  }
  const namedCurve = (key.algorithm as EcKeyAlgorithm).namedCurve;
  if (namedCurve !== "P-256") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected P-256 curve, got ${namedCurve}`,
    );
  }
  if (!key.extractable) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.KEY_NOT_EXTRACTABLE,
      "Cannot export non-extractable private key",
    );
  }
  const pkcs8 = await getSubtle().exportKey("pkcs8", key);
  return new Uint8Array(pkcs8);
}

/**
 * Computes the RFC 7638 §3.2 SHA-256 JWK Thumbprint (base64url, 43 chars)
 * for a P-256 public key.
 *
 * For raw `EcPublicJwk` inputs, coordinate length and canonical encoding are
 * strictly validated and `d` is rejected. Curve-point membership is enforced
 * when importing via `importSigningPublicKeyJwk` / `importAgreementPublicKeyJwk`.
 */
export async function computeJwkThumbprint(
  input: CryptoKey | EcPublicJwk,
): Promise<string> {
  const jwk = isCryptoKey(input)
    ? await exportPublicKeyJwk(input)
    : assertValidEcPublicJwk(input);
  // RFC 7638 §3.2 lexicographic member order: crv, kty, x, y (validated base64url ASCII)
  const canonical = `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}","y":"${jwk.y}"}`;
  return sha256Base64Url(utf8Encode(canonical));
}

export async function importSigningPublicKeyJwk(
  jwk: EcPublicJwk,
): Promise<CryptoKey> {
  const clean = assertValidEcPublicJwk(jwk);
  try {
    return await getSubtle().importKey(
      "jwk",
      clean,
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["verify"],
    );
  } catch (cause) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Invalid ECDSA P-256 public JWK",
      { cause },
    );
  }
}

export async function importSigningPublicKeySpki(
  spki: Uint8Array,
): Promise<CryptoKey> {
  try {
    const key = await getSubtle().importKey(
      "spki",
      toArrayBuffer(spki),
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["verify"],
    );
    assertEcKey(key, "ECDSA", "public", "verify");
    return key;
  } catch (cause) {
    if (cause instanceof DeputyError) {
      throw cause;
    }
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Invalid ECDSA P-256 SPKI public key",
      { cause },
    );
  }
}

export async function importSigningPrivateKeyPkcs8(
  pkcs8: Uint8Array,
  options?: KeyImportOptions,
): Promise<CryptoKey> {
  try {
    const key = await getSubtle().importKey(
      "pkcs8",
      toArrayBuffer(pkcs8),
      { name: "ECDSA", namedCurve: "P-256" },
      options?.extractable ?? false,
      ["sign"],
    );
    assertEcKey(key, "ECDSA", "private", "sign");
    return key;
  } catch (cause) {
    if (cause instanceof DeputyError) {
      throw cause;
    }
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Invalid ECDSA P-256 PKCS#8 private key",
      { cause },
    );
  }
}

/**
 * Signs bytes with ECDSA P-256 / SHA-256, returning a 64-byte IEEE P1363 signature (`r || s`).
 */
export async function ecdsaSign(
  privateKey: CryptoKey,
  data: Uint8Array,
): Promise<Bytes> {
  assertEcKey(privateKey, "ECDSA", "private", "sign");
  const signature = await getSubtle().sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    toArrayBuffer(data),
  );
  if (signature.byteLength !== ECDSA_P1363_SIGNATURE_BYTES) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_SIGNATURE,
      `Unexpected ECDSA signature length: ${signature.byteLength}`,
    );
  }
  return new Uint8Array(signature);
}

/**
 * Verifies a 64-byte IEEE P1363 ECDSA P-256 / SHA-256 signature.
 * Fails closed (`return false`) for any signature length other than 64 bytes
 * (rejecting DER-encoded, truncated, or padded signatures).
 *
 * Low-S normalization is intentionally omitted: Deputy never uses signature
 * bytes as unique identifiers (it uses `jti`, `nonce`, and exact JWS strings).
 */
export async function ecdsaVerify(
  publicKey: CryptoKey,
  signature: Uint8Array,
  data: Uint8Array,
): Promise<boolean> {
  assertEcKey(publicKey, "ECDSA", "public", "verify");
  if (signature.byteLength !== ECDSA_P1363_SIGNATURE_BYTES) {
    return false;
  }
  return getSubtle().verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    toArrayBuffer(signature),
    toArrayBuffer(data),
  );
}

// ---------------------------------------------------------------------------
// ECDH P-256 & HKDF-SHA256
// ---------------------------------------------------------------------------

/**
 * Generates an ECDH P-256 key-agreement keypair with private usage `["deriveBits"]`.
 * Private key `extractable` defaults to `false` (protects Station's RAM-only `S_eph_priv`).
 */
export async function generateAgreementKeyPair(
  options?: KeyGenOptions,
): Promise<EncryptionKeyPair> {
  const pair = await getSubtle().generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    options?.extractable ?? false,
    ["deriveBits"],
  );
  return { publicKey: pair.publicKey, privateKey: pair.privateKey };
}

export async function importAgreementPublicKeyJwk(
  jwk: EcPublicJwk,
): Promise<CryptoKey> {
  const clean = assertValidEcPublicJwk(jwk);
  try {
    return await getSubtle().importKey(
      "jwk",
      clean,
      { name: "ECDH", namedCurve: "P-256" },
      true,
      [],
    );
  } catch (cause) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Invalid ECDH P-256 public JWK",
      { cause },
    );
  }
}

export async function importAgreementPublicKeySpki(
  spki: Uint8Array,
): Promise<CryptoKey> {
  try {
    const key = await getSubtle().importKey(
      "spki",
      toArrayBuffer(spki),
      { name: "ECDH", namedCurve: "P-256" },
      true,
      [],
    );
    assertEcKey(key, "ECDH", "public");
    return key;
  } catch (cause) {
    if (cause instanceof DeputyError) {
      throw cause;
    }
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Invalid ECDH P-256 SPKI public key",
      { cause },
    );
  }
}

export async function importAgreementPrivateKeyPkcs8(
  pkcs8: Uint8Array,
  options?: KeyImportOptions,
): Promise<CryptoKey> {
  try {
    const key = await getSubtle().importKey(
      "pkcs8",
      toArrayBuffer(pkcs8),
      { name: "ECDH", namedCurve: "P-256" },
      options?.extractable ?? false,
      ["deriveBits"],
    );
    assertEcKey(key, "ECDH", "private", "deriveBits");
    return key;
  } catch (cause) {
    if (cause instanceof DeputyError) {
      throw cause;
    }
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Invalid ECDH P-256 PKCS#8 private key",
      { cause },
    );
  }
}

/**
 * Unexported raw ECDH derivation: forces all callers to run output through HKDF
 * and zeroize the buffer immediately afterward.
 */
async function deriveSharedSecretBits(
  privateKey: CryptoKey,
  peerPublicKey: CryptoKey,
): Promise<Bytes> {
  assertEcKey(privateKey, "ECDH", "private", "deriveBits");
  assertEcKey(peerPublicKey, "ECDH", "public");
  try {
    const bits = await getSubtle().deriveBits(
      { name: "ECDH", public: peerPublicKey },
      privateKey,
      ECDH_SHARED_SECRET_BYTES * 8,
    );
    const out = new Uint8Array(bits);
    if (out.byteLength !== ECDH_SHARED_SECRET_BYTES || isAllZero(out)) {
      zeroize(out);
      throw new DeputyError(
        DEPUTY_ERROR_CODES.DERIVE_FAILED,
        "ECDH produced an invalid shared secret",
      );
    }
    return out;
  } catch (cause) {
    if (cause instanceof DeputyError) {
      throw cause;
    }
    throw new DeputyError(
      DEPUTY_ERROR_CODES.DERIVE_FAILED,
      "ECDH key agreement failed",
      { cause },
    );
  }
}

/**
 * RFC 5869 HKDF-SHA256 `deriveBits` wrapper (exposed for standard KAT testing).
 */
export async function hkdfDeriveBits(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  bitLength: number,
): Promise<Bytes> {
  if (ikm.byteLength === 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "HKDF input keying material must be non-empty",
    );
  }
  if (
    !Number.isSafeInteger(bitLength) ||
    bitLength <= 0 ||
    bitLength % 8 !== 0 ||
    bitLength / 8 > HKDF_MAX_BYTES
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `HKDF bitLength must be a positive multiple of 8 up to ${HKDF_MAX_BYTES * 8}`,
    );
  }
  const subtle = getSubtle();
  const baseKey = await subtle.importKey(
    "raw",
    toArrayBuffer(ikm),
    "HKDF",
    false,
    ["deriveBits"],
  );
  const derived = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(info),
    },
    baseKey,
    bitLength,
  );
  return new Uint8Array(derived);
}

/**
 * Derives a non-extractable 256-bit AES-GCM key via HKDF-SHA256.
 */
export async function hkdfDeriveAesKey(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  usages: readonly SymmetricCipherUsage[],
): Promise<CryptoKey> {
  if (ikm.byteLength === 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "HKDF input keying material must be non-empty",
    );
  }
  if (usages.length === 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Derived AES-GCM key must specify at least one usage",
    );
  }
  const subtle = getSubtle();
  const baseKey = await subtle.importKey(
    "raw",
    toArrayBuffer(ikm),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(info),
    },
    baseKey,
    { name: "AES-GCM", length: AES_GCM_KEY_BITS },
    false,
    [...usages],
  );
}

/**
 * Derives the non-extractable AES-256-GCM sealing key (`DEPUTY:v1:SEAL`) from
 * ECDH P-256 + HKDF-SHA256 with a single least-privilege usage.
 */
export async function deriveSealKey(
  ownPrivateKey: CryptoKey,
  peerPublicKey: CryptoKey,
  salt: Uint8Array,
  usage: SymmetricCipherUsage,
): Promise<CryptoKey> {
  if (salt.byteLength !== HKDF_SALT_BYTES) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `Seal HKDF salt must be exactly ${HKDF_SALT_BYTES} bytes`,
    );
  }
  if (usage !== "encrypt" && usage !== "decrypt") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `Invalid key usage: ${String(usage)}`,
    );
  }
  const sharedSecret = await deriveSharedSecretBits(
    ownPrivateKey,
    peerPublicKey,
  );
  try {
    return await hkdfDeriveAesKey(
      sharedSecret,
      salt,
      utf8Encode(HKDF_INFO.SEAL),
      [usage],
    );
  } finally {
    zeroize(sharedSecret);
  }
}

/**
 * Computes the deterministic 32-byte session HKDF salt binding the challenge nonce
 * and both ephemeral public keys in fixed role order (Station first, Deputy second).
 */
export async function computeSessionSalt(
  params: ComputeSessionSaltParams,
): Promise<Bytes> {
  if (params.nonce.length === 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Session nonce must be non-empty",
    );
  }
  assertEcKey(params.stationEphemeralPub, "ECDH", "public");
  assertEcKey(params.deputyEphemeralPub, "ECDH", "public");

  const subtle = getSubtle();
  const [stationRawBuf, deputyRawBuf] = await Promise.all([
    subtle.exportKey("raw", params.stationEphemeralPub),
    subtle.exportKey("raw", params.deputyEphemeralPub),
  ]);
  const stationRaw = new Uint8Array(stationRawBuf);
  const deputyRaw = new Uint8Array(deputyRawBuf);
  if (
    stationRaw.byteLength !== EC_UNCOMPRESSED_POINT_BYTES ||
    deputyRaw.byteLength !== EC_UNCOMPRESSED_POINT_BYTES
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Expected 65-byte uncompressed P-256 public keys",
    );
  }
  const framed = encodeLengthPrefixed(
    utf8Encode(params.nonce),
    stationRaw,
    deputyRaw,
  );
  return sha256(framed);
}

/**
 * Derives directional non-extractable AES-256-GCM session keys (`DEPUTY:v1:REQ`, `DEPUTY:v1:RES`).
 * Enforces direction inside WebCrypto itself:
 * - `deputy`: `reqKey` is `["encrypt"]`, `resKey` is `["decrypt"]`
 * - `station`: `reqKey` is `["decrypt"]`, `resKey` is `["encrypt"]`
 */
export async function deriveSessionKeys(
  params: DeriveSessionKeysParams,
): Promise<DirectionalSessionKeys> {
  if (params.salt.byteLength !== HKDF_SALT_BYTES) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `Session HKDF salt must be exactly ${HKDF_SALT_BYTES} bytes`,
    );
  }
  if (params.role !== "deputy" && params.role !== "station") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `Invalid session role: ${String(params.role)}`,
    );
  }

  const reqUsage: readonly SymmetricCipherUsage[] =
    params.role === "deputy" ? ["encrypt"] : ["decrypt"];
  const resUsage: readonly SymmetricCipherUsage[] =
    params.role === "deputy" ? ["decrypt"] : ["encrypt"];

  const sharedSecret = await deriveSharedSecretBits(
    params.ownPrivateKey,
    params.peerPublicKey,
  );
  try {
    const [reqKey, resKey] = await Promise.all([
      hkdfDeriveAesKey(
        sharedSecret,
        params.salt,
        utf8Encode(HKDF_INFO.REQ),
        reqUsage,
      ),
      hkdfDeriveAesKey(
        sharedSecret,
        params.salt,
        utf8Encode(HKDF_INFO.RES),
        resUsage,
      ),
    ]);
    return { reqKey, resKey };
  } finally {
    zeroize(sharedSecret);
  }
}

// ---------------------------------------------------------------------------
// PBKDF2-HMAC-SHA256 (keystore password KDF)
// ---------------------------------------------------------------------------

/**
 * Derives a non-extractable 256-bit AES-GCM key from a password via PBKDF2-HMAC-SHA256.
 * Encodes string passwords as raw UTF-8 (no silent NFC normalization) so string
 * and `Uint8Array` inputs behave identically.
 *
 * Enforces `PBKDF2_ITERATIONS <= iterations <= MAX_PBKDF2_ITERATIONS` to defend
 * against both parameter downgrade and CPU DoS via tampered `.key.json` files.
 */
export async function derivePasswordKey(
  password: string | Uint8Array,
  salt: Uint8Array,
  options?: DerivePasswordKeyOptions,
): Promise<CryptoKey> {
  const passwordBytes =
    typeof password === "string" ? utf8Encode(password) : copyBytes(password);

  try {
    if (passwordBytes.byteLength === 0) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
        "Password must be non-empty",
      );
    }
    if (salt.byteLength < MIN_SALT_BYTES) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
        `PBKDF2 salt must be at least ${MIN_SALT_BYTES} bytes`,
      );
    }
    const iterations = options?.iterations ?? PBKDF2_ITERATIONS;
    if (
      !Number.isSafeInteger(iterations) ||
      iterations < PBKDF2_ITERATIONS ||
      iterations > MAX_PBKDF2_ITERATIONS
    ) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
        `PBKDF2 iterations must be an integer between ${PBKDF2_ITERATIONS} and ${MAX_PBKDF2_ITERATIONS}`,
      );
    }
    const usages = options?.usages ?? (["encrypt", "decrypt"] as const);
    if (
      usages.length === 0 ||
      usages.some((u) => u !== "encrypt" && u !== "decrypt")
    ) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
        "PBKDF2 derived AES-GCM key usages must be a non-empty subset of ['encrypt', 'decrypt']",
      );
    }

    const subtle = getSubtle();
    const baseKey = await subtle.importKey(
      "raw",
      toArrayBuffer(passwordBytes),
      "PBKDF2",
      false,
      ["deriveKey"],
    );
    return await subtle.deriveKey(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt: toArrayBuffer(salt),
        iterations,
      },
      baseKey,
      { name: "AES-GCM", length: AES_GCM_KEY_BITS },
      false,
      [...usages],
    );
  } finally {
    zeroize(passwordBytes);
  }
}

// ---------------------------------------------------------------------------
// AES-256-GCM AEAD (mandatory AAD, internal random IV)
// ---------------------------------------------------------------------------

/**
 * Encrypts plaintext under AES-256-GCM with a mandatory AAD parameter and a
 * freshly generated 12-byte CSPRNG IV (callers cannot supply or reuse an IV).
 */
export async function aesGcmEncrypt(
  key: CryptoKey,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<EncryptedPayload> {
  assertAesGcm256Key(key, "encrypt");
  const iv = randomBytes(AES_GCM_IV_BYTES);
  try {
    const ciphertext = await getSubtle().encrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(aad),
        tagLength: AES_GCM_TAG_BITS,
      },
      key,
      toArrayBuffer(plaintext),
    );
    return { iv, ciphertext: new Uint8Array(ciphertext) };
  } catch (cause) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.ENCRYPT_FAILED,
      "AES-GCM encryption failed",
      { cause },
    );
  }
}

/**
 * Decrypts and authenticates an AES-256-GCM payload with mandatory AAD.
 * Throws an opaque `DeputyError("DECRYPT_FAILED")` on any authentication error
 * without leaking internal WebCrypto causes or differentiating failure reasons.
 */
export async function aesGcmDecrypt(
  key: CryptoKey,
  payload: EncryptedPayloadInput,
  aad: Uint8Array,
): Promise<Bytes> {
  assertAesGcm256Key(key, "decrypt");
  if (payload.iv.byteLength !== AES_GCM_IV_BYTES) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.DECRYPT_FAILED,
      "AES-GCM authentication failed",
    );
  }
  if (payload.ciphertext.byteLength < AES_GCM_TAG_BYTES) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.DECRYPT_FAILED,
      "AES-GCM authentication failed",
    );
  }
  try {
    const plaintext = await getSubtle().decrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(payload.iv),
        additionalData: toArrayBuffer(aad),
        tagLength: AES_GCM_TAG_BITS,
      },
      key,
      toArrayBuffer(payload.ciphertext),
    );
    return new Uint8Array(plaintext);
  } catch {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.DECRYPT_FAILED,
      "AES-GCM authentication failed",
    );
  }
}
