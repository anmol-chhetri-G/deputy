/**
 * Offline Registry CA, role-minimal X.509 v3 certificates, RFC 5280 `ca.crl`,
 * and key rotation for `@deputy/core`.
 *
 * Portability: zero `node:*` imports. Uses `@peculiar/x509` with `globalThis.crypto`
 * and reuses existing WebCrypto helpers from `./crypto.ts`.
 *
 * Role-minimal profile:
 * - CA: ECDSA P-256, critical `basicConstraints(cA=true, pathLen=0)`, critical `keyCertSign | cRLSign`.
 * - Sheriff / Station: ECDSA P-256, critical `cA=false`, critical `digitalSignature`.
 * - Deputy: 2 separate certs — signing (ECDSA P-256, `digitalSignature`) and
 *   encryption (ECDH P-256, `keyAgreement`).
 */

import "reflect-metadata";
import {
  AuthorityKeyIdentifierExtension,
  BasicConstraintsExtension,
  Extension,
  KeyUsageFlags,
  KeyUsagesExtension,
  SubjectKeyIdentifierExtension,
  X509Certificate,
  X509CertificateGenerator,
  X509Crl,
  X509CrlGenerator,
  X509CrlReason,
} from "@peculiar/x509";
import type { JsonName, X509CrlEntryParams } from "@peculiar/x509";
import {
  bytesToBase64,
  bytesToHex,
  computeJwkThumbprint,
  constantTimeEqualString,
  hexToBytes,
  importAgreementPublicKeySpki,
  importSigningPublicKeySpki,
  randomBytes,
  sha256Hex,
} from "./crypto.ts";
import {
  ACTOR_ROLES,
  CLOCK_SKEW_SECONDS,
  DEFAULT_CA_CRL_VALID_DAYS,
  DEFAULT_LEAF_CERT_VALID_DAYS,
  DEFAULT_ROOT_CA_VALID_DAYS,
  DEPUTY_ERROR_CODES,
  DeputyError,
  KEY_PURPOSES,
  MAX_CERT_INPUT_BYTES,
  MAX_CLOCK_SKEW_SECONDS,
  MAX_CRL_INPUT_BYTES,
  OID_CRL_NUMBER,
} from "./types.ts";
import type { ActorRole, KeyPurpose, SigningKeyPair } from "./types.ts";

export { X509CrlReason };

const ECDSA_SHA256 = { name: "ECDSA", hash: "SHA-256" } as const;
const ROOT_KEY_USAGES = KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign;
const ORGANIZATION_NAME = "Deputy";
const MS_PER_DAY = 86_400_000;

const COMMON_NAME_RE = /^[A-Za-z0-9._:@ -]{1,64}$/;
const HEX_RE = /^[0-9a-fA-F]+$/;
const CERT_PEM_HEADER_RE = /-----BEGIN CERTIFICATE-----/g;
const CRL_PEM_HEADER_RE = /-----BEGIN X509 CRL-----/g;
const ALLOWED_LEAF_ROLES = new Set<string>(ACTOR_ROLES.filter((r) => r !== "ca"));
const ALLOWED_PURPOSES = new Set<string>(KEY_PURPOSES);
const ALLOWED_DN_TYPES = new Set(["CN", "O", "OU"]);
const CERT_ALLOWED_CRITICAL_OIDS = new Set<string>(["2.5.29.19", "2.5.29.15"]);
const CRL_ALLOWED_CRITICAL_OIDS = new Set<string>();

export type LeafRole = Exclude<ActorRole, "ca">;

export interface RootCaResult {
  readonly cert: X509Certificate;
  readonly pem: string;
  readonly fingerprint: string;
  readonly kid: string;
}

export interface CreateRootCaParams {
  readonly commonName: string;
  readonly keyPair: SigningKeyPair;
  readonly validDays?: number;
  readonly now?: Date;
}

export interface IssueIdentityCertParams {
  readonly caCert: X509Certificate | string | Uint8Array;
  readonly caPrivateKey: CryptoKey;
  readonly subjectPublicKey: CryptoKey;
  readonly commonName: string;
  readonly role: LeafRole;
  readonly purpose: KeyPurpose;
  readonly validDays?: number;
  readonly now?: Date;
  readonly serialNumber?: string;
}

export interface IssuedCertificate {
  readonly cert: X509Certificate;
  readonly pem: string;
  readonly serialNumber: string;
  readonly role: LeafRole;
  readonly purpose: KeyPurpose;
  readonly kid: string;
}

export interface CrlRevocationInput {
  readonly serialNumber: string;
  readonly revocationDate?: Date;
  readonly reason?: X509CrlReason;
}

export interface IssueCaCrlParams {
  readonly caCert: X509Certificate | string | Uint8Array;
  readonly caPrivateKey: CryptoKey;
  readonly crlNumber: number;
  readonly entries?: readonly CrlRevocationInput[];
  readonly previousCrl?: X509Crl | string | Uint8Array;
  readonly validDays?: number;
  readonly now?: Date;
}

export interface IssuedCrl {
  readonly crl: X509Crl;
  readonly pem: string;
  readonly crlNumber: number;
  readonly thisUpdate: Date;
  readonly nextUpdate: Date;
}

export interface VerifyCaCrlParams {
  readonly crl: X509Crl | string | Uint8Array;
  readonly rootCert: X509Certificate | string | Uint8Array;
  readonly expectedRootFingerprint: string;
  readonly minCrlNumber: number;
  readonly now?: Date;
  readonly clockSkewSeconds?: number;
}

export interface VerifiedCrl {
  readonly crl: X509Crl;
  readonly crlNumber: number;
  readonly thisUpdate: Date;
  readonly nextUpdate: Date;
  readonly revokedSerials: ReadonlySet<string>;
  readonly rootFingerprint: string;
}

type VerifyCertificateCrlInput =
  | {
      readonly crl: X509Crl | string | Uint8Array;
      readonly verifiedCrl?: never;
    }
  | {
      readonly crl?: never;
      readonly verifiedCrl: VerifiedCrl;
    };

export type VerifyCertificateParams = {
  readonly cert: X509Certificate | string | Uint8Array;
  readonly rootCert: X509Certificate | string | Uint8Array;
  readonly expectedRootFingerprint: string;
  readonly minCrlNumber: number;
  readonly expectedRole?: LeafRole;
  readonly expectedPurpose?: KeyPurpose;
  readonly now?: Date;
  readonly clockSkewSeconds?: number;
} & VerifyCertificateCrlInput;

export interface VerifiedIdentity {
  readonly cert: X509Certificate;
  readonly publicKey: CryptoKey;
  readonly kid: string;
  readonly serialNumber: string;
  readonly role: LeafRole;
  readonly purpose: KeyPurpose;
  readonly commonName: string;
  readonly notBefore: Date;
  readonly notAfter: Date;
}

export interface RotateIdentityKeyParams {
  readonly caCert: X509Certificate | string | Uint8Array;
  readonly caPrivateKey: CryptoKey;
  readonly oldCert: X509Certificate | string | Uint8Array;
  readonly newPublicKey: CryptoKey;
  readonly crlNumber: number;
  readonly previousCrl?: X509Crl | string | Uint8Array;
  readonly commonName?: string;
  readonly validDays?: number;
  readonly crlValidDays?: number;
  readonly now?: Date;
}

export interface RotatedIdentity {
  readonly cert: IssuedCertificate;
  readonly revokedSerialNumber: string;
  readonly crl: IssuedCrl;
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function getWebCrypto(): Crypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.CRYPTO_UNAVAILABLE,
      "WebCrypto API (globalThis.crypto.subtle) is unavailable",
    );
  }
  return c;
}

function validateCommonName(commonName: string): string {
  if (
    typeof commonName !== "string" ||
    commonName !== commonName.trim() ||
    !COMMON_NAME_RE.test(commonName)
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Common name must be 1-64 safe characters without DN delimiters",
    );
  }
  return commonName;
}

function validatePositiveDays(
  days: number | undefined,
  fallback: number,
  label: string,
): number {
  const val = days ?? fallback;
  if (!Number.isFinite(val) || val <= 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      `${label} must be a positive finite number`,
    );
  }
  return val;
}

function resolveNow(now?: Date): Date {
  const date = now ?? new Date();
  if (!(date instanceof Date) || !Number.isFinite(date.getTime())) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Invalid 'now' date",
    );
  }
  return date;
}

function resolveSkewSeconds(skew?: number): number {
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

function assertMinCrlNumber(minCrlNumber: number): number {
  if (
    typeof minCrlNumber !== "number" ||
    !Number.isSafeInteger(minCrlNumber) ||
    minCrlNumber < 0
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "minCrlNumber must be a non-negative safe integer",
    );
  }
  return minCrlNumber === 0 ? 0 : minCrlNumber;
}

function assertLeafRoleAndPurpose(
  role: unknown,
  purpose: unknown,
  errorCode:
    | typeof DEPUTY_ERROR_CODES.INVALID_ARGUMENT
    | typeof DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
): { role: LeafRole; purpose: KeyPurpose } {
  if (typeof role !== "string" || !ALLOWED_LEAF_ROLES.has(role)) {
    throw new DeputyError(errorCode, `Invalid leaf role: ${String(role)}`);
  }
  if (typeof purpose !== "string" || !ALLOWED_PURPOSES.has(purpose)) {
    throw new DeputyError(errorCode, `Invalid key purpose: ${String(purpose)}`);
  }
  if (purpose === "enc" && role !== "deputy") {
    throw new DeputyError(
      errorCode,
      `Role '${role}' must not hold an encryption certificate`,
    );
  }
  return { role: role as LeafRole, purpose: purpose as KeyPurpose };
}

function assertEcP256Key(
  key: CryptoKey,
  expectedAlgorithm: "ECDSA" | "ECDH",
  expectedType: "public" | "private",
): void {
  if (
    key.type !== expectedType ||
    key.algorithm.name !== expectedAlgorithm ||
    (key.algorithm as EcKeyAlgorithm).namedCurve !== "P-256"
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Expected ${expectedType} ${expectedAlgorithm} P-256 key`,
    );
  }
}

function assertEcdsaSha256Algorithm(
  alg: { name?: string; hash?: { name?: string } | string },
  errorCode:
    | typeof DEPUTY_ERROR_CODES.INVALID_CERT
    | typeof DEPUTY_ERROR_CODES.INVALID_CRL,
  label: string,
): void {
  const hashName =
    typeof alg.hash === "string" ? alg.hash : alg.hash?.name;
  if (
    alg.name?.toUpperCase() !== "ECDSA" ||
    hashName?.toUpperCase() !== "SHA-256"
  ) {
    throw new DeputyError(
      errorCode,
      `${label} must use ECDSA with SHA-256`,
    );
  }
}

function assertValidityWindow(
  notBefore: Date,
  notAfter: Date,
  now: Date,
  skewSeconds: number,
  invalidCode:
    | typeof DEPUTY_ERROR_CODES.INVALID_CERT
    | typeof DEPUTY_ERROR_CODES.INVALID_CRL,
  expiredCode:
    | typeof DEPUTY_ERROR_CODES.CERT_EXPIRED
    | typeof DEPUTY_ERROR_CODES.CRL_EXPIRED,
  notYetValidCode:
    | typeof DEPUTY_ERROR_CODES.CERT_NOT_YET_VALID
    | typeof DEPUTY_ERROR_CODES.INVALID_CRL,
  label: string,
): void {
  const start = notBefore.getTime();
  const end = notAfter.getTime();
  if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) {
    throw new DeputyError(invalidCode, `${label} has an invalid validity window`);
  }
  const nowMs = now.getTime();
  const skewMs = skewSeconds * 1000;
  if (nowMs < start - skewMs) {
    throw new DeputyError(notYetValidCode, `${label} is not yet valid`);
  }
  if (nowMs > end + skewMs) {
    throw new DeputyError(expiredCode, `${label} has expired`);
  }
}

/**
 * Normalizes a hex serial number to lowercase with leading zeros stripped so
 * `"0A"` and `"a"` cannot bypass CRL lookups. Rejects zero or non-hex serials.
 */
function normalizeSerialHex(serial: string): string {
  if (typeof serial !== "string" || !HEX_RE.test(serial)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Certificate serial number must be a non-empty hex string",
    );
  }
  const stripped = serial.toLowerCase().replace(/^0+/, "");
  if (stripped.length === 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Certificate serial number must be positive",
    );
  }
  return stripped;
}

/** Formats a normalized positive hex serial as positive ASN.1 DER hex. */
function formatAsn1PositiveSerialHex(normalizedHex: string): string {
  const evenHex =
    normalizedHex.length % 2 === 1 ? `0${normalizedHex}` : normalizedHex;
  const firstByte = Number.parseInt(evenHex.slice(0, 2), 16);
  return (firstByte & 0x80) !== 0 ? `00${evenHex}` : evenHex;
}

function generatePositiveSerialHex(): string {
  const bytes = randomBytes(16);
  bytes[0] = (bytes[0] ?? 0) & 0x7f; // keep MSB clear for positive ASN.1 INTEGER
  if (bytes.every((b) => b === 0)) {
    bytes[15] = 1;
  }
  return bytesToHex(bytes);
}

/**
 * Encodes RFC 5280 §5.2.3 `cRLNumber` (OID `2.5.29.20`, non-critical) as a
 * minimal non-negative DER ASN.1 `INTEGER`.
 */
function encodeCrlNumberExtension(crlNumber: number): Extension {
  if (!Number.isSafeInteger(crlNumber) || crlNumber < 1) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "cRLNumber must be a positive safe integer",
    );
  }
  let hex = crlNumber.toString(16);
  if (hex.length % 2 === 1) {
    hex = `0${hex}`;
  }
  const raw = hexToBytes(hex);
  const needsZeroPad = ((raw[0] ?? 0) & 0x80) !== 0;
  const valueLen = raw.byteLength + (needsZeroPad ? 1 : 0);
  const der = new Uint8Array(2 + valueLen);
  der[0] = 0x02; // ASN.1 INTEGER tag
  der[1] = valueLen;
  if (needsZeroPad) {
    der[2] = 0x00;
    der.set(raw, 3);
  } else {
    der.set(raw, 2);
  }
  return new Extension(OID_CRL_NUMBER, false, der);
}

function decodeCrlNumberExtension(crl: X509Crl): number {
  const exts = crl.getExtensions(OID_CRL_NUMBER);
  if (exts.length !== 1) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "CRL must contain exactly one cRLNumber extension",
    );
  }
  const ext = exts[0]!;
  if (ext.critical) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "cRLNumber extension must be non-critical",
    );
  }
  const bytes = new Uint8Array(ext.value);
  if (bytes.byteLength < 3 || bytes[0] !== 0x02) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "cRLNumber extension is not a valid DER INTEGER",
    );
  }
  const declaredLen = bytes[1] ?? 0;
  if (declaredLen !== bytes.byteLength - 2 || declaredLen === 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "cRLNumber extension has invalid DER INTEGER length",
    );
  }
  const first = bytes[2] ?? 0;
  if ((first & 0x80) !== 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "cRLNumber must be non-negative",
    );
  }
  if (declaredLen > 1 && first === 0x00 && ((bytes[3] ?? 0) & 0x80) === 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "cRLNumber DER INTEGER encoding is not minimal",
    );
  }
  let value = 0n;
  for (let i = 2; i < bytes.byteLength; i++) {
    value = (value << 8n) | BigInt(bytes[i] ?? 0);
  }
  if (value < 1n || value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "cRLNumber is out of supported safe integer range",
    );
  }
  return Number(value);
}

function buildSubjectName(
  commonName: string,
  ou: string,
): JsonName {
  return [
    { CN: [commonName] },
    { O: [ORGANIZATION_NAME] },
    { OU: [ou] },
  ];
}

function parseLeafSubject(cert: X509Certificate): {
  commonName: string;
  role: LeafRole;
  purpose: KeyPurpose;
} {
  const attrs = cert.subjectName.toJSON();
  if (attrs.length !== 3) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
      "Leaf certificate subject must contain exactly CN, O, and OU",
    );
  }
  const seen = new Set<string>();
  let cn = "";
  let org = "";
  let ou = "";
  for (const rdn of attrs) {
    const entries = Object.entries(rdn);
    if (entries.length !== 1) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
        "Leaf certificate subject must not use multi-valued RDNs",
      );
    }
    const [type, values] = entries[0]!;
    if (!ALLOWED_DN_TYPES.has(type) || seen.has(type) || values.length !== 1) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
        `Invalid leaf subject attribute: ${type}`,
      );
    }
    const val = values[0];
    if (typeof val !== "string") {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
        `Leaf subject attribute '${type}' must be a string`,
      );
    }
    seen.add(type);
    if (type === "CN") cn = val;
    if (type === "O") org = val;
    if (type === "OU") ou = val;
  }
  if (org !== ORGANIZATION_NAME) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
      `Leaf certificate organization must be '${ORGANIZATION_NAME}'`,
    );
  }
  if (!COMMON_NAME_RE.test(cn) || cn !== cn.trim()) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
      "Leaf certificate CN is invalid",
    );
  }
  const ouParts = ou.split(":");
  if (ouParts.length !== 2) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
      "Leaf certificate OU must match '<role>:<purpose>'",
    );
  }
  const { role, purpose } = assertLeafRoleAndPurpose(
    ouParts[0],
    ouParts[1],
    DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
  );
  return { commonName: cn, role, purpose };
}

function getRequiredSingleExtension<T extends Extension>(
  cert: X509Certificate,
  type: new (raw: BufferSource) => T,
  oid: string,
  label: string,
): T {
  const exts = cert.getExtensions(oid);
  if (exts.length !== 1) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      `Certificate must contain exactly one ${label} extension`,
    );
  }
  const parsed = cert.getExtension(type);
  if (!parsed) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      `Certificate ${label} extension could not be parsed`,
    );
  }
  return parsed;
}

function assertNoUnknownCriticalExtensions(
  target: { readonly extensions: unknown },
  allowedCriticalOids: ReadonlySet<string>,
  errorCode:
    | typeof DEPUTY_ERROR_CODES.INVALID_CERT
    | typeof DEPUTY_ERROR_CODES.INVALID_CRL,
  label: string,
): void {
  const exts = target.extensions;
  if (!Array.isArray(exts)) {
    throw new DeputyError(
      errorCode,
      `${label} extensions must be an array`,
    );
  }
  const len = exts.length;
  for (let i = 0; i < len; i++) {
    if (!Object.hasOwn(exts, i)) {
      throw new DeputyError(
        errorCode,
        `${label} extensions[${i}] is missing`,
      );
    }
    const ext: unknown = exts[i];
    if (ext === null || typeof ext !== "object") {
      throw new DeputyError(
        errorCode,
        `${label} extensions[${i}] must be an object`,
      );
    }
    const rec = ext as { readonly critical?: unknown; readonly type?: unknown };
    const critical = rec.critical;
    const type = rec.type;
    if (typeof critical !== "boolean" || typeof type !== "string") {
      throw new DeputyError(
        errorCode,
        `${label} extensions[${i}] has invalid critical/type fields`,
      );
    }
    if (critical && !allowedCriticalOids.has(type)) {
      throw new DeputyError(
        errorCode,
        `${label} contains unsupported critical extension ${type}`,
      );
    }
  }
}

function assertIssuerKeyIdMatches(
  target: X509Certificate | X509Crl,
  rootCert: X509Certificate,
  errorCode:
    | typeof DEPUTY_ERROR_CODES.INVALID_CERT
    | typeof DEPUTY_ERROR_CODES.INVALID_CRL,
  label: string,
): void {
  const aki = target.getExtension(AuthorityKeyIdentifierExtension);
  const rootSki = rootCert.getExtension(SubjectKeyIdentifierExtension);
  if (!aki?.keyId || !rootSki?.keyId) {
    throw new DeputyError(
      errorCode,
      `${label} must carry AuthorityKeyIdentifier matching root SubjectKeyIdentifier`,
    );
  }
  if (!constantTimeEqualString(aki.keyId.toLowerCase(), rootSki.keyId.toLowerCase())) {
    throw new DeputyError(
      errorCode,
      `${label} AuthorityKeyIdentifier does not match root SubjectKeyIdentifier`,
    );
  }
}

interface VerifiedCrlSnapshot {
  readonly crl: X509Crl;
  readonly crlNumber: number;
  readonly revokedSerials: ReadonlySet<string>;
}

function readFiniteDateMs(value: unknown): number | null {
  if (!(value instanceof Date)) {
    return null;
  }
  try {
    const ms = Date.prototype.getTime.call(value);
    return Number.isFinite(ms) ? ms : null;
  } catch {
    return null;
  }
}

function normalizeRootFingerprint(
  pin: unknown,
  errorCode:
    | typeof DEPUTY_ERROR_CODES.INVALID_ARGUMENT
    | typeof DEPUTY_ERROR_CODES.INVALID_CRL,
  message: string,
): string {
  if (typeof pin !== "string") {
    throw new DeputyError(errorCode, message);
  }
  const normalized = pin.toLowerCase();
  if (normalized.length !== 64 || !HEX_RE.test(normalized)) {
    throw new DeputyError(errorCode, message);
  }
  return normalized;
}

function assertVerifiedCrlFreshAndBound(
  verifiedCrl: VerifiedCrl,
  rootCert: X509Certificate,
  rootFingerprint: string,
  now: Date,
  skewSeconds: number,
): VerifiedCrlSnapshot {
  if (verifiedCrl === null || typeof verifiedCrl !== "object") {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "Verified CRL must be an object",
    );
  }
  const crl = verifiedCrl.crl;
  const rawRootFingerprint = verifiedCrl.rootFingerprint;
  const outerThisUpdate = verifiedCrl.thisUpdate;
  const outerNextUpdate = verifiedCrl.nextUpdate;
  const revokedSerials = verifiedCrl.revokedSerials;
  const crlNumber = verifiedCrl.crlNumber;

  if (!(crl instanceof X509Crl)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "Verified CRL must contain a parsed X509Crl instance",
    );
  }
  const vcrlPin = normalizeRootFingerprint(
    rawRootFingerprint,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    "Verified CRL rootFingerprint must be a 64-char SHA-256 hex string",
  );
  const crlThisMs = readFiniteDateMs(crl.thisUpdate);
  const crlNextMs = readFiniteDateMs(crl.nextUpdate);
  const outerThisMs = readFiniteDateMs(outerThisUpdate);
  const outerNextMs = readFiniteDateMs(outerNextUpdate);
  if (
    crlThisMs === null ||
    crlNextMs === null ||
    outerThisMs === null ||
    outerNextMs === null
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "Verified CRL must carry valid thisUpdate and nextUpdate dates",
    );
  }
  if (outerThisMs !== crlThisMs || outerNextMs !== crlNextMs) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "Verified CRL dates do not match embedded X509Crl dates",
    );
  }
  if (!(revokedSerials instanceof Set)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "Verified CRL revokedSerials must be a Set",
    );
  }
  if (!constantTimeEqualString(vcrlPin, rootFingerprint)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "Verified CRL rootFingerprint does not match pinned root CA",
    );
  }
  if (crl.issuerName.toString() !== rootCert.subjectName.toString()) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "CA CRL issuer does not match pinned root CA subject",
    );
  }
  assertIssuerKeyIdMatches(
    crl,
    rootCert,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    "CA CRL",
  );
  assertNoUnknownCriticalExtensions(
    crl,
    CRL_ALLOWED_CRITICAL_OIDS,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    "CA CRL",
  );
  assertValidityWindow(
    new Date(crlThisMs),
    new Date(crlNextMs),
    now,
    skewSeconds,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    DEPUTY_ERROR_CODES.CRL_EXPIRED,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    "CA CRL",
  );
  return { crl, crlNumber, revokedSerials };
}

function encodeX509CrlPem(crl: X509Crl): string {
  // @peculiar/x509 emits "BEGIN CRL"; RFC 7468 / OpenSSL require "BEGIN X509 CRL"
  const b64 = bytesToBase64(new Uint8Array(crl.rawData));
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN X509 CRL-----\n${lines.join("\n")}\n-----END X509 CRL-----\n`;
}

function parseCaCrlInput(input: X509Crl | string | Uint8Array): X509Crl {
  if (input instanceof X509Crl) {
    return input;
  }
  if (typeof input === "string") {
    if (input.length === 0 || input.length > MAX_CRL_INPUT_BYTES) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CRL,
        `CRL input length must be between 1 and ${MAX_CRL_INPUT_BYTES}`,
      );
    }
    const matches = input.match(CRL_PEM_HEADER_RE);
    if (!matches || matches.length !== 1) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CRL,
        "CRL PEM must contain exactly one X509 CRL block",
      );
    }
    try {
      return new X509Crl(input);
    } catch (cause) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CRL,
        "Failed to parse X.509 CRL PEM",
        { cause },
      );
    }
  }
  if (input.byteLength === 0 || input.byteLength > MAX_CRL_INPUT_BYTES) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      `CRL DER length must be between 1 and ${MAX_CRL_INPUT_BYTES}`,
    );
  }
  try {
    const der = new Uint8Array(input.byteLength);
    der.set(input);
    return new X509Crl(der);
  } catch (cause) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "Failed to parse X.509 CRL DER",
      { cause },
    );
  }
}

async function verifyRootCertificate(
  rootInput: X509Certificate | string | Uint8Array,
  expectedRootFingerprint: string,
  now: Date,
  skewSeconds: number,
): Promise<{
  rootCert: X509Certificate;
  rootPublicKey: CryptoKey;
  rootFingerprint: string;
}> {
  const normalizedPin = normalizeRootFingerprint(
    expectedRootFingerprint,
    DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
    "expectedRootFingerprint must be a 64-char SHA-256 hex string",
  );

  const rootCert = parseCertificate(rootInput);
  const actualPin = await getRootFingerprint(rootCert);
  if (!constantTimeEqualString(actualPin, normalizedPin)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.UNTRUSTED_ROOT,
      "Root CA fingerprint does not match pinned trust anchor",
    );
  }

  assertEcdsaSha256Algorithm(
    rootCert.signatureAlgorithm,
    DEPUTY_ERROR_CODES.INVALID_CERT,
    "Root CA certificate",
  );
  if (rootCert.subjectName.toString() !== rootCert.issuerName.toString()) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Root CA certificate must be self-issued",
    );
  }
  assertValidityWindow(
    rootCert.notBefore,
    rootCert.notAfter,
    now,
    skewSeconds,
    DEPUTY_ERROR_CODES.INVALID_CERT,
    DEPUTY_ERROR_CODES.CERT_EXPIRED,
    DEPUTY_ERROR_CODES.CERT_NOT_YET_VALID,
    "Root CA certificate",
  );
  assertNoUnknownCriticalExtensions(
    rootCert,
    CERT_ALLOWED_CRITICAL_OIDS,
    DEPUTY_ERROR_CODES.INVALID_CERT,
    "Root CA certificate",
  );

  const bc = getRequiredSingleExtension(
    rootCert,
    BasicConstraintsExtension,
    "2.5.29.19",
    "BasicConstraints",
  );
  if (!bc.critical || !bc.ca || bc.pathLength !== 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Root CA must have critical BasicConstraints(cA=true, pathLen=0)",
    );
  }
  const ku = getRequiredSingleExtension(
    rootCert,
    KeyUsagesExtension,
    "2.5.29.15",
    "KeyUsage",
  );
  if (!ku.critical || ku.usages !== ROOT_KEY_USAGES) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Root CA must have critical KeyUsage(keyCertSign | cRLSign) only",
    );
  }

  let rootPublicKey: CryptoKey;
  try {
    rootPublicKey = await importSigningPublicKeySpki(
      new Uint8Array(rootCert.publicKey.rawData),
    );
  } catch (cause) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Root CA public key must be ECDSA P-256",
      { cause },
    );
  }

  const selfSigOk = await rootCert.verify(
    { publicKey: rootPublicKey, signatureOnly: true },
    getWebCrypto(),
  );
  if (!selfSigOk) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Root CA self-signature verification failed",
    );
  }
  return { rootCert, rootPublicKey, rootFingerprint: actualPin };
}

function assertIssuingCaCert(
  caCert: X509Certificate,
  now: Date,
): void {
  assertNoUnknownCriticalExtensions(
    caCert,
    CERT_ALLOWED_CRITICAL_OIDS,
    DEPUTY_ERROR_CODES.INVALID_CERT,
    "Issuing CA certificate",
  );
  const bc = caCert.getExtension(BasicConstraintsExtension);
  const ku = caCert.getExtension(KeyUsagesExtension);
  if (!bc?.critical || !bc.ca || bc.pathLength !== 0) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Issuing CA must have critical BasicConstraints(cA=true, pathLen=0)",
    );
  }
  if (!ku?.critical || ku.usages !== ROOT_KEY_USAGES) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Issuing CA must have critical KeyUsage(keyCertSign | cRLSign) only",
    );
  }
  assertValidityWindow(
    caCert.notBefore,
    caCert.notAfter,
    now,
    0,
    DEPUTY_ERROR_CODES.INVALID_CERT,
    DEPUTY_ERROR_CODES.CERT_EXPIRED,
    DEPUTY_ERROR_CODES.CERT_NOT_YET_VALID,
    "Issuing CA certificate",
  );
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Parses a single X.509 certificate from an existing instance, PEM string
 * (rejecting multi-cert bundles), or DER bytes.
 */
export function parseCertificate(
  input: X509Certificate | string | Uint8Array,
): X509Certificate {
  if (input instanceof X509Certificate) {
    return input;
  }
  if (typeof input === "string") {
    if (input.length === 0 || input.length > MAX_CERT_INPUT_BYTES) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CERT,
        `Certificate input length must be between 1 and ${MAX_CERT_INPUT_BYTES}`,
      );
    }
    const matches = input.match(CERT_PEM_HEADER_RE);
    if (!matches || matches.length !== 1) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CERT,
        "Certificate PEM must contain exactly one CERTIFICATE block",
      );
    }
    try {
      return new X509Certificate(input);
    } catch (cause) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CERT,
        "Failed to parse X.509 certificate PEM",
        { cause },
      );
    }
  }
  if (input.byteLength === 0 || input.byteLength > MAX_CERT_INPUT_BYTES) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      `Certificate DER length must be between 1 and ${MAX_CERT_INPUT_BYTES}`,
    );
  }
  try {
    const der = new Uint8Array(input.byteLength);
    der.set(input);
    return new X509Certificate(der);
  } catch (cause) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Failed to parse X.509 certificate DER",
      { cause },
    );
  }
}

/**
 * Computes the pinned lowercase SHA-256 hex fingerprint of a root CA cert DER.
 * Matches `openssl x509 -noout -fingerprint -sha256` (without colons).
 */
export async function getRootFingerprint(
  rootCert: X509Certificate | string | Uint8Array,
): Promise<string> {
  const cert = parseCertificate(rootCert);
  return sha256Hex(new Uint8Array(cert.rawData));
}

/**
 * Creates a self-signed offline Registry CA root certificate (`pathLen=0`).
 */
export async function createRootCa(
  params: CreateRootCaParams,
): Promise<RootCaResult> {
  const cn = validateCommonName(params.commonName);
  assertEcP256Key(params.keyPair.privateKey, "ECDSA", "private");
  assertEcP256Key(params.keyPair.publicKey, "ECDSA", "public");
  const validDays = validatePositiveDays(
    params.validDays,
    DEFAULT_ROOT_CA_VALID_DAYS,
    "validDays",
  );
  const notBefore = resolveNow(params.now);
  const notAfter = new Date(notBefore.getTime() + validDays * MS_PER_DAY);
  const crypto = getWebCrypto();

  const ski = await SubjectKeyIdentifierExtension.create(
    params.keyPair.publicKey,
    false,
    crypto,
  );
  const aki = new AuthorityKeyIdentifierExtension(ski.keyId, false);

  const cert = await X509CertificateGenerator.createSelfSigned(
    {
      serialNumber: generatePositiveSerialHex(),
      name: buildSubjectName(cn, "ca:root"),
      notBefore,
      notAfter,
      signingAlgorithm: ECDSA_SHA256,
      keys: {
        privateKey: params.keyPair.privateKey,
        publicKey: params.keyPair.publicKey,
      },
      extensions: [
        new BasicConstraintsExtension(true, 0, true),
        new KeyUsagesExtension(ROOT_KEY_USAGES, true),
        ski,
        aki,
      ],
    },
    crypto,
  );

  const [fingerprint, kid] = await Promise.all([
    getRootFingerprint(cert),
    computeJwkThumbprint(params.keyPair.publicKey),
  ]);
  return { cert, pem: cert.toString("pem"), fingerprint, kid };
}

/**
 * Issues a role-minimal end-entity X.509 v3 certificate signed by the Registry CA.
 */
export async function issueIdentityCert(
  params: IssueIdentityCertParams,
): Promise<IssuedCertificate> {
  const cn = validateCommonName(params.commonName);
  const { role, purpose } = assertLeafRoleAndPurpose(
    params.role,
    params.purpose,
    DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
  );
  assertEcP256Key(params.caPrivateKey, "ECDSA", "private");
  const expectedSubjectAlg = purpose === "sign" ? "ECDSA" : "ECDH";
  assertEcP256Key(params.subjectPublicKey, expectedSubjectAlg, "public");

  const caCert = parseCertificate(params.caCert);
  const notBefore = resolveNow(params.now);
  assertIssuingCaCert(caCert, notBefore);

  const validDays = validatePositiveDays(
    params.validDays,
    DEFAULT_LEAF_CERT_VALID_DAYS,
    "validDays",
  );
  const notAfter = new Date(notBefore.getTime() + validDays * MS_PER_DAY);
  if (notAfter.getTime() > caCert.notAfter.getTime()) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Leaf certificate validity must not exceed CA certificate expiration",
    );
  }

  const crypto = getWebCrypto();
  const caSki = caCert.getExtension(SubjectKeyIdentifierExtension);
  if (!caSki?.keyId) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "CA certificate is missing SubjectKeyIdentifier",
    );
  }
  const leafSki = await SubjectKeyIdentifierExtension.create(
    params.subjectPublicKey,
    false,
    crypto,
  );
  const aki = new AuthorityKeyIdentifierExtension(caSki.keyId, false);
  const keyUsage =
    purpose === "sign"
      ? KeyUsageFlags.digitalSignature
      : KeyUsageFlags.keyAgreement;

  const serialNumber =
    params.serialNumber !== undefined
      ? formatAsn1PositiveSerialHex(normalizeSerialHex(params.serialNumber))
      : generatePositiveSerialHex();

  const cert = await X509CertificateGenerator.create(
    {
      serialNumber,
      subject: buildSubjectName(cn, `${role}:${purpose}`),
      issuer: caCert.subjectName,
      notBefore,
      notAfter,
      signingAlgorithm: ECDSA_SHA256,
      publicKey: params.subjectPublicKey,
      signingKey: params.caPrivateKey,
      extensions: [
        new BasicConstraintsExtension(false, undefined, true),
        new KeyUsagesExtension(keyUsage, true),
        leafSki,
        aki,
      ],
    },
    crypto,
  );

  const kid = await computeJwkThumbprint(params.subjectPublicKey);
  return {
    cert,
    pem: cert.toString("pem"),
    serialNumber: normalizeSerialHex(cert.serialNumber),
    role,
    purpose,
    kid,
  };
}

async function verifyPreviousCaCrl(
  previousCrlInput: X509Crl | string | Uint8Array,
  caCert: X509Certificate,
  caPublicKey: CryptoKey,
  crlNumber: number,
): Promise<Map<string, X509CrlEntryParams>> {
  if (
    previousCrlInput === null ||
    (typeof previousCrlInput !== "string" &&
      !(previousCrlInput instanceof X509Crl) &&
      !(previousCrlInput instanceof Uint8Array))
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "previousCrl must be an X509Crl, PEM string, or DER Uint8Array",
    );
  }
  const prev = parseCaCrlInput(previousCrlInput);
  assertEcdsaSha256Algorithm(
    prev.signatureAlgorithm,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    "Previous CA CRL",
  );
  if (prev.issuerName.toString() !== caCert.subjectName.toString()) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "Previous CA CRL issuer does not match issuing CA subject",
    );
  }
  assertIssuerKeyIdMatches(
    prev,
    caCert,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    "Previous CA CRL",
  );
  assertNoUnknownCriticalExtensions(
    prev,
    CRL_ALLOWED_CRITICAL_OIDS,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    "Previous CA CRL",
  );
  const prevThisMs = readFiniteDateMs(prev.thisUpdate);
  const prevNextMs = readFiniteDateMs(prev.nextUpdate);
  if (prevThisMs === null || prevNextMs === null || prevNextMs <= prevThisMs) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "Previous CA CRL must specify valid thisUpdate and nextUpdate dates",
    );
  }
  const prevNumber = decodeCrlNumberExtension(prev);
  const prevSigOk = await prev.verify(
    { publicKey: caPublicKey },
    getWebCrypto(),
  );
  if (!prevSigOk) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "Previous CA CRL signature verification failed",
    );
  }
  if (crlNumber <= prevNumber) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.CRL_ROLLBACK,
      `New cRLNumber (${crlNumber}) must be strictly greater than previous (${prevNumber})`,
    );
  }
  const prevEntries = prev.entries;
  if (!Array.isArray(prevEntries)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "Previous CA CRL entries must be an array",
    );
  }
  const entryMap = new Map<string, X509CrlEntryParams>();
  for (const entry of prevEntries) {
    if (typeof entry !== "object" || entry === null) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CRL,
        "Previous CA CRL entry must be an object",
      );
    }
    let normalized: string;
    try {
      normalized = normalizeSerialHex(entry.serialNumber);
    } catch (cause) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CRL,
        "Previous CA CRL entry has an invalid serial number",
        { cause },
      );
    }
    const prevRevMs = readFiniteDateMs(entry.revocationDate);
    if (prevRevMs === null) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CRL,
        "Previous CA CRL entry has an invalid revocationDate",
      );
    }
    // Preserve first entry if duplicate normalized serial appears in previousCrl
    if (!entryMap.has(normalized)) {
      entryMap.set(normalized, {
        serialNumber: formatAsn1PositiveSerialHex(normalized),
        revocationDate: new Date(prevRevMs),
        reason: entry.reason,
      });
    }
  }
  return entryMap;
}

async function issueCaCrlWithEntries(
  caCert: X509Certificate,
  caPrivateKey: CryptoKey,
  caSkiKeyId: string,
  crlNumber: number,
  thisUpdate: Date,
  validDays: number | undefined,
  entryMap: Map<string, X509CrlEntryParams>,
  entriesInput: readonly CrlRevocationInput[] | undefined,
): Promise<IssuedCrl> {
  const resolvedValidDays = validatePositiveDays(
    validDays,
    DEFAULT_CA_CRL_VALID_DAYS,
    "validDays",
  );
  const nextUpdate = new Date(
    thisUpdate.getTime() + resolvedValidDays * MS_PER_DAY,
  );
  if (entriesInput !== undefined) {
    if (!Array.isArray(entriesInput)) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
        "entries must be an array",
      );
    }
    const seenIncoming = new Set<string>();
    const len = entriesInput.length;
    for (let i = 0; i < len; i++) {
      if (!Object.hasOwn(entriesInput, i)) {
        throw new DeputyError(
          DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
          `entries[${i}] is missing`,
        );
      }
      const entry = entriesInput[i];
      if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
        throw new DeputyError(
          DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
          `entries[${i}] must be an object`,
        );
      }
      const serialRaw = entry.serialNumber;
      const revDateRaw = entry.revocationDate;
      const reason = entry.reason;
      if (typeof serialRaw !== "string") {
        throw new DeputyError(
          DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
          `entries[${i}].serialNumber must be a hex string`,
        );
      }
      const normalized = normalizeSerialHex(serialRaw);
      if (seenIncoming.has(normalized)) {
        throw new DeputyError(
          DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
          `Duplicate CRL revocation entry for serial ${normalized}`,
        );
      }
      seenIncoming.add(normalized);
      let revDate: Date;
      if (revDateRaw === undefined) {
        revDate = thisUpdate;
      } else {
        const revMs = readFiniteDateMs(revDateRaw);
        if (revMs === null) {
          throw new DeputyError(
            DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
            `entries[${i}].revocationDate must be a valid Date`,
          );
        }
        revDate = new Date(revMs);
      }
      // Preserve historical revocation metadata when serial already exists in previousCrl
      if (!entryMap.has(normalized)) {
        entryMap.set(normalized, {
          serialNumber: formatAsn1PositiveSerialHex(normalized),
          revocationDate: revDate,
          reason,
        });
      }
    }
  }

  const crl = await X509CrlGenerator.create(
    {
      issuer: caCert.subjectName,
      thisUpdate,
      nextUpdate,
      signingAlgorithm: ECDSA_SHA256,
      signingKey: caPrivateKey,
      entries: [...entryMap.values()],
      extensions: [
        new AuthorityKeyIdentifierExtension(caSkiKeyId, false),
        encodeCrlNumberExtension(crlNumber),
      ],
    },
    getWebCrypto(),
  );

  return {
    crl,
    pem: encodeX509CrlPem(crl),
    crlNumber,
    thisUpdate,
    nextUpdate,
  };
}

/**
 * Issues a signed RFC 5280 `ca.crl` with a strictly monotonic `cRLNumber`
 * extension (`2.5.29.20`) and mandatory `nextUpdate`. Carries forward all
 * entries from `previousCrl` so revocations can never be silently dropped.
 */
export async function issueCaCrl(
  params: IssueCaCrlParams,
): Promise<IssuedCrl> {
  assertEcP256Key(params.caPrivateKey, "ECDSA", "private");
  const caCert = parseCertificate(params.caCert);
  const thisUpdate = resolveNow(params.now);
  assertIssuingCaCert(caCert, thisUpdate);

  const crlNumber = params.crlNumber;
  const previousCrlInput = params.previousCrl;
  const entriesInput = params.entries;

  if (
    typeof crlNumber !== "number" ||
    !Number.isSafeInteger(crlNumber) ||
    crlNumber < 1
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "crlNumber must be a positive safe integer",
    );
  }
  const validDays = validatePositiveDays(
    params.validDays,
    DEFAULT_CA_CRL_VALID_DAYS,
    "validDays",
  );

  const caSki = caCert.getExtension(SubjectKeyIdentifierExtension);
  if (!caSki?.keyId) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "CA certificate is missing SubjectKeyIdentifier",
    );
  }

  if (crlNumber > 1 && previousCrlInput === undefined) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "previousCrl is required when issuing CA CRL with crlNumber > 1",
    );
  }

  // Deduplicate by normalized serial while preserving verified previous revocations
  let entryMap = new Map<string, X509CrlEntryParams>();
  if (previousCrlInput !== undefined) {
    let caPublicKey: CryptoKey;
    try {
      caPublicKey = await importSigningPublicKeySpki(
        new Uint8Array(caCert.publicKey.rawData),
      );
    } catch (cause) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CERT,
        "Issuing CA public key must be ECDSA P-256",
        { cause },
      );
    }
    entryMap = await verifyPreviousCaCrl(
      previousCrlInput,
      caCert,
      caPublicKey,
      crlNumber,
    );
  }

  return issueCaCrlWithEntries(
    caCert,
    params.caPrivateKey,
    caSki.keyId,
    crlNumber,
    thisUpdate,
    validDays,
    entryMap,
    entriesInput,
  );
}

function freezeSet<T>(set: Set<T>): ReadonlySet<T> {
  const blockMutation = (): never => {
    throw new TypeError("VerifiedCrl.revokedSerials is read-only");
  };
  Object.defineProperties(set, {
    add: { value: blockMutation, writable: false, configurable: false },
    delete: { value: blockMutation, writable: false, configurable: false },
    clear: { value: blockMutation, writable: false, configurable: false },
  });
  return Object.freeze(set);
}

/**
 * Verifies a static `ca.crl` fail-closed against the pinned Registry CA root,
 * enforcing mandatory `nextUpdate`, `cRLNumber` monotonicity, and ECDSA-SHA256.
 */
export async function verifyCaCrl(
  params: VerifyCaCrlParams,
): Promise<VerifiedCrl> {
  const now = resolveNow(params.now);
  const skew = resolveSkewSeconds(params.clockSkewSeconds);
  const minCrlNumber = assertMinCrlNumber(params.minCrlNumber);
  const { rootCert, rootPublicKey, rootFingerprint } = await verifyRootCertificate(
    params.rootCert,
    params.expectedRootFingerprint,
    now,
    skew,
  );
  const crl = parseCaCrlInput(params.crl);

  assertEcdsaSha256Algorithm(
    crl.signatureAlgorithm,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    "CA CRL",
  );
  if (crl.issuerName.toString() !== rootCert.subjectName.toString()) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "CA CRL issuer does not match pinned root CA subject",
    );
  }
  assertIssuerKeyIdMatches(
    crl,
    rootCert,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    "CA CRL",
  );
  assertNoUnknownCriticalExtensions(
    crl,
    CRL_ALLOWED_CRITICAL_OIDS,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    "CA CRL",
  );

  if (!crl.nextUpdate) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "CA CRL must specify nextUpdate",
    );
  }
  assertValidityWindow(
    crl.thisUpdate,
    crl.nextUpdate,
    now,
    skew,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    DEPUTY_ERROR_CODES.CRL_EXPIRED,
    DEPUTY_ERROR_CODES.INVALID_CRL,
    "CA CRL",
  );

  const crlNumber = decodeCrlNumberExtension(crl);
  if (crlNumber < minCrlNumber) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.CRL_ROLLBACK,
      `CA CRL number ${crlNumber} is older than required watermark ${minCrlNumber}`,
    );
  }

  const sigOk = await crl.verify({ publicKey: rootPublicKey }, getWebCrypto());
  if (!sigOk) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "CA CRL signature verification failed",
    );
  }

  const revokedSerials = new Set<string>();
  for (const entry of crl.entries) {
    revokedSerials.add(normalizeSerialHex(entry.serialNumber));
  }

  return {
    crl,
    crlNumber,
    thisUpdate: new Date(crl.thisUpdate.getTime()),
    nextUpdate: new Date(crl.nextUpdate.getTime()),
    // Note: Set.prototype.delete.call(...) on internal slots is caught by crl.entries cross-check in verifyCertificate.
    revokedSerials: freezeSet(revokedSerials),
    rootFingerprint,
  };
}

/**
 * Verifies an end-entity X.509 certificate fail-closed against the pinned
 * Registry CA root, role-minimal profile, exact `KeyUsage`, required `ca.crl`,
 * and `minCrlNumber` rollback watermark.
 */
export async function verifyCertificate(
  params: VerifyCertificateParams,
): Promise<VerifiedIdentity> {
  const hasCrl = params.crl !== undefined;
  const verifiedCrlInput = params.verifiedCrl;
  const hasVerifiedCrl = verifiedCrlInput !== undefined;
  if (hasCrl === hasVerifiedCrl) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "verifyCertificate requires exactly one of 'crl' or 'verifiedCrl'",
    );
  }
  const minCrlNumber = assertMinCrlNumber(params.minCrlNumber);
  const now = resolveNow(params.now);
  const skew = resolveSkewSeconds(params.clockSkewSeconds);
  const { rootCert, rootPublicKey, rootFingerprint } = await verifyRootCertificate(
    params.rootCert,
    params.expectedRootFingerprint,
    now,
    skew,
  );
  const cert = parseCertificate(params.cert);

  assertEcdsaSha256Algorithm(
    cert.signatureAlgorithm,
    DEPUTY_ERROR_CODES.INVALID_CERT,
    "Leaf certificate",
  );
  if (cert.issuerName.toString() !== rootCert.subjectName.toString()) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Leaf certificate issuer does not match pinned root CA subject",
    );
  }
  assertIssuerKeyIdMatches(
    cert,
    rootCert,
    DEPUTY_ERROR_CODES.INVALID_CERT,
    "Leaf certificate",
  );

  const sigOk = await cert.verify(
    { publicKey: rootPublicKey, signatureOnly: true },
    getWebCrypto(),
  );
  if (!sigOk) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Leaf certificate signature verification failed",
    );
  }

  assertValidityWindow(
    cert.notBefore,
    cert.notAfter,
    now,
    skew,
    DEPUTY_ERROR_CODES.INVALID_CERT,
    DEPUTY_ERROR_CODES.CERT_EXPIRED,
    DEPUTY_ERROR_CODES.CERT_NOT_YET_VALID,
    "Leaf certificate",
  );
  assertNoUnknownCriticalExtensions(
    cert,
    CERT_ALLOWED_CRITICAL_OIDS,
    DEPUTY_ERROR_CODES.INVALID_CERT,
    "Leaf certificate",
  );

  const bc = getRequiredSingleExtension(
    cert,
    BasicConstraintsExtension,
    "2.5.29.19",
    "BasicConstraints",
  );
  if (!bc.critical || bc.ca) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Leaf certificate must have critical BasicConstraints(cA=false)",
    );
  }

  const { commonName, role, purpose } = parseLeafSubject(cert);
  if (params.expectedRole !== undefined && role !== params.expectedRole) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
      `Expected role '${params.expectedRole}', got '${role}'`,
    );
  }
  if (
    params.expectedPurpose !== undefined &&
    purpose !== params.expectedPurpose
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
      `Expected purpose '${params.expectedPurpose}', got '${purpose}'`,
    );
  }

  const ku = getRequiredSingleExtension(
    cert,
    KeyUsagesExtension,
    "2.5.29.15",
    "KeyUsage",
  );
  const expectedKu =
    purpose === "sign"
      ? KeyUsageFlags.digitalSignature
      : KeyUsageFlags.keyAgreement;
  if (!ku.critical || ku.usages !== expectedKu) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
      `Leaf certificate must have critical KeyUsage matching '${purpose}' only`,
    );
  }

  const serialNumber = normalizeSerialHex(cert.serialNumber);
  if (params.crl !== undefined) {
    const verified = await verifyCaCrl({
      crl: params.crl,
      rootCert,
      expectedRootFingerprint: params.expectedRootFingerprint,
      minCrlNumber,
      now,
      clockSkewSeconds: skew,
    });
    if (verified.revokedSerials.has(serialNumber)) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.CERT_REVOKED,
        `Certificate serial ${serialNumber} is revoked`,
      );
    }
  }
  if (verifiedCrlInput !== undefined) {
    const { crl, crlNumber, revokedSerials } = assertVerifiedCrlFreshAndBound(
      verifiedCrlInput,
      rootCert,
      rootFingerprint,
      now,
      skew,
    );
    if (
      typeof crlNumber !== "number" ||
      !Number.isSafeInteger(crlNumber) ||
      crlNumber < 1
    ) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CRL,
        "Verified CRL number must be a positive safe integer",
      );
    }
    const embeddedCrlNumber = decodeCrlNumberExtension(crl);
    if (embeddedCrlNumber !== crlNumber) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CRL,
        "Verified CRL number does not match embedded X509Crl cRLNumber extension",
      );
    }
    const entries = crl.entries;
    if (!Array.isArray(entries)) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CRL,
        "Verified CRL entries must be an array",
      );
    }
    const expectedSerials = new Set<string>();
    for (const entry of entries) {
      let normalized: string;
      try {
        normalized = normalizeSerialHex(entry.serialNumber);
      } catch (cause) {
        throw new DeputyError(
          DEPUTY_ERROR_CODES.INVALID_CRL,
          "Verified CRL entry has an invalid serial number",
          { cause },
        );
      }
      if (!Set.prototype.has.call(revokedSerials, normalized)) {
        throw new DeputyError(
          DEPUTY_ERROR_CODES.INVALID_CRL,
          "Verified CRL revokedSerials does not match embedded X509Crl entries",
        );
      }
      expectedSerials.add(normalized);
    }
    if (expectedSerials.size !== revokedSerials.size) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.INVALID_CRL,
        "Verified CRL revokedSerials does not match embedded X509Crl entries",
      );
    }
    if (crlNumber < minCrlNumber) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.CRL_ROLLBACK,
        `CA CRL number ${crlNumber} is older than required watermark ${minCrlNumber}`,
      );
    }
    if (expectedSerials.has(serialNumber)) {
      throw new DeputyError(
        DEPUTY_ERROR_CODES.CERT_REVOKED,
        `Certificate serial ${serialNumber} is revoked`,
      );
    }
  }

  const spki = new Uint8Array(cert.publicKey.rawData);
  const publicKey =
    purpose === "sign"
      ? await importSigningPublicKeySpki(spki)
      : await importAgreementPublicKeySpki(spki);
  const kid = await computeJwkThumbprint(publicKey);

  return {
    cert,
    publicKey,
    kid,
    serialNumber,
    role,
    purpose,
    commonName,
    notBefore: cert.notBefore,
    notAfter: cert.notAfter,
  };
}

/**
 * Rotates an actor's identity certificate: rejects reusing the old key material,
 * issues a replacement cert preserving exact `role` and `purpose`, and emits an
 * updated `ca.crl` marking the old serial as `superseded`.
 */
export async function rotateIdentityKey(
  params: RotateIdentityKeyParams,
): Promise<RotatedIdentity> {
  const caPrivateKey = params.caPrivateKey;
  const oldCertInput = params.oldCert;
  const newPublicKey = params.newPublicKey;
  const previousCrlInput = params.previousCrl;
  const crlNumber = params.crlNumber;
  const now = resolveNow(params.now);

  assertEcP256Key(caPrivateKey, "ECDSA", "private");
  const caCert = parseCertificate(params.caCert);
  assertIssuingCaCert(caCert, now);
  if (
    typeof crlNumber !== "number" ||
    !Number.isSafeInteger(crlNumber) ||
    crlNumber < 1
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "crlNumber must be a positive safe integer",
    );
  }
  const caSki = caCert.getExtension(SubjectKeyIdentifierExtension);
  if (!caSki?.keyId) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "CA certificate is missing SubjectKeyIdentifier",
    );
  }
  let caPublicKey: CryptoKey;
  try {
    caPublicKey = await importSigningPublicKeySpki(
      new Uint8Array(caCert.publicKey.rawData),
    );
  } catch (cause) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Issuing CA public key must be ECDSA P-256",
      { cause },
    );
  }

  // P5: verify oldCert against issuing CA (intentionally allows expired oldCert)
  if (
    oldCertInput === null ||
    (typeof oldCertInput !== "string" &&
      !(oldCertInput instanceof X509Certificate) &&
      !(oldCertInput instanceof Uint8Array))
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "oldCert must be an X509Certificate, PEM string, or DER Uint8Array",
    );
  }
  const oldCert = parseCertificate(oldCertInput);
  assertEcdsaSha256Algorithm(
    oldCert.signatureAlgorithm,
    DEPUTY_ERROR_CODES.INVALID_CERT,
    "Old certificate",
  );
  if (oldCert.issuerName.toString() !== caCert.subjectName.toString()) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Old certificate issuer does not match issuing CA subject",
    );
  }
  assertIssuerKeyIdMatches(
    oldCert,
    caCert,
    DEPUTY_ERROR_CODES.INVALID_CERT,
    "Old certificate",
  );
  const oldSigOk = await oldCert.verify(
    { publicKey: caPublicKey, signatureOnly: true },
    getWebCrypto(),
  );
  if (!oldSigOk) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Old certificate signature verification failed",
    );
  }
  const oldNotBeforeMs = readFiniteDateMs(oldCert.notBefore);
  const oldNotAfterMs = readFiniteDateMs(oldCert.notAfter);
  if (
    oldNotBeforeMs === null ||
    oldNotAfterMs === null ||
    oldNotAfterMs <= oldNotBeforeMs
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Old certificate has an invalid validity window",
    );
  }
  assertNoUnknownCriticalExtensions(
    oldCert,
    CERT_ALLOWED_CRITICAL_OIDS,
    DEPUTY_ERROR_CODES.INVALID_CERT,
    "Old certificate",
  );
  const bc = getRequiredSingleExtension(
    oldCert,
    BasicConstraintsExtension,
    "2.5.29.19",
    "BasicConstraints",
  );
  if (!bc.critical || bc.ca) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      "Old certificate must have critical BasicConstraints(cA=false)",
    );
  }
  const oldSubject = parseLeafSubject(oldCert);
  const ku = getRequiredSingleExtension(
    oldCert,
    KeyUsagesExtension,
    "2.5.29.15",
    "KeyUsage",
  );
  const expectedKu =
    oldSubject.purpose === "sign"
      ? KeyUsageFlags.digitalSignature
      : KeyUsageFlags.keyAgreement;
  if (!ku.critical || ku.usages !== expectedKu) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE,
      `Old certificate must have critical KeyUsage matching '${oldSubject.purpose}' only`,
    );
  }
  const oldSpki = new Uint8Array(oldCert.publicKey.rawData);
  let oldPub: CryptoKey;
  try {
    oldPub =
      oldSubject.purpose === "sign"
        ? await importSigningPublicKeySpki(oldSpki)
        : await importAgreementPublicKeySpki(oldSpki);
  } catch (cause) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CERT,
      `Old certificate public key does not match purpose '${oldSubject.purpose}'`,
      { cause },
    );
  }

  const expectedNewAlg = oldSubject.purpose === "sign" ? "ECDSA" : "ECDH";
  assertEcP256Key(newPublicKey, expectedNewAlg, "public");
  const [oldKid, newKid] = await Promise.all([
    computeJwkThumbprint(oldPub),
    computeJwkThumbprint(newPublicKey),
  ]);
  if (constantTimeEqualString(oldKid, newKid)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "Key rotation requires a new keypair distinct from the superseded certificate",
    );
  }

  // P6: verify previousCrl and reject already-revoked oldCert BEFORE minting newCert
  const revokedSerialNumber = normalizeSerialHex(oldCert.serialNumber);
  if (crlNumber > 1 && previousCrlInput === undefined) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_CRL,
      "previousCrl is required when issuing CA CRL with crlNumber > 1",
    );
  }
  const entryMap =
    previousCrlInput !== undefined
      ? await verifyPreviousCaCrl(
          previousCrlInput,
          caCert,
          caPublicKey,
          crlNumber,
        )
      : new Map<string, X509CrlEntryParams>();
  if (entryMap.has(revokedSerialNumber)) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.CERT_REVOKED,
      `Cannot rotate revoked certificate serial ${revokedSerialNumber}`,
    );
  }

  const cert = await issueIdentityCert({
    caCert,
    caPrivateKey,
    subjectPublicKey: newPublicKey,
    commonName: params.commonName ?? oldSubject.commonName,
    role: oldSubject.role,
    purpose: oldSubject.purpose,
    validDays: params.validDays,
    now,
  });
  const crl = await issueCaCrlWithEntries(
    caCert,
    caPrivateKey,
    caSki.keyId,
    crlNumber,
    now,
    params.crlValidDays,
    entryMap,
    [
      {
        serialNumber: revokedSerialNumber,
        revocationDate: now,
        reason: X509CrlReason.superseded,
      },
    ],
  );

  return { cert, revokedSerialNumber, crl };
}
