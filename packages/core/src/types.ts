/**
 * @deputy/core protocol constants, error model, cryptographic types,
 * and artifact claim contracts.
 *
 * Pure TypeScript / WebCrypto compatible (zero `node:*` or `@peculiar/x509` imports).
 * Written with `erasableSyntaxOnly: true` for Node 24+/26 native type stripping.
 */

export const DEPUTY_PROTOCOL_VERSION = 1 as const;

export const ACTOR_ROLES = ["ca", "sheriff", "deputy", "station"] as const;
export type ActorRole = (typeof ACTOR_ROLES)[number];

export const KEY_PURPOSES = ["sign", "enc"] as const;
export type KeyPurpose = (typeof KEY_PURPOSES)[number];

export const JWS_ALGORITHMS = ["ES256"] as const;
export type JwsAlgorithm = (typeof JWS_ALGORITHMS)[number];

/**
 * Strict domain-separation `typ` headers for every Deputy JWS artifact.
 * Must match the protocol specification verbatim.
 */
export const JWS_TYPES = {
  BADGE: "deputy-badge+jws",
  BADGE_CRL: "deputy-bcrl+jws",
  CHALLENGE: "deputy-challenge+jws",
  AUDIT_CHALLENGE: "deputy-audit-challenge+jws",
  TRANSCRIPT: "deputy-transcript+jws",
  RECEIPT: "deputy-receipt+jws",
  DOCUMENT: "deputy-doc+jws",
} as const;
export type JwsType = (typeof JWS_TYPES)[keyof typeof JWS_TYPES];

/**
 * Strict domain-separation HKDF `info` context labels.
 */
export const HKDF_INFO = {
  SEAL: "DEPUTY:v1:SEAL",
  REQ: "DEPUTY:v1:REQ",
  RES: "DEPUTY:v1:RES",
} as const;
export type HkdfInfo = (typeof HKDF_INFO)[keyof typeof HKDF_INFO];

// Timing and cryptographic parameters
export const CLOCK_SKEW_SECONDS = 30;
export const MAX_CLOCK_SKEW_SECONDS = 300;
export const CHALLENGE_TTL_MS = 60_000;

export const PBKDF2_ITERATIONS = 600_000;
export const MAX_PBKDF2_ITERATIONS = 5_000_000;
export const PBKDF2_SALT_BYTES = 32;
export const HKDF_SALT_BYTES = 32;
export const MIN_SALT_BYTES = 16;

export const AES_GCM_KEY_BITS = 256;
export const AES_GCM_IV_BYTES = 12;
export const AES_GCM_TAG_BITS = 128;

export const EC_COORDINATE_BYTES = 32;
export const EC_UNCOMPRESSED_POINT_BYTES = 65;
export const ECDSA_P1363_SIGNATURE_BYTES = 64;
export const ECDH_SHARED_SECRET_BYTES = 32;
export const SHA256_BYTES = 32;
export const HKDF_MAX_BYTES = 255 * SHA256_BYTES;

export const NONCE_BYTES = 32;
export const MIN_NONCE_BYTES = 16;

export const DEFAULT_MAX_JWS_LENGTH = 262_144;
export const DEFAULT_MAX_X5C_LENGTH = 8;
export const MAX_JWS_JSON_DEPTH = 32;

export const OID_CRL_NUMBER = "2.5.29.20";
export const DEFAULT_ROOT_CA_VALID_DAYS = 3650;
export const DEFAULT_LEAF_CERT_VALID_DAYS = 365;
export const DEFAULT_CA_CRL_VALID_DAYS = 7;
export const MAX_CERT_INPUT_BYTES = 131_072;
export const MAX_CRL_INPUT_BYTES = 1_048_576;
export const DEFAULT_MAX_SEAL_BYTES = 16 * 1024 * 1024;
export const DEFAULT_MAX_SEAL_ENVELOPE_BYTES =
  Math.ceil((DEFAULT_MAX_SEAL_BYTES * 4) / 3) + 4096;
export const DEFAULT_BADGE_CRL_MAX_JWS_LENGTH = 4 * 1024 * 1024;
export const DEFAULT_BADGE_CRL_VALID_SECONDS = 3600;

/**
 * Error codes emitted by `@deputy/core` cryptographic and codec primitives.
 * Extended incrementally as higher-level modules (`jws.ts`, `keystore.ts`, `pki.ts`) land.
 */
export const DEPUTY_ERROR_CODES = {
  CRYPTO_UNAVAILABLE: "CRYPTO_UNAVAILABLE",
  INVALID_ARGUMENT: "INVALID_ARGUMENT",
  INVALID_ENCODING: "INVALID_ENCODING",
  INVALID_KEY: "INVALID_KEY",
  INVALID_SIGNATURE: "INVALID_SIGNATURE",
  KEY_NOT_EXTRACTABLE: "KEY_NOT_EXTRACTABLE",
  DERIVE_FAILED: "DERIVE_FAILED",
  ENCRYPT_FAILED: "ENCRYPT_FAILED",
  DECRYPT_FAILED: "DECRYPT_FAILED",
  INVALID_JWS_FORMAT: "INVALID_JWS_FORMAT",
  INVALID_JWS_HEADER: "INVALID_JWS_HEADER",
  UNSUPPORTED_JWS_ALG: "UNSUPPORTED_JWS_ALG",
  INVALID_JWS_TYP: "INVALID_JWS_TYP",
  KID_MISMATCH: "KID_MISMATCH",
  INVALID_KEYSTORE_FORMAT: "INVALID_KEYSTORE_FORMAT",
  INVALID_CERT: "INVALID_CERT",
  UNTRUSTED_ROOT: "UNTRUSTED_ROOT",
  CERT_EXPIRED: "CERT_EXPIRED",
  CERT_NOT_YET_VALID: "CERT_NOT_YET_VALID",
  CERT_REVOKED: "CERT_REVOKED",
  INVALID_ROLE_PROFILE: "INVALID_ROLE_PROFILE",
  INVALID_CRL: "INVALID_CRL",
  CRL_EXPIRED: "CRL_EXPIRED",
  CRL_ROLLBACK: "CRL_ROLLBACK",
  INVALID_SEAL_FORMAT: "INVALID_SEAL_FORMAT",
  INVALID_BADGE: "INVALID_BADGE",
  BADGE_EXPIRED: "BADGE_EXPIRED",
  BADGE_NOT_YET_VALID: "BADGE_NOT_YET_VALID",
  BADGE_AUD_MISMATCH: "BADGE_AUD_MISMATCH",
  BADGE_ACTION_DENIED: "BADGE_ACTION_DENIED",
  BADGE_REVOKED: "BADGE_REVOKED",
  INVALID_BCRL: "INVALID_BCRL",
  BCRL_EXPIRED: "BCRL_EXPIRED",
  BCRL_ROLLBACK: "BCRL_ROLLBACK",
  INVALID_CHALLENGE: "INVALID_CHALLENGE",
  CHALLENGE_EXPIRED: "CHALLENGE_EXPIRED",
  INVALID_TRANSCRIPT: "INVALID_TRANSCRIPT",
  BODY_HASH_MISMATCH: "BODY_HASH_MISMATCH",
  INVALID_RECEIPT: "INVALID_RECEIPT",
  RECEIPT_CHAIN_BROKEN: "RECEIPT_CHAIN_BROKEN",
  RECEIPT_TRUNCATED: "RECEIPT_TRUNCATED",
  INVALID_DOC: "INVALID_DOC",
  DOC_HASH_MISMATCH: "DOC_HASH_MISMATCH",
} as const;
export type DeputyErrorCode =
  (typeof DEPUTY_ERROR_CODES)[keyof typeof DEPUTY_ERROR_CODES];

export class DeputyError extends Error {
  readonly code: DeputyErrorCode;

  constructor(code: DeputyErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "DeputyError";
    this.code = code;
  }
}

/**
 * `Uint8Array` backed strictly by an `ArrayBuffer` (never `SharedArrayBuffer`),
 * compatible with both `@types/node` and TS 5.9 DOM `BufferSource`.
 */
export type Bytes = Uint8Array<ArrayBuffer>;

/**
 * Minimal canonical RFC 7638 / RFC 7517 public JWK for NIST P-256 keys.
 * Deliberately excludes `d`, `use`, `alg`, `key_ops`, `ext`, and `kid`.
 */
export interface EcPublicJwk {
  readonly kty: "EC";
  readonly crv: "P-256";
  readonly x: string;
  readonly y: string;
}

export interface SigningKeyPair {
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
}

export interface EncryptionKeyPair {
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
}

/**
 * Binary AES-256-GCM output where `ciphertext` includes the trailing 16-byte auth tag.
 */
export interface EncryptedPayload {
  readonly iv: Bytes;
  readonly ciphertext: Bytes;
}

/**
 * Input shape accepted by `aesGcmDecrypt`, allowing any `Uint8Array` view.
 */
export interface EncryptedPayloadInput {
  readonly iv: Uint8Array;
  readonly ciphertext: Uint8Array;
}

export interface DirectionalSessionKeys {
  readonly reqKey: CryptoKey;
  readonly resKey: CryptoKey;
}

export type SessionRole = "deputy" | "station";

export interface KeyGenOptions {
  readonly extractable?: boolean;
}

export interface KeyImportOptions {
  readonly extractable?: boolean;
}

export type SymmetricCipherUsage = "encrypt" | "decrypt";

export interface DerivePasswordKeyOptions {
  readonly iterations?: number;
  readonly usages?: readonly SymmetricCipherUsage[];
}

export interface ComputeSessionSaltParams {
  readonly nonce: string;
  readonly stationEphemeralPub: CryptoKey;
  readonly deputyEphemeralPub: CryptoKey;
}

export interface DeriveSessionKeysParams {
  readonly ownPrivateKey: CryptoKey;
  readonly peerPublicKey: CryptoKey;
  readonly salt: Uint8Array;
  readonly role: SessionRole;
}

// ---------------------------------------------------------------------------
// Protocol artifact & JWS claim contracts (shared by Tier 1 items 3–6)
// All JWS timestamps are Unix epoch seconds (RFC 7519).
// ---------------------------------------------------------------------------

/**
 * Strict JWS protected header. Intentionally omits `jwk` and `jku` so
 * untrusted embedded keys cannot bypass pinned CA certificate validation.
 */
export interface JwsProtectedHeader {
  readonly alg: JwsAlgorithm;
  readonly typ: JwsType;
  readonly kid: string;
  readonly x5c?: readonly string[];
}

export interface KeystoreKdfParams {
  readonly alg: "PBKDF2";
  readonly hash: "SHA-256";
  readonly iterations: number;
  readonly salt: string;
}

export interface KeystoreCipherParams {
  readonly alg: "AES-GCM";
  readonly keyLength: 256;
  readonly iv: string;
  readonly tagLength: 128;
}

export interface KeystoreFile {
  readonly v: typeof DEPUTY_PROTOCOL_VERSION;
  readonly role: ActorRole;
  readonly purpose: KeyPurpose;
  readonly kid: string;
  readonly kdf: KeystoreKdfParams;
  readonly cipher: KeystoreCipherParams;
  readonly ciphertext: string;
}

export interface BadgeClaims {
  readonly v: typeof DEPUTY_PROTOCOL_VERSION;
  readonly jti: string;
  readonly iss: string;
  readonly sub: string;
  readonly aud: string;
  readonly actions: readonly string[];
  readonly iat: number;
  readonly nbf: number;
  readonly exp: number;
  readonly max_uses: number;
}

export interface BadgeCrlEntry {
  readonly jti: string;
  readonly revoked_at: number;
  readonly reason?: string;
}

export interface BadgeCrlClaims {
  readonly v: typeof DEPUTY_PROTOCOL_VERSION;
  readonly iss: string;
  readonly version: number;
  readonly issued_at: number;
  readonly expires_at: number;
  readonly revoked: readonly BadgeCrlEntry[];
}

export type SealedEnvelopeKind = "badge" | "file";

export interface SealedEnvelope {
  readonly v: typeof DEPUTY_PROTOCOL_VERSION;
  readonly kind: SealedEnvelopeKind;
  readonly recipient_kid: string;
  readonly sender_kid?: string;
  readonly epk: EcPublicJwk;
  readonly salt: string;
  readonly iv: string;
  readonly ciphertext: string;
}

export interface ChallengeClaims {
  readonly v: typeof DEPUTY_PROTOCOL_VERSION;
  readonly iss: string;
  readonly aud: string;
  readonly nonce: string;
  readonly epk: EcPublicJwk;
  readonly iat: number;
  readonly exp: number;
}

export interface AuditChallengeClaims {
  readonly v: typeof DEPUTY_PROTOCOL_VERSION;
  readonly iss: string;
  readonly nonce: string;
  readonly iat: number;
  readonly exp: number;
}

export interface PoPTranscriptClaims {
  readonly v: typeof DEPUTY_PROTOCOL_VERSION;
  readonly nonce: string;
  readonly s_eph_pub: EcPublicJwk;
  readonly d_eph_pub: EcPublicJwk;
  readonly station_kid: string;
  readonly badge_jti: string;
  readonly method: string;
  readonly path: string;
  readonly body_sha256: string;
  readonly iat: number;
}

export interface UseReceiptClaims {
  readonly v: typeof DEPUTY_PROTOCOL_VERSION;
  readonly seq: number;
  readonly prev_hash: string | null;
  readonly badge_jti: string;
  readonly sheriff_kid: string;
  readonly deputy_kid: string;
  readonly owner_account_id: string;
  readonly action: string;
  readonly method: string;
  readonly path: string;
  readonly body_sha256: string;
  readonly use_count: number;
  readonly iat: number;
}

export interface DetachedDocClaims {
  readonly v: typeof DEPUTY_PROTOCOL_VERSION;
  readonly iss: string;
  readonly sheriff_kid: string;
  readonly badge_jti: string;
  readonly action: string;
  readonly doc_sha256: string;
  readonly iat: number;
  readonly filename?: string;
  readonly mime_type?: string;
}
