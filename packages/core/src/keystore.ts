/**
 * Encrypted `.key.json` keystore (pure WebCrypto, zero `node:*` imports).
 *
 * Format: PBKDF2-HMAC-SHA256 (min 600k iterations) -> AES-256-GCM over raw PKCS#8
 * bytes, with keystore metadata bound in AAD and a fresh random 12-byte IV.
 * File I/O with `0600` permissions lives in `@deputy/cli` so `@deputy/core`
 * stays runtime-portable (Node 24+/26 and browsers).
 */

import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  base64UrlToBytes,
  bytesToBase64Url,
  computeJwkThumbprint,
  derivePasswordKey,
  exportPrivateKeyPkcs8,
  importAgreementPrivateKeyPkcs8,
  importSigningPrivateKeyPkcs8,
  randomBytes,
  utf8Encode,
  zeroize,
} from "./crypto.ts";
import { parseJsonObjectStrict } from "./jws.ts";
import {
  ACTOR_ROLES,
  AES_GCM_IV_BYTES,
  AES_GCM_KEY_BITS,
  AES_GCM_TAG_BITS,
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  KEY_PURPOSES,
  MAX_PBKDF2_ITERATIONS,
  MIN_SALT_BYTES,
  PBKDF2_ITERATIONS,
  PBKDF2_SALT_BYTES,
} from "./types.ts";
import type {
  ActorRole,
  EncryptionKeyPair,
  KeyImportOptions,
  KeyPurpose,
  KeystoreFile,
  SigningKeyPair,
} from "./types.ts";

const ALLOWED_ROLES = new Set<string>(ACTOR_ROLES);
const ALLOWED_PURPOSES = new Set<string>(KEY_PURPOSES);
const ALLOWED_ROOT_KEYS = new Set([
  "v",
  "role",
  "purpose",
  "kid",
  "kdf",
  "cipher",
  "ciphertext",
]);
const ALLOWED_KDF_KEYS = new Set(["alg", "hash", "iterations", "salt"]);
const ALLOWED_CIPHER_KEYS = new Set(["alg", "keyLength", "iv", "tagLength"]);

const KEYSTORE_AAD_PREFIX = "DEPUTY:v1:KEYSTORE\n";
const MAX_KEYSTORE_JSON_LENGTH = 65_536;
const KID_RE = /^[\x21-\x7e]{1,128}$/;

export interface EncryptKeystoreParams {
  readonly keyPair: SigningKeyPair | EncryptionKeyPair;
  readonly role: ActorRole;
  readonly purpose: KeyPurpose;
  readonly password: string | Uint8Array;
  readonly iterations?: number;
}

export interface DecryptedKeystore {
  readonly role: ActorRole;
  readonly purpose: KeyPurpose;
  readonly kid: string;
  readonly privateKey: CryptoKey;
}

// ---------------------------------------------------------------------------
// Internal validation & AAD helpers
// ---------------------------------------------------------------------------

function failFormat(message: string, cause?: unknown): never {
  throw new DeputyError(
    DEPUTY_ERROR_CODES.INVALID_KEYSTORE_FORMAT,
    message,
    cause !== undefined ? { cause } : undefined,
  );
}

function assertExactKeys(
  obj: unknown,
  allowed: ReadonlySet<string>,
  label: string,
): Record<string, unknown> {
  if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
    failFormat(`${label} must be a plain object`);
  }
  const proto = Object.getPrototypeOf(obj);
  if (proto !== Object.prototype && proto !== null) {
    failFormat(`${label} must be a plain object`);
  }
  const record = obj as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length !== allowed.size) {
    failFormat(`${label} has missing or unexpected fields`);
  }
  for (const key of keys) {
    if (!allowed.has(key)) {
      failFormat(`${label} contains unexpected field: ${key}`);
    }
  }
  return record;
}

function assertRoleAndPurpose(
  role: unknown,
  purpose: unknown,
  errorCode: typeof DEPUTY_ERROR_CODES.INVALID_ARGUMENT | typeof DEPUTY_ERROR_CODES.INVALID_KEYSTORE_FORMAT,
): { role: ActorRole; purpose: KeyPurpose } {
  if (typeof role !== "string" || !ALLOWED_ROLES.has(role)) {
    throw new DeputyError(errorCode, `Invalid keystore role: ${String(role)}`);
  }
  if (typeof purpose !== "string" || !ALLOWED_PURPOSES.has(purpose)) {
    throw new DeputyError(
      errorCode,
      `Invalid keystore purpose: ${String(purpose)}`,
    );
  }
  // Role-minimal X.509 profile: only Deputies hold ECDH encryption keys
  if (purpose === "enc" && role !== "deputy") {
    throw new DeputyError(
      errorCode,
      `Role '${role}' must not hold an encryption keypair`,
    );
  }
  return { role: role as ActorRole, purpose: purpose as KeyPurpose };
}

function decodeKeystoreBytes(value: unknown, field: string) {
  if (typeof value !== "string" || value.length === 0) {
    failFormat(`Keystore field '${field}' must be a non-empty base64url string`);
  }
  try {
    return base64UrlToBytes(value);
  } catch (cause) {
    failFormat(`Keystore field '${field}' is not valid canonical base64url`, cause);
  }
}

/**
 * Builds deterministic AAD binding all non-IV keystore metadata.
 * `cipher.iv` is omitted because `aesGcmEncrypt` generates the IV internally,
 * and AES-GCM authenticates the IV natively via GHASH.
 */
function buildKeystoreAad(ks: Omit<KeystoreFile, "ciphertext">): Uint8Array {
  const canonical = JSON.stringify({
    v: ks.v,
    role: ks.role,
    purpose: ks.purpose,
    kid: ks.kid,
    kdf: {
      alg: ks.kdf.alg,
      hash: ks.kdf.hash,
      iterations: ks.kdf.iterations,
      salt: ks.kdf.salt,
    },
    cipher: {
      alg: ks.cipher.alg,
      keyLength: ks.cipher.keyLength,
      tagLength: ks.cipher.tagLength,
    },
  });
  return utf8Encode(KEYSTORE_AAD_PREFIX + canonical);
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Encrypts an extractable ECDSA (`sign`) or ECDH (`enc`) P-256 private key into
 * a `.key.json` `KeystoreFile`, zeroizing the plaintext PKCS#8 buffer on exit.
 */
export async function encryptKeystore(
  params: EncryptKeystoreParams,
): Promise<KeystoreFile> {
  const { role, purpose } = assertRoleAndPurpose(
    params.role,
    params.purpose,
    DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
  );
  const expectedAlg = purpose === "sign" ? "ECDSA" : "ECDH";
  if (
    params.keyPair.privateKey.algorithm.name !== expectedAlg ||
    params.keyPair.publicKey.algorithm.name !== expectedAlg
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      `Keypair algorithm must match purpose '${purpose}' (${expectedAlg})`,
    );
  }
  if (
    (params.keyPair.privateKey.algorithm as EcKeyAlgorithm).namedCurve !==
      "P-256" ||
    (params.keyPair.publicKey.algorithm as EcKeyAlgorithm).namedCurve !==
      "P-256"
  ) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_KEY,
      "Keypair curve must be P-256",
    );
  }
  if (!params.keyPair.privateKey.extractable) {
    throw new DeputyError(
      DEPUTY_ERROR_CODES.KEY_NOT_EXTRACTABLE,
      "Cannot export non-extractable private key",
    );
  }

  const iterations = params.iterations ?? PBKDF2_ITERATIONS;
  const saltBytes = randomBytes(PBKDF2_SALT_BYTES);
  const salt = bytesToBase64Url(saltBytes);
  const kid = await computeJwkThumbprint(params.keyPair.publicKey);

  // Derive first so invalid password/iterations fail before exporting PKCS#8
  const wrappingKey = await derivePasswordKey(params.password, saltBytes, {
    iterations,
    usages: ["encrypt"],
  });

  const pkcs8 = await exportPrivateKeyPkcs8(params.keyPair.privateKey);
  try {
    const metadata: Omit<KeystoreFile, "ciphertext"> = {
      v: DEPUTY_PROTOCOL_VERSION,
      role,
      purpose,
      kid,
      kdf: {
        alg: "PBKDF2",
        hash: "SHA-256",
        iterations,
        salt,
      },
      cipher: {
        alg: "AES-GCM",
        keyLength: AES_GCM_KEY_BITS,
        iv: "",
        tagLength: AES_GCM_TAG_BITS,
      },
    };
    const encrypted = await aesGcmEncrypt(
      wrappingKey,
      pkcs8,
      buildKeystoreAad(metadata),
    );
    return {
      ...metadata,
      cipher: {
        ...metadata.cipher,
        iv: bytesToBase64Url(encrypted.iv),
      },
      ciphertext: bytesToBase64Url(encrypted.ciphertext),
    };
  } finally {
    zeroize(pkcs8);
  }
}

/**
 * Validates, authenticates, and decrypts a `.key.json` keystore (object or raw
 * JSON string), importing the private key as non-extractable by default.
 */
export async function decryptKeystore(
  input: KeystoreFile | string,
  password: string | Uint8Array,
  options?: KeyImportOptions,
): Promise<DecryptedKeystore> {
  let raw: unknown = input;
  if (typeof input === "string") {
    if (input.length === 0 || input.length > MAX_KEYSTORE_JSON_LENGTH) {
      failFormat(
        `Keystore JSON length must be between 1 and ${MAX_KEYSTORE_JSON_LENGTH}`,
      );
    }
    try {
      raw = parseJsonObjectStrict(input);
    } catch (cause) {
      failFormat("Malformed keystore JSON", cause);
    }
  }

  const root = assertExactKeys(raw, ALLOWED_ROOT_KEYS, "Keystore");
  if (root.v !== DEPUTY_PROTOCOL_VERSION) {
    failFormat(`Unsupported keystore version: ${String(root.v)}`);
  }
  const { role, purpose } = assertRoleAndPurpose(
    root.role,
    root.purpose,
    DEPUTY_ERROR_CODES.INVALID_KEYSTORE_FORMAT,
  );
  if (typeof root.kid !== "string" || !KID_RE.test(root.kid)) {
    failFormat("Keystore 'kid' must be 1-128 printable ASCII characters");
  }

  const kdf = assertExactKeys(root.kdf, ALLOWED_KDF_KEYS, "Keystore kdf");
  if (kdf.alg !== "PBKDF2" || kdf.hash !== "SHA-256") {
    failFormat("Keystore KDF must be PBKDF2 with SHA-256");
  }
  if (
    typeof kdf.iterations !== "number" ||
    !Number.isSafeInteger(kdf.iterations) ||
    kdf.iterations < PBKDF2_ITERATIONS ||
    kdf.iterations > MAX_PBKDF2_ITERATIONS
  ) {
    failFormat(
      `Keystore kdf.iterations must be an integer between ${PBKDF2_ITERATIONS} and ${MAX_PBKDF2_ITERATIONS}`,
    );
  }
  const saltBytes = decodeKeystoreBytes(kdf.salt, "kdf.salt");
  if (saltBytes.byteLength < MIN_SALT_BYTES) {
    failFormat(`Keystore salt must be at least ${MIN_SALT_BYTES} bytes`);
  }

  const cipher = assertExactKeys(
    root.cipher,
    ALLOWED_CIPHER_KEYS,
    "Keystore cipher",
  );
  if (
    cipher.alg !== "AES-GCM" ||
    cipher.keyLength !== AES_GCM_KEY_BITS ||
    cipher.tagLength !== AES_GCM_TAG_BITS
  ) {
    failFormat("Keystore cipher must be AES-GCM 256-bit with 128-bit tag");
  }
  const ivBytes = decodeKeystoreBytes(cipher.iv, "cipher.iv");
  if (ivBytes.byteLength !== AES_GCM_IV_BYTES) {
    failFormat(`Keystore IV must be exactly ${AES_GCM_IV_BYTES} bytes`);
  }
  const ciphertextBytes = decodeKeystoreBytes(root.ciphertext, "ciphertext");
  if (ciphertextBytes.byteLength < AES_GCM_TAG_BITS / 8) {
    failFormat("Keystore ciphertext is truncated");
  }

  const wrappingKey = await derivePasswordKey(password, saltBytes, {
    iterations: kdf.iterations,
    usages: ["decrypt"],
  });

  const metadata: Omit<KeystoreFile, "ciphertext"> = {
    v: DEPUTY_PROTOCOL_VERSION,
    role,
    purpose,
    kid: root.kid,
    kdf: {
      alg: "PBKDF2",
      hash: "SHA-256",
      iterations: kdf.iterations,
      salt: kdf.salt as string,
    },
    cipher: {
      alg: "AES-GCM",
      keyLength: AES_GCM_KEY_BITS,
      iv: cipher.iv as string,
      tagLength: AES_GCM_TAG_BITS,
    },
  };

  const pkcs8 = await aesGcmDecrypt(
    wrappingKey,
    { iv: ivBytes, ciphertext: ciphertextBytes },
    buildKeystoreAad(metadata),
  );
  try {
    const privateKey =
      purpose === "sign"
        ? await importSigningPrivateKeyPkcs8(pkcs8, options)
        : await importAgreementPrivateKeyPkcs8(pkcs8, options);
    return { role, purpose, kid: root.kid, privateKey };
  } finally {
    zeroize(pkcs8);
  }
}
