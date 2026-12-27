/**
 * Compile-time negative type-safety safeguards (`pnpm typecheck`).
 *
 * GoogleTest analogy: compile-time death tests for TypeScript contracts.
 * If any signature below is accidentally loosened (e.g., making `aad` or
 * `expectedTyp` optional, allowing `jwk` in JWS headers, allowing `"ca"` as a
 * leaf cert role, or permitting caller-supplied GCM IVs), `tsc --noEmit` fails
 * immediately with `Unused '@ts-expect-error' directive`.
 *
 * Never executed at runtime (`.test-d.ts` suffix).
 */

import {
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  HKDF_INFO,
  JWS_TYPES,
  aesGcmDecrypt,
  aesGcmEncrypt,
  deriveSealKey,
  deriveSessionKeys,
  issueChallenge,
  issueIdentityCert,
  issueUseReceipt,
  sealData,
  signJws,
  verifyAndDecryptPopRequest,
  verifyBadge,
  verifyBadgeCrl,
  verifyCaCrl,
  verifyCertificate,
  verifyChallenge,
  verifyDocument,
  verifyJws,
} from "../../packages/core/src/index.ts";
import type {
  BadgeClaims,
  Bytes,
  ChallengeClaims,
  EcPublicJwk,
  EncryptedPayload,
  JwsProtectedHeader,
  KeystoreFile,
  PoPTranscriptClaims,
  VerifiedBadgeCrl,
  VerifiedCrl,
  UseReceiptClaims,
} from "../../packages/core/src/index.ts";

// Internal helpers must not leak from the package entrypoint
// @ts-expect-error parseJsonObjectStrict is internal and must not be re-exported
import type { parseJsonObjectStrict as _internalLeak } from "../../packages/core/src/index.ts";
void (0 as unknown as _internalLeak);

export function _verifyNegativeTypeContracts(
  key: CryptoKey,
  bytes: Bytes,
  sharedBytes: Uint8Array<ArrayBufferLike>,
  jws: string,
  certPem: string,
  pin: string,
  ks: KeystoreFile,
  vcrl: VerifiedCrl,
  err: DeputyError,
): void {
  // Protocol version literal & constant immutability
  // @ts-expect-error protocol version must stay literal 1
  const _badVersion: typeof DEPUTY_PROTOCOL_VERSION = 2;
  // @ts-expect-error JWS_TYPES must remain readonly
  JWS_TYPES.BADGE = "other+jws";
  // @ts-expect-error HKDF_INFO must remain readonly
  HKDF_INFO.SEAL = "OTHER";
  // @ts-expect-error DEPUTY_ERROR_CODES must remain readonly
  DEPUTY_ERROR_CODES.INVALID_KEY = "OTHER";
  void _badVersion;

  // DeputyError code safety
  // @ts-expect-error arbitrary strings cannot be used as DeputyErrorCode
  new DeputyError("NOT_A_REAL_CODE", "nope");
  // @ts-expect-error DeputyError.code must remain readonly
  err.code = DEPUTY_ERROR_CODES.INVALID_KEY;

  // JWS protected header & strict domain-separation contracts
  // @ts-expect-error jwk must be forbidden in JwsProtectedHeader
  const _hJwk: JwsProtectedHeader = { alg: "ES256", typ: JWS_TYPES.BADGE, kid: "k", jwk: {} };
  // @ts-expect-error jku must be forbidden in JwsProtectedHeader
  const _hJku: JwsProtectedHeader = { alg: "ES256", typ: JWS_TYPES.BADGE, kid: "k", jku: "https://evil" };
  // @ts-expect-error alg must allow only ES256
  const _hAlg: JwsProtectedHeader = { alg: "HS256", typ: JWS_TYPES.BADGE, kid: "k" };
  // @ts-expect-error typ must be one of JWS_TYPES
  const _hTyp: JwsProtectedHeader = { alg: "ES256", typ: "JWT", kid: "k" };
  void [_hJwk, _hJku, _hAlg, _hTyp];

  // @ts-expect-error signJws must reject non-object payloads
  void signJws("not-an-object", key, { typ: JWS_TYPES.BADGE, kid: "k" });
  // @ts-expect-error signJws must reject null payload
  void signJws(null, key, { typ: JWS_TYPES.BADGE, kid: "k" });
  // @ts-expect-error signJws must reject unknown typ
  void signJws({ ok: true }, key, { typ: "custom+jws", kid: "k" });
  // @ts-expect-error signJws must require typ and kid
  void signJws({ ok: true }, key, {});
  // @ts-expect-error x5c must be a string array, not a single string
  void signJws({ ok: true }, key, { typ: JWS_TYPES.BADGE, kid: "k", x5c: "AAAA" });

  // @ts-expect-error verifyJws must require expectedTyp (never optional)
  void verifyJws(jws, key, {});
  // @ts-expect-error verifyJws must reject arbitrary expectedTyp strings
  void verifyJws(jws, key, { expectedTyp: "JWT" });

  // AES-256-GCM mandatory AAD and no caller-supplied IV
  // @ts-expect-error aesGcmEncrypt requires mandatory aad parameter
  void aesGcmEncrypt(key, bytes);
  // @ts-expect-error aesGcmEncrypt must not accept caller-supplied IV argument
  void aesGcmEncrypt(key, bytes, bytes, bytes);
  // @ts-expect-error aesGcmDecrypt requires mandatory aad parameter
  void aesGcmDecrypt(key, { iv: bytes, ciphertext: bytes });
  // @ts-expect-error EncryptedPayload must preserve strict ArrayBuffer-backed Bytes
  const _badPayload: EncryptedPayload = { iv: sharedBytes, ciphertext: bytes };
  void _badPayload;

  // EcPublicJwk minimal shape
  // @ts-expect-error private parameter 'd' must be forbidden on EcPublicJwk
  const _privJwk: EcPublicJwk = { kty: "EC", crv: "P-256", x: "x", y: "y", d: "secret" };
  // @ts-expect-error curve must stay P-256
  const _badCurve: EcPublicJwk = { kty: "EC", crv: "P-384", x: "x", y: "y" };
  // @ts-expect-error kty must stay EC
  const _badKty: EcPublicJwk = { kty: "RSA", crv: "P-256", x: "x", y: "y" };
  void [_privJwk, _badCurve, _badKty];

  // Key derivation least-privilege literals
  // @ts-expect-error deriveSealKey usage must be encrypt | decrypt only
  void deriveSealKey(key, key, bytes, "sign");
  // @ts-expect-error deriveSessionKeys role must be deputy | station only
  void deriveSessionKeys({ ownPrivateKey: key, peerPublicKey: key, salt: bytes, role: "sheriff" });

  // Keystore readonly & algorithm literal enforcement
  // @ts-expect-error KeystoreFile fields must remain readonly
  ks.role = "deputy";
  // @ts-expect-error KeystoreFile kdf.alg must stay PBKDF2
  const _badKdf: KeystoreFile = { ...ks, kdf: { ...ks.kdf, alg: "scrypt" } };
  // @ts-expect-error KeystoreFile cipher.alg must stay AES-GCM
  const _badCipher: KeystoreFile = { ...ks, cipher: { ...ks.cipher, alg: "AES-CBC" } };
  // @ts-expect-error KeystoreFile cipher.keyLength must stay 256
  const _badLen: KeystoreFile = { ...ks, cipher: { ...ks.cipher, keyLength: 128 } };
  // @ts-expect-error KeystoreFile cipher.tagLength must stay 128
  const _badTag: KeystoreFile = { ...ks, cipher: { ...ks.cipher, tagLength: 96 } };
  void [_badKdf, _badCipher, _badLen, _badTag];

  // PKI LeafRole & KeyPurpose restrictions
  void issueIdentityCert({
    caCert: certPem,
    caPrivateKey: key,
    subjectPublicKey: key,
    commonName: "sub-ca",
    // @ts-expect-error CA role cannot be issued as an end-entity leaf certificate
    role: "ca",
    purpose: "sign",
  });
  void issueIdentityCert({
    caCert: certPem,
    caPrivateKey: key,
    subjectPublicKey: key,
    commonName: "bob",
    role: "deputy",
    // @ts-expect-error purpose must be sign | enc only
    purpose: "deriveBits",
  });
  void verifyCertificate({
    cert: certPem,
    rootCert: certPem,
    expectedRootFingerprint: pin,
    crl: "",
    minCrlNumber: 0,
    // @ts-expect-error verifyCertificate expectedRole must exclude ca
    expectedRole: "ca",
  });
  void verifyCertificate({
    cert: certPem,
    rootCert: certPem,
    expectedRootFingerprint: pin,
    crl: "",
    minCrlNumber: 0,
    // @ts-expect-error verifyCertificate expectedPurpose must be sign | enc only
    expectedPurpose: "encrypt",
  });
  // @ts-expect-error verifyCertificate requires crl or verifiedCrl (P1)
  void verifyCertificate({
    cert: certPem,
    rootCert: certPem,
    expectedRootFingerprint: pin,
    minCrlNumber: 0,
  });
  // @ts-expect-error verifyCertificate rejects passing both crl and verifiedCrl (P1)
  void verifyCertificate({
    cert: certPem,
    rootCert: certPem,
    expectedRootFingerprint: pin,
    crl: "",
    verifiedCrl: {} as VerifiedCrl,
    minCrlNumber: 0,
  });
  // @ts-expect-error verifyCaCrl requires minCrlNumber (P2)
  void verifyCaCrl({
    crl: "",
    rootCert: certPem,
    expectedRootFingerprint: pin,
  });
  void verifyCaCrl({
    crl: "",
    rootCert: certPem,
    expectedRootFingerprint: pin,
    // @ts-expect-error verifyCaCrl minCrlNumber must be a number (P2)
    minCrlNumber: "1",
  });
  // @ts-expect-error verifyCertificate(crl) requires minCrlNumber (P2)
  void verifyCertificate({
    cert: certPem,
    rootCert: certPem,
    expectedRootFingerprint: pin,
    crl: "",
  });
  // @ts-expect-error verifyCertificate(verifiedCrl) requires minCrlNumber (P2)
  void verifyCertificate({
    cert: certPem,
    rootCert: certPem,
    expectedRootFingerprint: pin,
    verifiedCrl: {} as VerifiedCrl,
  });
  void verifyCertificate({
    cert: certPem,
    rootCert: certPem,
    expectedRootFingerprint: pin,
    crl: "",
    // @ts-expect-error verifyCertificate(crl) minCrlNumber must be a number (P2)
    minCrlNumber: "1",
  });
  void verifyCertificate({
    cert: certPem,
    rootCert: certPem,
    expectedRootFingerprint: pin,
    verifiedCrl: {} as VerifiedCrl,
    // @ts-expect-error verifyCertificate(verifiedCrl) minCrlNumber must be a number (P2)
    minCrlNumber: "1",
  });
  // @ts-expect-error VerifiedCrl.rootFingerprint must remain readonly (P3)
  vcrl.rootFingerprint = pin;
  // @ts-expect-error VerifiedCrl must require rootFingerprint (P3)
  const _missingRootFp: VerifiedCrl = {
    crl: vcrl.crl,
    crlNumber: vcrl.crlNumber,
    thisUpdate: vcrl.thisUpdate,
    nextUpdate: vcrl.nextUpdate,
    revokedSerials: vcrl.revokedSerials,
  };
  void _missingRootFp;

  // Claim schema safety (required anti-substitution / version fields)
  // @ts-expect-error BadgeClaims requires single aud string
  const _badBadge: BadgeClaims = {
    v: 1,
    jti: "j",
    iss: "i",
    sub: "s",
    actions: ["a"],
    iat: 1,
    nbf: 1,
    exp: 2,
    max_uses: 1,
  };
  const _jwk: EcPublicJwk = { kty: "EC", crv: "P-256", x: "x", y: "y" };
  // @ts-expect-error PoPTranscriptClaims must bind badge_jti
  const _badTranscript: PoPTranscriptClaims = {
    v: 1,
    nonce: "n",
    s_eph_pub: _jwk,
    d_eph_pub: _jwk,
    station_kid: "st",
    method: "POST",
    path: "/submit",
    body_sha256: "h",
    iat: 1,
  };
  const _badReceipt: UseReceiptClaims = {
    // @ts-expect-error UseReceiptClaims version must stay literal 1
    v: 2,
    seq: 1,
    prev_hash: null,
    badge_jti: "j",
    sheriff_kid: "s",
    deputy_kid: "d",
    owner_account_id: "acct",
    action: "pay",
    method: "POST",
    path: "/pay",
    body_sha256: "h",
    use_count: 1,
    iat: 1,
  };
  void [_badBadge, _badTranscript, _badReceipt];

  // Sealed envelope kind restrictions
  // @ts-expect-error sealData kind must be badge | file only
  void sealData({ plaintext: bytes, kind: "receipt", recipientPublicKey: key });

  // Badge verification requires explicit aud, action, deputy kid, and verifiedBcrl
  // @ts-expect-error verifyBadge requires expectedAud and requiredAction
  void verifyBadge({
    badgeJws: jws,
    sheriffPublicKey: key,
    expectedDeputyKid: "d",
    verifiedBcrl: {} as VerifiedBadgeCrl,
  });
  // @ts-expect-error verifyBadge requires expectedDeputyKid (N1)
  void verifyBadge({
    badgeJws: jws,
    sheriffPublicKey: key,
    expectedAud: "st",
    requiredAction: "pay",
    verifiedBcrl: {} as VerifiedBadgeCrl,
  });
  // @ts-expect-error verifyBadge requires verifiedBcrl (N2)
  void verifyBadge({
    badgeJws: jws,
    sheriffPublicKey: key,
    expectedDeputyKid: "d",
    expectedAud: "st",
    requiredAction: "pay",
  });
  void verifyBadge({
    badgeJws: jws,
    sheriffPublicKey: key,
    // @ts-expect-error verifyBadge expectedDeputyKid must be a string (N1)
    expectedDeputyKid: 123,
    expectedAud: "st",
    requiredAction: "pay",
    verifiedBcrl: {} as VerifiedBadgeCrl,
  });
  // @ts-expect-error verifyBadgeCrl requires minVersion (N5)
  void verifyBadgeCrl({
    bcrlJws: jws,
    sheriffPublicKey: key,
  });
  void verifyBadgeCrl({
    bcrlJws: jws,
    sheriffPublicKey: key,
    // @ts-expect-error verifyBadgeCrl minVersion must be a number (N5)
    minVersion: "1",
  });

  // Challenge and PoP verification contracts (N6)
  // @ts-expect-error ChallengeClaims requires aud (N6)
  const _badChallenge: ChallengeClaims = {
    v: 1,
    iss: "st",
    nonce: "n",
    epk: _jwk,
    iat: 1,
    exp: 61,
  };
  void _badChallenge;
  // @ts-expect-error issueChallenge requires aud (N6)
  void issueChallenge({ stationPrivateKey: key, stationKid: "st" });
  // @ts-expect-error verifyChallenge requires expectedAud (N6)
  void verifyChallenge({ challengeJws: jws, stationPublicKey: key });
  // PoP transcript verification requires explicit request, badge, and challenge expiry bindings
  // @ts-expect-error verifyAndDecryptPopRequest requires nonce, station, badge, method, path, challengeExpiresAtMs, and ephemeral keys
  void verifyAndDecryptPopRequest({ transcriptJws: jws, deputySignPublicKey: key });
  // @ts-expect-error verifyAndDecryptPopRequest requires challengeExpiresAtMs (N6)
  void verifyAndDecryptPopRequest({
    transcriptJws: jws,
    encryptedBody: { iv: bytes, ciphertext: bytes },
    deputySignPublicKey: key,
    expectedNonce: "n",
    expectedStationKid: "st",
    expectedBadgeJti: "b",
    expectedMethod: "POST",
    expectedPath: "/pay",
    stationEphemeralPrivateKey: key,
    stationEphemeralPublicKey: key,
  });

  // Genesis receipt prev_hash must be string | null (never undefined)
  void issueUseReceipt({
    stationPrivateKey: key,
    stationKid: "st",
    seq: 1,
    // @ts-expect-error prevHash must be string | null
    prevHash: undefined,
    badgeJti: "b",
    sheriffKid: "s",
    deputyKid: "d",
    ownerAccountId: "acct",
    action: "pay",
    method: "POST",
    path: "/pay",
    bodySha256: "h",
    useCount: 1,
  });

  // Detached document verification requires exact documentBytes and key
  // @ts-expect-error verifyDocument requires documentBytes
  void verifyDocument({ docJws: jws, deputySignPublicKey: key });
}
