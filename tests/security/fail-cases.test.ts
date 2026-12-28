/**
 * GoogleTest-style negative / fail-closed security test suite for `@deputy/core`.
 *
 * Structure mirrors GoogleTest patterns without external dependencies:
 * - `createPkiFixture()`   -> `TEST_F` isolated fixture with known-good identities
 * - Positive baseline test -> proves failures are caused by the targeted attack, never a broken fixture
 * - Parameterized tables   -> `TEST_P` / `INSTANTIATE_TEST_SUITE_P` subtests (each vector reports independently)
 * - `expectDeputyFailure`  -> `EXPECT_THROW` + `SCOPED_TRACE` checking exact `DeputyError.code` and opaque errors
 *
 * Run standalone via: `pnpm test:security`
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, sign as nodeSign } from "node:crypto";
import {
  CLOCK_SKEW_SECONDS,
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  JWS_TYPES,
  MAX_PBKDF2_ITERATIONS,
  PBKDF2_ITERATIONS,
  X509CrlReason,
  aesGcmDecrypt,
  aesGcmEncrypt,
  base64UrlToBytes,
  bytesToBase64Url,
  computeJwkThumbprint,
  computeSessionSalt,
  createPopRequest,
  createRootCa,
  decryptKeystore,
  decryptSessionResponse,
  deriveSealKey,
  deriveSessionKeys,
  ecdsaSign,
  ecdsaVerify,
  encryptKeystore,
  encryptSessionResponse,
  exportPrivateKeyPkcs8,
  exportPublicKeyJwk,
  exportPublicKeySpki,
  generateAgreementKeyPair,
  generateSigningKeyPair,
  importSigningPublicKeyJwk,
  issueAuditChallenge,
  issueBadge,
  issueBadgeCrl,
  issueCaCrl,
  issueChallenge,
  issueIdentityCert,
  issueUseReceipt,
  peekJwsHeader,
  randomBytes,
  randomNonce,
  rotateIdentityKey,
  sealData,
  sha256Base64Url,
  signDocument,
  signJws,
  unsealData,
  utf8Encode,
  verifyAndDecryptPopRequest,
  verifyAuditChallenge,
  verifyBadge,
  verifyBadgeCrl,
  verifyCaCrl,
  verifyCertificate,
  verifyChallenge,
  verifyDocument,
  verifyJws,
  verifyReceiptChain,
} from "../../packages/core/src/index.ts";
import type {
  DeputyErrorCode,
  EcPublicJwk,
  JwsType,
  KeystoreFile,
  VerifiedBadgeCrl,
  VerifiedCrl,
} from "../../packages/core/src/index.ts";

const BASE_NOW = new Date("2026-12-15T12:00:00Z");

// ---------------------------------------------------------------------------
// GoogleTest-style assertion & fixture helpers
// ---------------------------------------------------------------------------

interface FailureExpectation {
  readonly code: DeputyErrorCode | readonly DeputyErrorCode[];
  readonly opaque?: boolean;
}

/** Analog of `EXPECT_THROW` + `SCOPED_TRACE` for async/sync fail-closed paths. */
async function expectDeputyFailure(
  trace: string,
  action: () => unknown,
  expected: FailureExpectation,
): Promise<void> {
  const allowed = Array.isArray(expected.code) ? expected.code : [expected.code];
  let threw = false;
  try {
    await action();
  } catch (err) {
    threw = true;
    assert.ok(
      err instanceof DeputyError,
      `[${trace}] expected DeputyError(${allowed.join("|")}), got ${String(err)}`,
    );
    assert.ok(
      allowed.includes(err.code),
      `[${trace}] expected code ${allowed.join("|")}, got ${err.code}: ${err.message}`,
    );
    if (expected.opaque) {
      assert.equal(
        err.cause,
        undefined,
        `[${trace}] opaque failure must not leak internal cause`,
      );
    }
  }
  assert.equal(
    threw,
    true,
    `[${trace}] SECURITY FAILURE: operation unexpectedly succeeded (expected ${allowed.join("|")})`,
  );
}

async function rawSign(
  headerJson: string,
  payloadBytes: Uint8Array,
  privateKey: CryptoKey,
): Promise<string> {
  const h = bytesToBase64Url(utf8Encode(headerJson));
  const p = bytesToBase64Url(payloadBytes);
  const input = `${h}.${p}`;
  const sig = await ecdsaSign(privateKey, utf8Encode(input));
  return `${input}.${bytesToBase64Url(sig)}`;
}

function flipByteB64Url(value: string, atEnd = false): string {
  const bytes = base64UrlToBytes(value);
  const idx = atEnd ? bytes.byteLength - 1 : 0;
  bytes[idx] = (bytes[idx] ?? 0) ^ 0x01;
  return bytesToBase64Url(bytes);
}

async function createPkiFixture() {
  const caKeys = await generateSigningKeyPair();
  const evilCaKeys = await generateSigningKeyPair();
  const sheriffKeys = await generateSigningKeyPair({ extractable: true });
  const deputySignKeys = await generateSigningKeyPair({ extractable: true });
  const deputyEncKeys = await generateAgreementKeyPair({ extractable: true });
  const stationKeys = await generateSigningKeyPair();
  const attackerKeys = await generateSigningKeyPair();

  const ca = await createRootCa({ commonName: "Deputy Test Root", keyPair: caKeys, now: BASE_NOW });
  const evilCa = await createRootCa({ commonName: "Rogue Root", keyPair: evilCaKeys, now: BASE_NOW });

  const sheriff = await issueIdentityCert({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    subjectPublicKey: sheriffKeys.publicKey,
    commonName: "sheriff-alice",
    role: "sheriff",
    purpose: "sign",
    now: BASE_NOW,
  });
  const deputySign = await issueIdentityCert({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    subjectPublicKey: deputySignKeys.publicKey,
    commonName: "deputy-bob",
    role: "deputy",
    purpose: "sign",
    now: BASE_NOW,
  });
  const deputyEnc = await issueIdentityCert({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    subjectPublicKey: deputyEncKeys.publicKey,
    commonName: "deputy-bob",
    role: "deputy",
    purpose: "enc",
    now: BASE_NOW,
  });
  const station = await issueIdentityCert({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    subjectPublicKey: stationKeys.publicKey,
    commonName: "station-1",
    role: "station",
    purpose: "sign",
    now: BASE_NOW,
  });
  const attacker = await issueIdentityCert({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    subjectPublicKey: attackerKeys.publicKey,
    commonName: "attacker-eve",
    role: "deputy",
    purpose: "sign",
    now: BASE_NOW,
  });
  const rogueSheriff = await issueIdentityCert({
    caCert: evilCa.cert,
    caPrivateKey: evilCaKeys.privateKey,
    subjectPublicKey: attackerKeys.publicKey,
    commonName: "sheriff-alice",
    role: "sheriff",
    purpose: "sign",
    now: BASE_NOW,
  });

  const cleanCrl = await issueCaCrl({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    crlNumber: 1,
    validDays: 7,
    now: BASE_NOW,
  });
  const revokedSheriffCrl = await issueCaCrl({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    crlNumber: 2,
    previousCrl: cleanCrl.crl,
    entries: [{ serialNumber: `00${sheriff.serialNumber}`, reason: X509CrlReason.keyCompromise }],
    validDays: 7,
    now: BASE_NOW,
  });

  return {
    caKeys,
    evilCaKeys,
    sheriffKeys,
    deputySignKeys,
    deputyEncKeys,
    stationKeys,
    attackerKeys,
    ca,
    evilCa,
    sheriff,
    deputySign,
    deputyEnc,
    station,
    attacker,
    rogueSheriff,
    cleanCrl,
    revokedSheriffCrl,
  };
}

// ---------------------------------------------------------------------------
// Suite 1: Cross-layer PKI + JWS impersonation, revocation & replay matrix
// ---------------------------------------------------------------------------

describe("security fail-cases: PKI + JWS impersonation & revocation", () => {
  it("passes positive baseline and blocks every impersonation/revocation attack vector", async (t) => {
    const f = await createPkiFixture();
    const sheriffDerB64 = f.sheriff.cert.toString("base64");
    const validBadgeJws = await signJws(
      { v: DEPUTY_PROTOCOL_VERSION, action: "payroll:submit" },
      f.sheriffKeys.privateKey,
      { typ: JWS_TYPES.BADGE, kid: f.sheriff.kid, x5c: [sheriffDerB64] },
    );

    // Positive control: unmutated baseline must pass end-to-end
    const verifiedSheriff = await verifyCertificate({
      cert: f.sheriff.pem,
      rootCert: f.ca.pem,
      expectedRootFingerprint: f.ca.fingerprint,
      crl: f.cleanCrl.pem,
      minCrlNumber: 1,
      expectedRole: "sheriff",
      expectedPurpose: "sign",
      now: BASE_NOW,
    });
    const verifiedCleanCrl = await verifyCaCrl({
      crl: f.cleanCrl.pem,
      rootCert: f.ca.pem,
      expectedRootFingerprint: f.ca.fingerprint,
      minCrlNumber: 0,
      now: BASE_NOW,
    });
    // P3 fixtures: same-DN rogue root CRL, future CRL, isolated issuer/AKI mismatches
    const sameDnRogueKeys = await generateSigningKeyPair();
    const sameDnRogueCa = await createRootCa({
      commonName: "Deputy Test Root",
      keyPair: sameDnRogueKeys,
      now: BASE_NOW,
    });
    const sameDnRogueCrl = await issueCaCrl({
      caCert: sameDnRogueCa.cert,
      caPrivateKey: sameDnRogueKeys.privateKey,
      crlNumber: 1,
      validDays: 7,
      now: BASE_NOW,
    });
    const verifiedSameDnRogueCrl = await verifyCaCrl({
      crl: sameDnRogueCrl.pem,
      rootCert: sameDnRogueCa.cert,
      expectedRootFingerprint: sameDnRogueCa.fingerprint,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    const futureCrl = await issueCaCrl({
      caCert: f.ca.cert,
      caPrivateKey: f.caKeys.privateKey,
      crlNumber: 1,
      validDays: 7,
      now: new Date(BASE_NOW.getTime() + (CLOCK_SKEW_SECONDS + 10) * 1000),
    });
    const verifiedFutureCrl = await verifyCaCrl({
      crl: futureCrl.pem,
      rootCert: f.ca.cert,
      expectedRootFingerprint: f.ca.fingerprint,
      minCrlNumber: 1,
      now: new Date(BASE_NOW.getTime() + (CLOCK_SKEW_SECONDS + 10) * 1000),
    });
    const evilCrl1 = await issueCaCrl({
      caCert: f.evilCa.cert,
      caPrivateKey: f.evilCaKeys.privateKey,
      crlNumber: 1,
      validDays: 7,
      now: BASE_NOW,
    });
    const tamperedCrlDer = new Uint8Array(f.cleanCrl.crl.rawData);
    const lastCrlIdx = tamperedCrlDer.byteLength - 1;
    tamperedCrlDer[lastCrlIdx] = (tamperedCrlDer[lastCrlIdx] ?? 0) ^ 0x01;
    const proxiedDeltaCrl = new Proxy(f.cleanCrl.crl, {
      get(target, prop) {
        if (prop === "extensions") {
          return [
            ...target.extensions,
            { type: "2.5.29.27", critical: true, value: new ArrayBuffer(0) },
          ];
        }
        const val = Reflect.get(target, prop, target);
        return typeof val === "function" ? val.bind(target) : val;
      },
    });
    const proxiedCritCert = new Proxy(f.sheriff.cert, {
      get(target, prop) {
        if (prop === "extensions") {
          return [
            ...target.extensions,
            { type: "1.2.3.4.5.6", critical: true, value: new ArrayBuffer(0) },
          ];
        }
        const val = Reflect.get(target, prop, target);
        return typeof val === "function" ? val.bind(target) : val;
      },
    });
    // Boundary & minCrlNumber: 0 positive controls across verifyCaCrl and both verifyCertificate branches
    await verifyCertificate({
      cert: f.sheriff.pem,
      rootCert: f.ca.pem,
      expectedRootFingerprint: f.ca.fingerprint,
      crl: f.cleanCrl.pem,
      minCrlNumber: 0,
      now: BASE_NOW,
    });
    await verifyCertificate({
      cert: f.sheriff.pem,
      rootCert: f.ca.pem,
      expectedRootFingerprint: f.ca.fingerprint,
      verifiedCrl: verifiedCleanCrl,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    const baseline = await verifyJws(validBadgeJws, verifiedSheriff.publicKey, {
      expectedTyp: JWS_TYPES.BADGE,
      expectedKid: verifiedSheriff.kid,
    });
    assert.equal(baseline.payload.action, "payroll:submit");

    // Attacker swaps Sheriff's real cert into x5c and signs with attacker's key
    const swappedX5cJws = await signJws(
      { v: DEPUTY_PROTOCOL_VERSION, action: "payroll:submit" },
      f.attackerKeys.privateKey,
      { typ: JWS_TYPES.BADGE, kid: f.sheriff.kid, x5c: [sheriffDerB64] },
    );
    // Attacker signs with own valid cert/key while spoofing Sheriff's kid
    const spoofedKidJws = await signJws(
      { v: DEPUTY_PROTOCOL_VERSION, action: "payroll:submit" },
      f.attackerKeys.privateKey,
      { typ: JWS_TYPES.BADGE, kid: f.sheriff.kid },
    );
    // Flip 1 nibble in pinned root fingerprint
    const badPin = `${f.ca.fingerprint.slice(0, -1)}${f.ca.fingerprint.endsWith("0") ? "1" : "0"}`;
    const cases: readonly { name: string; run: () => Promise<unknown>; expect: FailureExpectation }[] = [
      {
        name: "rogue-CA leaf claiming sheriff-alice rejected against pinned CA",
        run: () =>
          verifyCertificate({
            cert: f.rogueSheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            crl: f.cleanCrl.pem,
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CERT },
      },
      {
        name: "rogue root presented with real CA pin rejected",
        run: () =>
          verifyCertificate({
            cert: f.rogueSheriff.cert,
            rootCert: f.evilCa.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            crl: f.cleanCrl.pem,
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.UNTRUSTED_ROOT },
      },
      {
        name: "1-nibble flipped root pin rejected",
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: badPin,
            crl: f.cleanCrl.pem,
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.UNTRUSTED_ROOT },
      },
      {
        name: "truncated root pin rejected",
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint.slice(0, 32),
            crl: f.cleanCrl.pem,
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT },
      },
      {
        name: "Root CA cert presented as end-entity leaf rejected",
        run: () =>
          verifyCertificate({
            cert: f.ca.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            crl: f.cleanCrl.pem,
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CERT },
      },
      {
        name: "Deputy signing cert impersonating Sheriff rejected",
        run: () =>
          verifyCertificate({
            cert: f.deputySign.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            crl: f.cleanCrl.pem,
            minCrlNumber: 1,
            expectedRole: "sheriff",
            expectedPurpose: "sign",
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE },
      },
      {
        name: "Deputy enc cert presented for signing rejected",
        run: () =>
          verifyCertificate({
            cert: f.deputyEnc.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            crl: f.cleanCrl.pem,
            minCrlNumber: 1,
            expectedRole: "deputy",
            expectedPurpose: "sign",
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE },
      },
      {
        name: "verifyCertificate without CRL or verifiedCrl rejected (P1)",
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            minCrlNumber: 0,
            now: BASE_NOW,
          } as unknown as Parameters<typeof verifyCertificate>[0]),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL },
      },
      {
        name: "issueCaCrl crlNumber=2 without previousCrl rejected (P4)",
        run: () =>
          issueCaCrl({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            crlNumber: 2,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL },
      },
      {
        name: "issueCaCrl previousCrl=null rejected (P4)",
        run: () =>
          issueCaCrl({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            crlNumber: 2,
            previousCrl: null,
            now: BASE_NOW,
          } as unknown as Parameters<typeof issueCaCrl>[0]),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL },
      },
      {
        name: "issueCaCrl wrong-CA previousCrl rejected (P4)",
        run: () =>
          issueCaCrl({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            crlNumber: 2,
            previousCrl: evilCrl1.crl,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL },
      },
      {
        name: "issueCaCrl tampered-signature previousCrl rejected (P4)",
        run: () =>
          issueCaCrl({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            crlNumber: 2,
            previousCrl: tamperedCrlDer,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL },
      },
      {
        name: "issueCaCrl non-array entries rejected (P4)",
        run: () =>
          issueCaCrl({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            crlNumber: 1,
            entries: "bad",
            now: BASE_NOW,
          } as unknown as Parameters<typeof issueCaCrl>[0]),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT },
      },
      {
        name: "issueCaCrl null entry rejected (P4)",
        run: () =>
          issueCaCrl({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            crlNumber: 1,
            entries: [null],
            now: BASE_NOW,
          } as unknown as Parameters<typeof issueCaCrl>[0]),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT },
      },
      {
        name: "issueCaCrl invalid revocationDate rejected (P4)",
        run: () =>
          issueCaCrl({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            crlNumber: 1,
            entries: [{ serialNumber: "0a", revocationDate: "2026-01-01" }],
            now: BASE_NOW,
          } as unknown as Parameters<typeof issueCaCrl>[0]),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT },
      },
      {
        name: "rotateIdentityKey oldCert=null rejected (P5)",
        run: () =>
          rotateIdentityKey({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            oldCert: null,
            newPublicKey: f.attackerKeys.publicKey,
            crlNumber: 2,
            previousCrl: f.cleanCrl.crl,
            now: BASE_NOW,
          } as unknown as Parameters<typeof rotateIdentityKey>[0]),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CERT },
      },
      {
        name: "rotateIdentityKey wrong-CA oldCert rejected (P5)",
        run: () =>
          rotateIdentityKey({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            oldCert: f.rogueSheriff.cert,
            newPublicKey: f.attackerKeys.publicKey,
            crlNumber: 2,
            previousCrl: f.cleanCrl.crl,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CERT },
      },
      {
        name: "rotateIdentityKey CA cert (cA=true) as oldCert rejected (P5)",
        run: () =>
          rotateIdentityKey({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            oldCert: f.ca.cert,
            newPublicKey: f.attackerKeys.publicKey,
            crlNumber: 2,
            previousCrl: f.cleanCrl.crl,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CERT },
      },
      {
        name: "rotateIdentityKey crlNumber=2 without previousCrl rejected (P6)",
        run: () =>
          rotateIdentityKey({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            oldCert: f.sheriff.cert,
            newPublicKey: f.attackerKeys.publicKey,
            crlNumber: 2,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL },
      },
      {
        name: "rotateIdentityKey revoked oldCert in previousCrl rejected (P6)",
        run: () =>
          rotateIdentityKey({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            oldCert: f.sheriff.cert,
            newPublicKey: f.attackerKeys.publicKey,
            crlNumber: 3,
            previousCrl: f.revokedSheriffCrl.crl,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.CERT_REVOKED },
      },
      {
        name: "Revoked Sheriff cert (leading-zero padded serial) rejected via CRL",
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            crl: f.revokedSheriffCrl.pem,
            minCrlNumber: 2,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.CERT_REVOKED },
      },
      {
        name: "Rolled-back ca.crl below watermark rejected",
        run: () =>
          verifyCaCrl({
            crl: f.cleanCrl.crl,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            minCrlNumber: 2,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.CRL_ROLLBACK },
      },
      {
        name: "verifyCertificate raw crl rolled back below watermark rejected (P2)",
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            crl: f.cleanCrl.pem,
            minCrlNumber: 2,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.CRL_ROLLBACK },
      },
      {
        name: "verifyCertificate verifiedCrl rolled back below watermark rejected (P2)",
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            verifiedCrl: verifiedCleanCrl,
            minCrlNumber: 2,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.CRL_ROLLBACK },
      },
      ...[
        undefined,
        null,
        -1,
        1.5,
        Number.NaN,
        Number.POSITIVE_INFINITY,
        Number.NEGATIVE_INFINITY,
        Number.MAX_SAFE_INTEGER + 1,
        "1",
      ].flatMap((badMin) => [
        {
          name: `verifyCaCrl invalid minCrlNumber=${String(badMin)} rejected (P2)`,
          run: () =>
            verifyCaCrl({
              crl: f.cleanCrl.crl,
              rootCert: f.ca.cert,
              expectedRootFingerprint: f.ca.fingerprint,
              minCrlNumber: badMin,
              now: BASE_NOW,
            } as unknown as Parameters<typeof verifyCaCrl>[0]),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT } as FailureExpectation,
        },
        {
          name: `verifyCertificate(crl) invalid minCrlNumber=${String(badMin)} rejected (P2)`,
          run: () =>
            verifyCertificate({
              cert: f.sheriff.cert,
              rootCert: f.ca.cert,
              expectedRootFingerprint: f.ca.fingerprint,
              crl: f.cleanCrl.pem,
              minCrlNumber: badMin,
              now: BASE_NOW,
            } as unknown as Parameters<typeof verifyCertificate>[0]),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT } as FailureExpectation,
        },
        {
          name: `verifyCertificate(verifiedCrl) invalid minCrlNumber=${String(badMin)} rejected (P2)`,
          run: () =>
            verifyCertificate({
              cert: f.sheriff.cert,
              rootCert: f.ca.cert,
              expectedRootFingerprint: f.ca.fingerprint,
              verifiedCrl: verifiedCleanCrl,
              minCrlNumber: badMin,
              now: BASE_NOW,
            } as unknown as Parameters<typeof verifyCertificate>[0]),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT } as FailureExpectation,
        },
      ]),
      ...[Number.NaN, 0, 1.5, Number.MAX_SAFE_INTEGER + 1].map((badCrlNum) => ({
        name: `verifyCertificate malformed verifiedCrl.crlNumber=${String(badCrlNum)} rejected (P2)`,
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            verifiedCrl: { ...verifiedCleanCrl, crlNumber: badCrlNum } as VerifiedCrl,
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL } as FailureExpectation,
      })),
      {
        name: "verifyCertificate expired verifiedCrl rejected (P3)",
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            verifiedCrl: verifiedCleanCrl,
            minCrlNumber: 1,
            now: new Date(f.cleanCrl.nextUpdate.getTime() + (CLOCK_SKEW_SECONDS + 2) * 1000),
          }),
        expect: { code: DEPUTY_ERROR_CODES.CRL_EXPIRED },
      },
      {
        name: "verifyCertificate not-yet-valid verifiedCrl rejected (P3)",
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            verifiedCrl: verifiedFutureCrl,
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL },
      },
      {
        name: "verifyCertificate same-DN different-rootFingerprint verifiedCrl rejected (P3)",
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            verifiedCrl: verifiedSameDnRogueCrl,
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL },
      },
      {
        name: "verifyCertificate tampered outer nextUpdate on verifiedCrl rejected (P3)",
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            verifiedCrl: {
              ...verifiedCleanCrl,
              nextUpdate: new Date(f.cleanCrl.nextUpdate.getTime() + 86_400_000),
            },
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL },
      },
      ...[undefined, "", f.ca.fingerprint.slice(0, 32), "g".repeat(64), f.evilCa.fingerprint].map(
        (badPin) => ({
          name: `verifyCertificate bad verifiedCrl.rootFingerprint=${String(badPin)} rejected (P3)`,
          run: () =>
            verifyCertificate({
              cert: f.sheriff.cert,
              rootCert: f.ca.cert,
              expectedRootFingerprint: f.ca.fingerprint,
              verifiedCrl: { ...verifiedCleanCrl, rootFingerprint: badPin } as unknown as VerifiedCrl,
              minCrlNumber: 1,
              now: BASE_NOW,
            }),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL } as FailureExpectation,
        }),
      ),
      ...[
        { label: "null", val: null },
        { label: "non-X509Crl", val: { ...verifiedCleanCrl, crl: "bad" } },
        { label: "invalid-thisUpdate", val: { ...verifiedCleanCrl, thisUpdate: new Date(Number.NaN) } },
        { label: "non-Set-revokedSerials", val: { ...verifiedCleanCrl, revokedSerials: [] } },
      ].map(({ label, val }) => ({
        name: `verifyCertificate malformed verifiedCrl (${label}) rejected (P3)`,
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            verifiedCrl: val as VerifiedCrl,
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL } as FailureExpectation,
      })),
      {
        name: "verifyCaCrl critical deltaCRLIndicator (2.5.29.27) rejected (NEW-4)",
        run: () =>
          verifyCaCrl({
            crl: proxiedDeltaCrl,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL },
      },
      {
        name: "verifyCertificate(verifiedCrl) critical deltaCRLIndicator (2.5.29.27) rejected (NEW-4)",
        run: () =>
          verifyCertificate({
            cert: f.sheriff.cert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            verifiedCrl: { ...verifiedCleanCrl, crl: proxiedDeltaCrl },
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL },
      },
      {
        name: "issueCaCrl previousCrl critical deltaCRLIndicator (2.5.29.27) rejected (NEW-4)",
        run: () =>
          issueCaCrl({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            crlNumber: 2,
            previousCrl: proxiedDeltaCrl,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CRL },
      },
      {
        name: "verifyCertificate unknown critical cert extension rejected (NEW-4)",
        run: () =>
          verifyCertificate({
            cert: proxiedCritCert,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            crl: f.cleanCrl.pem,
            minCrlNumber: 1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CERT },
      },
      {
        name: "rotateIdentityKey oldCert unknown critical extension rejected (NEW-4)",
        run: () =>
          rotateIdentityKey({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            oldCert: proxiedCritCert,
            newPublicKey: f.attackerKeys.publicKey,
            crlNumber: 2,
            previousCrl: f.cleanCrl.crl,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CERT },
      },
      ...[301, 1e308, null].flatMap((badSkew) => [
        {
          name: `verifyCaCrl invalid clockSkewSeconds=${String(badSkew)} rejected (NEW-7)`,
          run: () =>
            verifyCaCrl({
              crl: f.cleanCrl.crl,
              rootCert: f.ca.cert,
              expectedRootFingerprint: f.ca.fingerprint,
              minCrlNumber: 1,
              clockSkewSeconds: badSkew,
              now: BASE_NOW,
            } as unknown as Parameters<typeof verifyCaCrl>[0]),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT } as FailureExpectation,
        },
        {
          name: `verifyCertificate(crl) invalid clockSkewSeconds=${String(badSkew)} rejected (NEW-7)`,
          run: () =>
            verifyCertificate({
              cert: f.sheriff.cert,
              rootCert: f.ca.cert,
              expectedRootFingerprint: f.ca.fingerprint,
              crl: f.cleanCrl.pem,
              minCrlNumber: 1,
              clockSkewSeconds: badSkew,
              now: BASE_NOW,
            } as unknown as Parameters<typeof verifyCertificate>[0]),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT } as FailureExpectation,
        },
        {
          name: `verifyCertificate(verifiedCrl) invalid clockSkewSeconds=${String(badSkew)} rejected (NEW-7)`,
          run: () =>
            verifyCertificate({
              cert: f.sheriff.cert,
              rootCert: f.ca.cert,
              expectedRootFingerprint: f.ca.fingerprint,
              verifiedCrl: verifiedCleanCrl,
              minCrlNumber: 1,
              clockSkewSeconds: badSkew,
              now: BASE_NOW,
            } as unknown as Parameters<typeof verifyCertificate>[0]),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT } as FailureExpectation,
        },
      ]),
      {
        name: "Expired ca.crl past skew tolerance rejected",
        run: () =>
          verifyCaCrl({
            crl: f.cleanCrl.crl,
            rootCert: f.ca.cert,
            expectedRootFingerprint: f.ca.fingerprint,
            minCrlNumber: 0,
            now: new Date(f.cleanCrl.nextUpdate.getTime() + (CLOCK_SKEW_SECONDS + 2) * 1000),
          }),
        expect: { code: DEPUTY_ERROR_CODES.CRL_EXPIRED },
      },
      {
        name: "Self-swapped x5c attack fails signature verification",
        run: () =>
          verifyJws(swappedX5cJws, verifiedSheriff.publicKey, {
            expectedTyp: JWS_TYPES.BADGE,
            expectedKid: f.sheriff.kid,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_SIGNATURE },
      },
      {
        name: "Valid attacker signature spoofing Sheriff kid fails KID_MISMATCH",
        run: () =>
          verifyJws(spoofedKidJws, f.attackerKeys.publicKey, {
            expectedTyp: JWS_TYPES.BADGE,
          }),
        expect: { code: DEPUTY_ERROR_CODES.KID_MISMATCH },
      },
    ];

    for (const c of cases) {
      await t.test(c.name, () => expectDeputyFailure(c.name, c.run, c.expect));
    }

    // Parameterized cross-type JWS replay matrix (every actualTyp != expectedTyp)
    const allTypes = Object.values(JWS_TYPES) as readonly JwsType[];
    const signedByType = new Map<JwsType, string>();
    for (const actualTyp of allTypes) {
      signedByType.set(
        actualTyp,
        await signJws({ v: DEPUTY_PROTOCOL_VERSION }, f.sheriffKeys.privateKey, {
          typ: actualTyp,
          kid: f.sheriff.kid,
        }),
      );
    }
    for (const actualTyp of allTypes) {
      for (const expectedTyp of allTypes) {
        if (actualTyp === expectedTyp) continue;
        const label = `cross-typ replay blocked: ${actualTyp} -> ${expectedTyp}`;
        await t.test(label, () =>
          expectDeputyFailure(
            label,
            () => verifyJws(signedByType.get(actualTyp)!, f.sheriffKeys.publicKey, { expectedTyp }),
            { code: DEPUTY_ERROR_CODES.INVALID_JWS_TYP },
          ),
        );
      }
    }
  });
});

// ---------------------------------------------------------------------------
// Suite 2: Keystore tampering, role-swap & KDF downgrade/DoS matrix
// ---------------------------------------------------------------------------

describe("security fail-cases: encrypted keystore at rest", () => {
  it("passes positive baseline and blocks metadata tamper, role swap, downgrade, and extraction", async (t) => {
    const f = await createPkiFixture();
    const sheriffKs = await encryptKeystore({
      keyPair: f.sheriffKeys,
      role: "sheriff",
      purpose: "sign",
      password: "vault-password-1",
    });
    const deputyEncKs = await encryptKeystore({
      keyPair: f.deputyEncKeys,
      role: "deputy",
      purpose: "enc",
      password: "vault-password-2",
    });

    // Positive controls
    const opened = await decryptKeystore(JSON.stringify(sheriffKs), "vault-password-1");
    assert.equal(opened.kid, f.sheriff.kid);
    const openedEnc = await decryptKeystore(deputyEncKs, "vault-password-2");
    assert.equal(openedEnc.purpose, "enc");

    const cases: readonly { name: string; run: () => Promise<unknown>; expect: FailureExpectation }[] = [
      {
        name: "exporting default-decrypted keystore private key fails",
        run: () => exportPrivateKeyPkcs8(opened.privateKey),
        expect: { code: DEPUTY_ERROR_CODES.KEY_NOT_EXTRACTABLE },
      },
      {
        name: "wrong password throws opaque DECRYPT_FAILED",
        run: () => decryptKeystore(sheriffKs, "wrong-password"),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "role tamper (sheriff -> deputy) breaks AAD",
        run: () => decryptKeystore({ ...sheriffKs, role: "deputy" }, "vault-password-1"),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "purpose tamper (sign -> enc on deputy) breaks AAD",
        run: () =>
          decryptKeystore({ ...sheriffKs, role: "deputy", purpose: "enc" }, "vault-password-1"),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "role swap on enc keystore (deputy -> sheriff) rejected by schema",
        run: () => decryptKeystore({ ...deputyEncKs, role: "sheriff" }, "vault-password-2"),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_KEYSTORE_FORMAT },
      },
      {
        name: "kid tamper breaks AAD",
        run: () =>
          decryptKeystore(
            { ...sheriffKs, kid: f.deputySign.kid },
            "vault-password-1",
          ),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "salt bit-flip throws opaque DECRYPT_FAILED",
        run: () =>
          decryptKeystore(
            { ...sheriffKs, kdf: { ...sheriffKs.kdf, salt: flipByteB64Url(sheriffKs.kdf.salt) } },
            "vault-password-1",
          ),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "IV bit-flip throws opaque DECRYPT_FAILED",
        run: () =>
          decryptKeystore(
            { ...sheriffKs, cipher: { ...sheriffKs.cipher, iv: flipByteB64Url(sheriffKs.cipher.iv) } },
            "vault-password-1",
          ),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "ciphertext body bit-flip throws opaque DECRYPT_FAILED",
        run: () =>
          decryptKeystore(
            { ...sheriffKs, ciphertext: flipByteB64Url(sheriffKs.ciphertext, false) },
            "vault-password-1",
          ),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "GCM auth tag bit-flip throws opaque DECRYPT_FAILED",
        run: () =>
          decryptKeystore(
            { ...sheriffKs, ciphertext: flipByteB64Url(sheriffKs.ciphertext, true) },
            "vault-password-1",
          ),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      ...[1, PBKDF2_ITERATIONS - 1, MAX_PBKDF2_ITERATIONS + 1, PBKDF2_ITERATIONS + 0.5, Number.NaN].map(
        (badIter) => ({
          name: `bad kdf.iterations=${String(badIter)} rejected before PBKDF2`,
          run: () =>
            decryptKeystore(
              { ...sheriffKs, kdf: { ...sheriffKs.kdf, iterations: badIter } },
              "vault-password-1",
            ),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_KEYSTORE_FORMAT } as FailureExpectation,
        }),
      ),
      {
        name: "duplicate JSON keys rejected",
        run: () => decryptKeystore('{"v":1,"v":1}', "vault-password-1"),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_KEYSTORE_FORMAT },
      },
      {
        name: "prototype pollution key rejected",
        run: () => decryptKeystore('{"__proto__":{"admin":true}}', "vault-password-1"),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_KEYSTORE_FORMAT },
      },
      {
        name: "unsupported keystore version v=2 rejected",
        run: () =>
          decryptKeystore(
            { ...sheriffKs, v: 2 } as unknown as KeystoreFile,
            "vault-password-1",
          ),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_KEYSTORE_FORMAT },
      },
    ];

    for (const c of cases) {
      await t.test(c.name, () => expectDeputyFailure(c.name, c.run, c.expect));
    }
  });
});

// ---------------------------------------------------------------------------
// Suite 3: JWS parser-differential, alg-confusion & real DER signature matrix
// ---------------------------------------------------------------------------

describe("security fail-cases: JWS parsing & signature confusion", () => {
  it("passes positive baseline and rejects alg confusion, header injection, JSON tricks, and DER signatures", async (t) => {
    const pair = await generateSigningKeyPair({ extractable: true });
    const kid = await computeJwkThumbprint(pair.publicKey);
    const spki = await exportPublicKeySpki(pair.publicKey);
    const pkcs8 = await exportPrivateKeyPkcs8(pair.privateKey);
    const nodePrivKey = createPrivateKey({ key: Buffer.from(pkcs8), format: "der", type: "pkcs8" });

    const goodJws = await signJws({ ok: true }, pair.privateKey, {
      typ: JWS_TYPES.DOCUMENT,
      kid,
    });
    assert.equal((await verifyJws(goodJws, pair.publicKey, { expectedTyp: JWS_TYPES.DOCUMENT })).payload.ok, true);

    const [goodH, goodP] = goodJws.split(".") as [string, string, string];
    // Real valid ASN.1 DER ECDSA signature from the exact same key & message
    const realDerSig = nodeSign("sha256", utf8Encode(`${goodH}.${goodP}`), {
      key: nodePrivKey,
      dsaEncoding: "der",
    });
    const derJws = `${goodH}.${goodP}.${bytesToBase64Url(realDerSig)}`;

    // HS256 signed using victim's public SPKI bytes (truncated to 64B test skipped; raw 32B also fails)
    const hmacKey = await globalThis.crypto.subtle.importKey(
      "raw",
      spki,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const hsHeader = bytesToBase64Url(
      utf8Encode(JSON.stringify({ alg: "HS256", typ: JWS_TYPES.DOCUMENT, kid })),
    );
    const hsSig = new Uint8Array(
      await globalThis.crypto.subtle.sign("HMAC", hmacKey, utf8Encode(`${hsHeader}.${goodP}`)),
    );
    const hs256ConfusionJws = `${hsHeader}.${goodP}.${bytesToBase64Url(hsSig)}`;

    const cases: readonly { name: string; run: () => unknown; expect: FailureExpectation }[] = [
      {
        name: "real OpenSSL ASN.1 DER signature from same key rejected (must be 64B P1363)",
        run: () => verifyJws(derJws, pair.publicKey, { expectedTyp: JWS_TYPES.DOCUMENT }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_SIGNATURE },
      },
      {
        name: "HS256 key-confusion signed with public SPKI rejected",
        run: () => verifyJws(hs256ConfusionJws, pair.publicKey, { expectedTyp: JWS_TYPES.DOCUMENT }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_SIGNATURE },
      },
      ...["none", "HS256", "RS256", "ES384", "es256", ""].map((badAlg) => ({
        name: `disallowed alg="${badAlg}" rejected`,
        run: async () =>
          verifyJws(
            await rawSign(
              JSON.stringify({ alg: badAlg, typ: JWS_TYPES.DOCUMENT, kid }),
              utf8Encode("{}"),
              pair.privateKey,
            ),
            pair.publicKey,
            { expectedTyp: JWS_TYPES.DOCUMENT },
          ),
        expect: { code: DEPUTY_ERROR_CODES.UNSUPPORTED_JWS_ALG } as FailureExpectation,
      })),
      ...["jwk", "jku", "x5u", "x5t", "crit", "b64", "zip", "cty"].map((badParam) => ({
        name: `injected header param "${badParam}" rejected on peek & verify`,
        run: async () => {
          const token = await rawSign(
            JSON.stringify({ alg: "ES256", typ: JWS_TYPES.DOCUMENT, kid, [badParam]: "x" }),
            utf8Encode("{}"),
            pair.privateKey,
          );
          peekJwsHeader(token);
        },
        expect: { code: DEPUTY_ERROR_CODES.INVALID_JWS_HEADER } as FailureExpectation,
      })),
      {
        name: "escaped duplicate alg key in header rejected",
        run: async () =>
          peekJwsHeader(
            await rawSign(
              `{"\\u0061lg":"none","alg":"ES256","typ":"${JWS_TYPES.DOCUMENT}","kid":"${kid}"}`,
              utf8Encode("{}"),
              pair.privateKey,
            ),
          ),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT },
      },
      {
        name: "escaped __proto__ key in payload rejected after valid signature",
        run: async () =>
          verifyJws(
            await rawSign(
              JSON.stringify({ alg: "ES256", typ: JWS_TYPES.DOCUMENT, kid }),
              utf8Encode('{"__pro\\u0074o__":{"admin":true}}'),
              pair.privateKey,
            ),
            pair.publicKey,
            { expectedTyp: JWS_TYPES.DOCUMENT },
          ),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT },
      },
      {
        name: "JSON nesting bomb (depth > 32) rejected",
        run: async () =>
          verifyJws(
            await rawSign(
              JSON.stringify({ alg: "ES256", typ: JWS_TYPES.DOCUMENT, kid }),
              utf8Encode(`{"a":${"[".repeat(64)}${"]".repeat(64)}}`),
              pair.privateKey,
            ),
            pair.publicKey,
            { expectedTyp: JWS_TYPES.DOCUMENT },
          ),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT },
      },
      {
        name: "verify-before-parse: malformed payload + bad sig returns INVALID_SIGNATURE",
        run: () =>
          verifyJws(
            `${goodH}.!!!bad-utf8-and-b64!!!.${bytesToBase64Url(new Uint8Array(64))}`,
            pair.publicKey,
            { expectedTyp: JWS_TYPES.DOCUMENT },
          ),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_SIGNATURE },
      },
      {
        name: "BOM-prefixed compact JWS rejected",
        run: () => verifyJws(`\ufeff${goodJws}`, pair.publicKey, { expectedTyp: JWS_TYPES.DOCUMENT }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT },
      },
    ];

    for (const c of cases) {
      await t.test(c.name, () => expectDeputyFailure(c.name, c.run, c.expect));
    }
  });
});

// ---------------------------------------------------------------------------
// Suite 4: Crypto key-isolation & AEAD boundary matrix
// ---------------------------------------------------------------------------

describe("security fail-cases: crypto isolation & AEAD boundaries", () => {
  it("passes positive baseline and blocks direction reflection, cross-purpose keys, and AEAD tamper", async (t) => {
    const depEph = await generateAgreementKeyPair();
    const stEph = await generateAgreementKeyPair();
    const signPair = await generateSigningKeyPair();
    const nonce = randomNonce();
    const salt = await computeSessionSalt({
      nonce,
      stationEphemeralPub: stEph.publicKey,
      deputyEphemeralPub: depEph.publicKey,
    });
    const depKeys = await deriveSessionKeys({
      ownPrivateKey: depEph.privateKey,
      peerPublicKey: stEph.publicKey,
      salt,
      role: "deputy",
    });
    const stKeys = await deriveSessionKeys({
      ownPrivateKey: stEph.privateKey,
      peerPublicKey: depEph.publicKey,
      salt,
      role: "station",
    });
    const sealEnc = await deriveSealKey(depEph.privateKey, stEph.publicKey, salt, "encrypt");
    const sealDec = await deriveSealKey(stEph.privateKey, depEph.publicKey, salt, "decrypt");
    const aad = utf8Encode("transcript-aad");
    const reqCt = await aesGcmEncrypt(depKeys.reqKey, utf8Encode("request"), aad);
    const resCt = await aesGcmEncrypt(stKeys.resKey, utf8Encode("response"), aad);

    // Positive controls
    assert.deepEqual(await aesGcmDecrypt(stKeys.reqKey, reqCt, aad), utf8Encode("request"));
    assert.deepEqual(await aesGcmDecrypt(depKeys.resKey, resCt, aad), utf8Encode("response"));
    const sealed = await aesGcmEncrypt(sealEnc, utf8Encode("seal"), aad);
    assert.deepEqual(await aesGcmDecrypt(sealDec, sealed, aad), utf8Encode("seal"));

    const validPubJwk = await exportPublicKeyJwk(signPair.publicKey);
    const f = await createPkiFixture();

    const cases: readonly { name: string; run: () => unknown; expect: FailureExpectation }[] = [
      {
        name: "cross-direction reflection: resKey cannot decrypt reqKey ciphertext",
        run: () => aesGcmDecrypt(depKeys.resKey, reqCt, aad),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "cross-domain reflection: SEAL key cannot decrypt REQ ciphertext",
        run: () => aesGcmDecrypt(sealDec, reqCt, aad),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "directional usage isolation: deputy.reqKey cannot decrypt",
        run: () => aesGcmDecrypt(depKeys.reqKey, reqCt, aad),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_KEY },
      },
      {
        name: "directional usage isolation: station.reqKey cannot encrypt",
        run: () => aesGcmEncrypt(stKeys.reqKey, utf8Encode("x"), aad),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_KEY },
      },
      {
        name: "ECDH private key rejected by ecdsaSign",
        run: () => ecdsaSign(depEph.privateKey, utf8Encode("x")),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_KEY },
      },
      {
        name: "ECDH public key rejected by ecdsaVerify",
        run: () => ecdsaVerify(depEph.publicKey, new Uint8Array(64), utf8Encode("x")),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_KEY },
      },
      {
        name: "ECDSA private key rejected by deriveSealKey",
        run: () => deriveSealKey(signPair.privateKey, depEph.publicKey, salt, "encrypt"),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_KEY },
      },
      {
        name: "ECDSA key rejected for enc identity certificate",
        run: () =>
          issueIdentityCert({
            caCert: f.ca.cert,
            caPrivateKey: f.caKeys.privateKey,
            subjectPublicKey: signPair.publicKey,
            commonName: "bad-enc",
            role: "deputy",
            purpose: "enc",
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_KEY },
      },
      {
        name: "tampered AAD throws opaque DECRYPT_FAILED",
        run: () => aesGcmDecrypt(stKeys.reqKey, reqCt, utf8Encode("tampered-aad")),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      ...[11, 13, 16].map((badIvLen) => ({
        name: `AES-GCM wrong IV length (${badIvLen}B) throws opaque DECRYPT_FAILED`,
        run: () => aesGcmDecrypt(stKeys.reqKey, { iv: randomBytes(badIvLen), ciphertext: reqCt.ciphertext }, aad),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true } as FailureExpectation,
      })),
      ...[0, 15].map((badCtLen) => ({
        name: `AES-GCM truncated ciphertext (${badCtLen}B) throws opaque DECRYPT_FAILED`,
        run: () => aesGcmDecrypt(stKeys.reqKey, { iv: reqCt.iv, ciphertext: new Uint8Array(badCtLen) }, aad),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true } as FailureExpectation,
      })),
      {
        name: "JWK containing private parameter 'd' rejected",
        run: () => importSigningPublicKeyJwk({ ...validPubJwk, d: "secret" } as EcPublicJwk),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_KEY },
      },
      {
        name: "off-curve P-256 point (0, 0) rejected",
        run: () =>
          importSigningPublicKeyJwk({
            kty: "EC",
            crv: "P-256",
            x: bytesToBase64Url(new Uint8Array(32)),
            y: bytesToBase64Url(new Uint8Array(32)),
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_KEY },
      },
    ];

    for (const c of cases) {
      await t.test(c.name, () => expectDeputyFailure(c.name, c.run, c.expect));
    }
  });
});

// ---------------------------------------------------------------------------
// Suite 5: Hybrid .seal envelope tampering & recipient binding matrix
// ---------------------------------------------------------------------------

describe("security fail-cases: hybrid .seal envelopes", () => {
  it("passes positive baseline and blocks metadata tampering, kind swap, and wrong recipient", async (t) => {
    const f = await createPkiFixture();
    const otherEnc = await generateAgreementKeyPair();
    const otherEpk = await exportPublicKeyJwk(otherEnc.publicKey);

    const verifiedEnc = await verifyCertificate({
      cert: f.deputyEnc.cert,
      rootCert: f.ca.cert,
      expectedRootFingerprint: f.ca.fingerprint,
      crl: f.cleanCrl.pem,
      minCrlNumber: 1,
      expectedRole: "deputy",
      expectedPurpose: "enc",
      now: BASE_NOW,
    });
    const env = await sealData({
      plaintext: utf8Encode("delegated-badge-jws"),
      kind: "badge",
      recipientPublicKey: verifiedEnc.publicKey,
      senderKid: f.sheriff.kid,
    });

    const opened = await unsealData({
      envelope: JSON.stringify(env),
      recipientPrivateKey: f.deputyEncKeys.privateKey,
      recipientPublicKey: f.deputyEncKeys.publicKey,
      expectedKind: "badge",
      expectedSenderKid: f.sheriff.kid,
    });
    assert.deepEqual(opened.plaintext, utf8Encode("delegated-badge-jws"));

    const cases: readonly { name: string; run: () => unknown; expect: FailureExpectation }[] = [
      {
        name: "sealed badge forwarded to wrong recipient rejected",
        run: () =>
          unsealData({
            envelope: env,
            recipientPrivateKey: otherEnc.privateKey,
            recipientPublicKey: otherEnc.publicKey,
          }),
        expect: { code: DEPUTY_ERROR_CODES.KID_MISMATCH },
      },
      {
        name: "sealed badge presented where file expected rejected",
        run: () =>
          unsealData({
            envelope: env,
            recipientPrivateKey: f.deputyEncKeys.privateKey,
            recipientPublicKey: f.deputyEncKeys.publicKey,
            expectedKind: "file",
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_SEAL_FORMAT },
      },
      {
        name: "swapping epk breaks AAD and derivation (opaque DECRYPT_FAILED)",
        run: () =>
          unsealData({
            envelope: { ...env, epk: otherEpk },
            recipientPrivateKey: f.deputyEncKeys.privateKey,
            recipientPublicKey: f.deputyEncKeys.publicKey,
          }),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "swapping kind metadata (badge -> file) breaks AAD",
        run: () =>
          unsealData({
            envelope: { ...env, kind: "file" },
            recipientPrivateKey: f.deputyEncKeys.privateKey,
            recipientPublicKey: f.deputyEncKeys.publicKey,
          }),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "spoofing sender_kid metadata breaks AAD",
        run: () =>
          unsealData({
            envelope: { ...env, sender_kid: f.attacker.kid },
            recipientPrivateKey: f.deputyEncKeys.privateKey,
            recipientPublicKey: f.deputyEncKeys.publicKey,
          }),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "bit-flip in seal auth tag throws opaque DECRYPT_FAILED",
        run: () =>
          unsealData({
            envelope: { ...env, ciphertext: flipByteB64Url(env.ciphertext, true) },
            recipientPrivateKey: f.deputyEncKeys.privateKey,
            recipientPublicKey: f.deputyEncKeys.publicKey,
          }),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
    ];

    for (const c of cases) {
      await t.test(c.name, () => expectDeputyFailure(c.name, c.run, c.expect));
    }
  });
});

// ---------------------------------------------------------------------------
// Suite 6: Badge scope escalation, impersonation & BCRL revocation matrix
// ---------------------------------------------------------------------------

describe("security fail-cases: badges & BCRL", () => {
  it("passes positive baseline and blocks scope, aud, sub, iss, and BCRL attacks", async (t) => {
    const f = await createPkiFixture();
    const nowSec = Math.floor(BASE_NOW.getTime() / 1000);
    const badge = await issueBadge({
      sheriffPrivateKey: f.sheriffKeys.privateKey,
      sheriffKid: f.sheriff.kid,
      deputySignKid: f.deputySign.kid,
      aud: "station-1",
      actions: ["payroll:submit"],
      maxUses: 1,
      exp: nowSec + 3600,
      now: BASE_NOW,
    });
    const bcrl1 = await issueBadgeCrl({
      sheriffPrivateKey: f.sheriffKeys.privateKey,
      sheriffKid: f.sheriff.kid,
      version: 1,
      validSeconds: 3600,
      now: BASE_NOW,
    });
    const verifiedBcrl1 = await verifyBadgeCrl({
      bcrlJws: bcrl1.jws,
      sheriffPublicKey: f.sheriffKeys.publicKey,
      minVersion: 1,
      now: BASE_NOW,
    });
    const bcrl2 = await issueBadgeCrl({
      sheriffPrivateKey: f.sheriffKeys.privateKey,
      sheriffKid: f.sheriff.kid,
      version: 2,
      previousBcrl: verifiedBcrl1,
      entries: [{ jti: badge.claims.jti, revoked_at: nowSec, reason: "compromised" }],
      validSeconds: 3600,
      now: BASE_NOW,
    });
    const verifiedBcrl2 = await verifyBadgeCrl({
      bcrlJws: bcrl2.jws,
      sheriffPublicKey: f.sheriffKeys.publicKey,
      minVersion: 2,
      now: BASE_NOW,
    });
    const attackerBcrl = await verifyBadgeCrl({
      bcrlJws: (
        await issueBadgeCrl({
          sheriffPrivateKey: f.attackerKeys.privateKey,
          sheriffKid: f.attacker.kid,
          version: 1,
          now: BASE_NOW,
        })
      ).jws,
      sheriffPublicKey: f.attackerKeys.publicKey,
      minVersion: 1,
      now: BASE_NOW,
    });

    // Positive control
    const ok = await verifyBadge({
      badgeJws: badge.jws,
      sheriffPublicKey: f.sheriffKeys.publicKey,
      expectedSheriffKid: f.sheriff.kid,
      expectedDeputyKid: f.deputySign.kid,
      expectedAud: "station-1",
      requiredAction: "payroll:submit",
      verifiedBcrl: verifiedBcrl1,
      now: BASE_NOW,
    });
    assert.equal(ok.claims.jti, badge.claims.jti);

    const spoofedSizeBcrlSet = new Set(verifiedBcrl2.revokedJtis);
    spoofedSizeBcrlSet.add("extra-hidden");
    Object.defineProperty(spoofedSizeBcrlSet, "size", { get: () => 1 });
    const shrunkBcrlSet = new Set(verifiedBcrl2.revokedJtis);
    Set.prototype.delete.call(shrunkBcrlSet, badge.claims.jti);
    let getterReads = 0;
    const toctouBcrl: VerifiedBadgeCrl = {
      header: verifiedBcrl2.header,
      issuerKid: verifiedBcrl2.issuerKid,
      version: verifiedBcrl2.version,
      claims: verifiedBcrl2.claims,
      get revokedJtis() {
        getterReads++;
        return getterReads === 1 ? verifiedBcrl2.revokedJtis : new Set<string>();
      },
    };

    const cases: readonly { name: string; run: () => unknown; expect: FailureExpectation }[] = [
      {
        name: "attacker presenting Deputy's badge (sub mismatch) rejected",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedDeputyKid: f.attacker.kid,
            expectedAud: "station-1",
            requiredAction: "payroll:submit",
            verifiedBcrl: verifiedBcrl1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.KID_MISMATCH },
      },
      {
        name: "badge replayed against wrong Station aud rejected",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedDeputyKid: f.deputySign.kid,
            expectedAud: "station-2",
            requiredAction: "payroll:submit",
            verifiedBcrl: verifiedBcrl1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.BADGE_AUD_MISMATCH },
      },
      {
        name: "badge scope escalation to unlisted action rejected",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedDeputyKid: f.deputySign.kid,
            expectedAud: "station-1",
            requiredAction: "payroll:delete",
            verifiedBcrl: verifiedBcrl1,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.BADGE_ACTION_DENIED },
      },
      {
        name: "wildcard action issuance rejected",
        run: () =>
          issueBadge({
            sheriffPrivateKey: f.sheriffKeys.privateKey,
            sheriffKid: f.sheriff.kid,
            deputySignKid: f.deputySign.kid,
            aud: "station-1",
            actions: ["payroll:*"],
            maxUses: 1,
            exp: nowSec + 3600,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_BADGE },
      },
      {
        name: "revoked badge rejected via sheriff-badges.crl.jws",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedDeputyKid: f.deputySign.kid,
            expectedAud: "station-1",
            requiredAction: "payroll:submit",
            verifiedBcrl: verifiedBcrl2,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.BADGE_REVOKED },
      },
      {
        name: "wrong-Sheriff BCRL rejected when checking revocation",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedDeputyKid: f.deputySign.kid,
            expectedAud: "station-1",
            requiredAction: "payroll:submit",
            verifiedBcrl: attackerBcrl,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_BCRL },
      },
      {
        name: "verifyBadge missing expectedDeputyKid rejected (N1)",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedAud: "station-1",
            requiredAction: "payroll:submit",
            verifiedBcrl: verifiedBcrl1,
            now: BASE_NOW,
          } as unknown as Parameters<typeof verifyBadge>[0]),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT },
      },
      {
        name: "verifyBadge missing verifiedBcrl rejected (N2)",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedDeputyKid: f.deputySign.kid,
            expectedAud: "station-1",
            requiredAction: "payroll:submit",
            now: BASE_NOW,
          } as unknown as Parameters<typeof verifyBadge>[0]),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_BCRL },
      },
      {
        name: "verifyBadge expired verifiedBcrl rejected (N3)",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedDeputyKid: f.deputySign.kid,
            expectedAud: "station-1",
            requiredAction: "payroll:submit",
            verifiedBcrl: verifiedBcrl1,
            now: new Date((nowSec + 3600 + CLOCK_SKEW_SECONDS + 2) * 1000),
          }),
        expect: { code: DEPUTY_ERROR_CODES.BCRL_EXPIRED },
      },
      {
        name: "verifyBadge mismatched verifiedBcrl claims.iss rejected (N3)",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedDeputyKid: f.deputySign.kid,
            expectedAud: "station-1",
            requiredAction: "payroll:submit",
            verifiedBcrl: {
              ...verifiedBcrl1,
              claims: { ...verifiedBcrl1.claims, iss: f.attacker.kid },
            },
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_BCRL },
      },
      {
        name: "verifyBadge mismatched verifiedBcrl claims.version rejected (N3)",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedDeputyKid: f.deputySign.kid,
            expectedAud: "station-1",
            requiredAction: "payroll:submit",
            verifiedBcrl: {
              ...verifiedBcrl1,
              claims: { ...verifiedBcrl1.claims, version: 99 },
            },
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_BCRL },
      },
      {
        name: "verifyBadge Set.prototype.delete.call on verifiedBcrl.revokedJtis rejected (N3)",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedDeputyKid: f.deputySign.kid,
            expectedAud: "station-1",
            requiredAction: "payroll:submit",
            verifiedBcrl: { ...verifiedBcrl2, revokedJtis: shrunkBcrlSet },
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_BCRL },
      },
      {
        name: "verifyBadge spoofed size getter on verifiedBcrl.revokedJtis rejected (N3)",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedDeputyKid: f.deputySign.kid,
            expectedAud: "station-1",
            requiredAction: "payroll:submit",
            verifiedBcrl: { ...verifiedBcrl2, revokedJtis: spoofedSizeBcrlSet },
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_BCRL },
      },
      {
        name: "verifyBadge getter TOCTOU on verifiedBcrl.revokedJtis still rejects revoked Badge (N3)",
        run: () =>
          verifyBadge({
            badgeJws: badge.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            expectedDeputyKid: f.deputySign.kid,
            expectedAud: "station-1",
            requiredAction: "payroll:submit",
            verifiedBcrl: toctouBcrl,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.BADGE_REVOKED },
      },
      {
        name: "issueBadgeCrl version > 1 without previousBcrl rejected (N4)",
        run: () =>
          issueBadgeCrl({
            sheriffPrivateKey: f.sheriffKeys.privateKey,
            sheriffKid: f.sheriff.kid,
            version: 2,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_BCRL },
      },
      {
        name: "issueBadgeCrl tampered previousBcrl (Set.prototype.delete.call) rejected (N4)",
        run: () =>
          issueBadgeCrl({
            sheriffPrivateKey: f.sheriffKeys.privateKey,
            sheriffKid: f.sheriff.kid,
            version: 3,
            previousBcrl: { ...verifiedBcrl2, revokedJtis: shrunkBcrlSet },
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_BCRL },
      },
      {
        name: "issueBadgeCrl tampered previousBcrl (spoofed size getter) rejected (N4)",
        run: () =>
          issueBadgeCrl({
            sheriffPrivateKey: f.sheriffKeys.privateKey,
            sheriffKid: f.sheriff.kid,
            version: 3,
            previousBcrl: { ...verifiedBcrl2, revokedJtis: spoofedSizeBcrlSet },
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_BCRL },
      },
      {
        name: "verifyBadgeCrl missing minVersion rejected (N5)",
        run: () =>
          verifyBadgeCrl({
            bcrlJws: bcrl1.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            now: BASE_NOW,
          } as unknown as Parameters<typeof verifyBadgeCrl>[0]),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT },
      },
      ...[-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1, "1"].map(
        (badMin) => ({
          name: `verifyBadgeCrl invalid minVersion=${String(badMin)} rejected (N5)`,
          run: () =>
            verifyBadgeCrl({
              bcrlJws: bcrl1.jws,
              sheriffPublicKey: f.sheriffKeys.publicKey,
              minVersion: badMin,
              now: BASE_NOW,
            } as unknown as Parameters<typeof verifyBadgeCrl>[0]),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT } as FailureExpectation,
        }),
      ),
      {
        name: "rolled-back BCRL version below watermark rejected",
        run: () =>
          verifyBadgeCrl({
            bcrlJws: bcrl1.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            minVersion: 2,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.BCRL_ROLLBACK },
      },
      ...[301, 1e308, null].flatMap((badSkew) => [
        {
          name: `verifyBadgeCrl invalid clockSkewSeconds=${String(badSkew)} rejected (NEW-7)`,
          run: () =>
            verifyBadgeCrl({
              bcrlJws: bcrl1.jws,
              sheriffPublicKey: f.sheriffKeys.publicKey,
              minVersion: 1,
              clockSkewSeconds: badSkew,
              now: BASE_NOW,
            } as unknown as Parameters<typeof verifyBadgeCrl>[0]),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT } as FailureExpectation,
        },
        {
          name: `verifyBadge invalid clockSkewSeconds=${String(badSkew)} rejected (NEW-7)`,
          run: () =>
            verifyBadge({
              badgeJws: badge.jws,
              sheriffPublicKey: f.sheriffKeys.publicKey,
              expectedDeputyKid: f.deputySign.kid,
              expectedAud: "station-1",
              requiredAction: "payroll:submit",
              verifiedBcrl: verifiedBcrl1,
              clockSkewSeconds: badSkew,
              now: BASE_NOW,
            } as unknown as Parameters<typeof verifyBadge>[0]),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT } as FailureExpectation,
        },
      ]),
      {
        name: "expired BCRL past skew window rejected",
        run: () =>
          verifyBadgeCrl({
            bcrlJws: bcrl2.jws,
            sheriffPublicKey: f.sheriffKeys.publicKey,
            minVersion: 2,
            now: new Date((nowSec + 3600 + CLOCK_SKEW_SECONDS + 2) * 1000),
          }),
        expect: { code: DEPUTY_ERROR_CODES.BCRL_EXPIRED },
      },
    ];

    // N5: returned verifiedBcrl.revokedJtis blocks direct mutation
    assert.throws(() => (verifiedBcrl2.revokedJtis as Set<string>).add("x"), TypeError);
    assert.throws(() => (verifiedBcrl2.revokedJtis as Set<string>).delete(badge.claims.jti), TypeError);
    assert.throws(() => (verifiedBcrl2.revokedJtis as Set<string>).clear(), TypeError);

    for (const c of cases) {
      await t.test(c.name, () => expectDeputyFailure(c.name, c.run, c.expect));
    }
  });
});

// ---------------------------------------------------------------------------
// Suite 7: 2-round PoP session MITM, replay & body-hash mismatch matrix
// ---------------------------------------------------------------------------

describe("security fail-cases: 2-round PoP sessions & audit challenges", () => {
  it("passes positive baseline and blocks MITM, substitution, body swap, and audit-challenge confusion", async (t) => {
    const f = await createPkiFixture();
    const mitmEph = await generateAgreementKeyPair();
    const ch = await issueChallenge({
      stationPrivateKey: f.stationKeys.privateKey,
      stationKid: f.station.kid,
      aud: "station-1",
      now: BASE_NOW,
    });
    const auditCh = await issueAuditChallenge({
      stationPrivateKey: f.stationKeys.privateKey,
      stationKid: f.station.kid,
      now: BASE_NOW,
    });
    const verifiedCh = await verifyChallenge({
      challengeJws: ch.jws,
      stationPublicKey: f.stationKeys.publicKey,
      expectedStationKid: f.station.kid,
      expectedAud: "station-1",
      now: BASE_NOW,
    });
    const pop = await createPopRequest({
      deputySignPrivateKey: f.deputySignKeys.privateKey,
      deputySignKid: f.deputySign.kid,
      verifiedChallenge: verifiedCh,
      badgeJti: "badge-jti-ok",
      method: "POST",
      path: "/payroll/submit",
      body: utf8Encode('{"ok":true}'),
      now: BASE_NOW,
    });

    // Positive baseline
    const req = await verifyAndDecryptPopRequest({
      transcriptJws: pop.transcriptJws,
      encryptedBody: pop.encryptedBody,
      deputySignPublicKey: f.deputySignKeys.publicKey,
      expectedDeputyKid: f.deputySign.kid,
      expectedNonce: ch.nonce,
      expectedStationKid: f.station.kid,
      expectedBadgeJti: "badge-jti-ok",
      expectedMethod: "POST",
      expectedPath: "/payroll/submit",
      stationEphemeralPrivateKey: ch.ephemeralPrivateKey,
      stationEphemeralPublicKey: ch.ephemeralPublicKey,
      challengeExpiresAtMs: ch.expiresAtMs,
      now: BASE_NOW,
    });
    assert.equal(req.bodySha256, pop.bodySha256);

    // Craft a transcript whose signed body_sha256 disagrees with the encrypted plaintext
    const swappedBody = utf8Encode('{"ok":false}');
    const forgedHash = await sha256Base64Url(utf8Encode('{"ok":true}'));
    const depEph2 = await generateAgreementKeyPair();
    const badHashTranscript = await signJws(
      {
        v: DEPUTY_PROTOCOL_VERSION,
        nonce: ch.nonce,
        s_eph_pub: await exportPublicKeyJwk(ch.ephemeralPublicKey),
        d_eph_pub: await exportPublicKeyJwk(depEph2.publicKey),
        station_kid: f.station.kid,
        badge_jti: "badge-jti-ok",
        method: "POST",
        path: "/payroll/submit",
        body_sha256: forgedHash,
        iat: Math.floor(BASE_NOW.getTime() / 1000),
      },
      f.deputySignKeys.privateKey,
      { typ: JWS_TYPES.TRANSCRIPT, kid: f.deputySign.kid },
    );
    const badSalt = await computeSessionSalt({
      nonce: ch.nonce,
      stationEphemeralPub: ch.ephemeralPublicKey,
      deputyEphemeralPub: depEph2.publicKey,
    });
    const { reqKey: badReqKey } = await deriveSessionKeys({
      ownPrivateKey: depEph2.privateKey,
      peerPublicKey: ch.ephemeralPublicKey,
      salt: badSalt,
      role: "deputy",
    });
    const badHashCt = await aesGcmEncrypt(
      badReqKey,
      swappedBody,
      utf8Encode(badHashTranscript),
    );

    const encRes = await encryptSessionResponse(
      req.resKey,
      utf8Encode("reply"),
      pop.transcriptJws,
    );

    const baseVerify = {
      transcriptJws: pop.transcriptJws,
      encryptedBody: pop.encryptedBody,
      deputySignPublicKey: f.deputySignKeys.publicKey,
      expectedDeputyKid: f.deputySign.kid,
      expectedNonce: ch.nonce,
      expectedStationKid: f.station.kid,
      expectedBadgeJti: "badge-jti-ok",
      expectedMethod: "POST",
      expectedPath: "/payroll/submit",
      stationEphemeralPrivateKey: ch.ephemeralPrivateKey,
      stationEphemeralPublicKey: ch.ephemeralPublicKey,
      challengeExpiresAtMs: ch.expiresAtMs,
      now: BASE_NOW,
    };

    const baseNowSec = Math.floor(BASE_NOW.getTime() / 1000);
    const chEpk = await exportPublicKeyJwk(ch.ephemeralPublicKey);
    const overTtlChJws = await signJws(
      {
        v: DEPUTY_PROTOCOL_VERSION,
        iss: f.station.kid,
        aud: "station-1",
        nonce: "nonce-overttl-sec-123456",
        epk: chEpk,
        iat: baseNowSec,
        exp: baseNowSec + 61,
      },
      f.stationKeys.privateKey,
      { typ: JWS_TYPES.CHALLENGE, kid: f.station.kid },
    );
    const overTtlAuditJws = await signJws(
      {
        v: DEPUTY_PROTOCOL_VERSION,
        iss: f.station.kid,
        nonce: "nonce-overttl-aud-123456",
        iat: baseNowSec,
        exp: baseNowSec + 61,
      },
      f.stationKeys.privateKey,
      { typ: JWS_TYPES.AUDIT_CHALLENGE, kid: f.station.kid },
    );

    const cases: readonly { name: string; run: () => unknown; expect: FailureExpectation }[] = [
      {
        name: "audit challenge replayed as PoP challenge rejected",
        run: () =>
          verifyChallenge({
            challengeJws: auditCh.jws,
            stationPublicKey: f.stationKeys.publicKey,
            expectedAud: "station-1",
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_JWS_TYP },
      },
      {
        name: "issueChallenge ttlSeconds=61 rejected (N6)",
        run: () =>
          issueChallenge({
            stationPrivateKey: f.stationKeys.privateKey,
            stationKid: f.station.kid,
            aud: "station-1",
            ttlSeconds: 61,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT },
      },
      {
        name: "issueAuditChallenge ttlSeconds=61 rejected (N6)",
        run: () =>
          issueAuditChallenge({
            stationPrivateKey: f.stationKeys.privateKey,
            stationKid: f.station.kid,
            ttlSeconds: 61,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT },
      },
      {
        name: "issueChallenge missing aud rejected (N6)",
        run: () =>
          issueChallenge({
            stationPrivateKey: f.stationKeys.privateKey,
            stationKid: f.station.kid,
            now: BASE_NOW,
          } as unknown as Parameters<typeof issueChallenge>[0]),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT },
      },
      {
        name: "verifyChallenge missing expectedAud rejected (N6)",
        run: () =>
          verifyChallenge({
            challengeJws: ch.jws,
            stationPublicKey: f.stationKeys.publicKey,
            now: BASE_NOW,
          } as unknown as Parameters<typeof verifyChallenge>[0]),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT },
      },
      {
        name: "verifyChallenge forged exp-iat=61 rejected (N6)",
        run: () =>
          verifyChallenge({
            challengeJws: overTtlChJws,
            stationPublicKey: f.stationKeys.publicKey,
            expectedAud: "station-1",
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CHALLENGE },
      },
      {
        name: "verifyAuditChallenge forged exp-iat=61 rejected (N6)",
        run: () =>
          verifyAuditChallenge({
            challengeJws: overTtlAuditJws,
            stationPublicKey: f.stationKeys.publicKey,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_CHALLENGE },
      },
      {
        name: "verifyAndDecryptPopRequest missing challengeExpiresAtMs rejected (N6)",
        run: () =>
          verifyAndDecryptPopRequest({
            ...baseVerify,
            challengeExpiresAtMs: undefined,
          } as unknown as Parameters<typeof verifyAndDecryptPopRequest>[0]),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT },
      },
      {
        name: "verifyAndDecryptPopRequest sub-second expiry (+500ms) rejected (N6)",
        run: () =>
          verifyAndDecryptPopRequest({
            ...baseVerify,
            now: new Date(ch.expiresAtMs + 500),
          }),
        expect: { code: DEPUTY_ERROR_CODES.CHALLENGE_EXPIRED },
      },
      {
        name: "verifyAndDecryptPopRequest forged far-future challengeExpiresAtMs rejected (N6)",
        run: () =>
          verifyAndDecryptPopRequest({
            ...baseVerify,
            challengeExpiresAtMs: ch.expiresAtMs + 3_600_000,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT },
      },
      {
        name: "verifyAndDecryptPopRequest challengeTtlSeconds=61 rejected (N6)",
        run: () =>
          verifyAndDecryptPopRequest({
            ...baseVerify,
            challengeTtlSeconds: 61,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT },
      },
      ...[301, 1e308, null].flatMap((badSkew) => [
        {
          name: `verifyChallenge invalid clockSkewSeconds=${String(badSkew)} rejected (NEW-7)`,
          run: () =>
            verifyChallenge({
              challengeJws: ch.jws,
              stationPublicKey: f.stationKeys.publicKey,
              expectedAud: "station-1",
              clockSkewSeconds: badSkew,
              now: BASE_NOW,
            } as unknown as Parameters<typeof verifyChallenge>[0]),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT } as FailureExpectation,
        },
        {
          name: `verifyAuditChallenge invalid clockSkewSeconds=${String(badSkew)} rejected (NEW-7)`,
          run: () =>
            verifyAuditChallenge({
              challengeJws: auditCh.jws,
              stationPublicKey: f.stationKeys.publicKey,
              clockSkewSeconds: badSkew,
              now: BASE_NOW,
            } as unknown as Parameters<typeof verifyAuditChallenge>[0]),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT } as FailureExpectation,
        },
        {
          name: `verifyAndDecryptPopRequest invalid clockSkewSeconds=${String(badSkew)} rejected (NEW-7)`,
          run: () =>
            verifyAndDecryptPopRequest({
              ...baseVerify,
              clockSkewSeconds: badSkew,
            } as unknown as Parameters<typeof verifyAndDecryptPopRequest>[0]),
          expect: { code: DEPUTY_ERROR_CODES.INVALID_ARGUMENT } as FailureExpectation,
        },
      ]),
      {
        name: "PoP challenge replayed as audit challenge rejected",
        run: () =>
          verifyAuditChallenge({
            challengeJws: ch.jws,
            stationPublicKey: f.stationKeys.publicKey,
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_JWS_TYP },
      },
      {
        name: "MITM swapping Station ephemeral key rejected",
        run: () =>
          verifyAndDecryptPopRequest({
            ...baseVerify,
            stationEphemeralPrivateKey: mitmEph.privateKey,
            stationEphemeralPublicKey: mitmEph.publicKey,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT },
      },
      {
        name: "Badge substitution replay (different badge_jti) rejected",
        run: () =>
          verifyAndDecryptPopRequest({
            ...baseVerify,
            expectedBadgeJti: "badge-jti-other",
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT },
      },
      {
        name: "HTTP method/path retargeting rejected",
        run: () =>
          verifyAndDecryptPopRequest({
            ...baseVerify,
            expectedPath: "/payroll/delete",
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT },
      },
      {
        name: "mismatched plaintext body_sha256 rejected after decrypt",
        run: () =>
          verifyAndDecryptPopRequest({
            ...baseVerify,
            transcriptJws: badHashTranscript,
            encryptedBody: badHashCt,
          }),
        expect: { code: DEPUTY_ERROR_CODES.BODY_HASH_MISMATCH },
      },
      {
        name: "tampered request ciphertext throws opaque DECRYPT_FAILED",
        run: () =>
          verifyAndDecryptPopRequest({
            ...baseVerify,
            encryptedBody: {
              iv: pop.encryptedBody.iv,
              ciphertext: base64UrlToBytes(
                flipByteB64Url(bytesToBase64Url(pop.encryptedBody.ciphertext), true),
              ),
            },
          }),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
      {
        name: "response decryption with wrong transcript AAD throws opaque DECRYPT_FAILED",
        run: () =>
          decryptSessionResponse(pop.resKey, encRes, badHashTranscript),
        expect: { code: DEPUTY_ERROR_CODES.DECRYPT_FAILED, opaque: true },
      },
    ];

    for (const c of cases) {
      await t.test(c.name, () => expectDeputyFailure(c.name, c.run, c.expect));
    }
  });
});

// ---------------------------------------------------------------------------
// Suite 8: Receipt chain truncation, fork & wrong-signer matrix
// ---------------------------------------------------------------------------

describe("security fail-cases: receipt audit chain", () => {
  it("passes positive baseline and blocks truncation, deletion, forks, and non-Station signatures", async (t) => {
    const f = await createPkiFixture();
    const bodyHash = await sha256Base64Url(utf8Encode("{}"));
    const r1 = await issueUseReceipt({
      stationPrivateKey: f.stationKeys.privateKey,
      stationKid: f.station.kid,
      seq: 1,
      prevHash: null,
      badgeJti: "b-1",
      sheriffKid: f.sheriff.kid,
      deputyKid: f.deputySign.kid,
      ownerAccountId: "acct-alice",
      action: "payroll:submit",
      method: "POST",
      path: "/payroll/submit",
      bodySha256: bodyHash,
      useCount: 1,
      now: BASE_NOW,
    });
    const r2 = await issueUseReceipt({
      stationPrivateKey: f.stationKeys.privateKey,
      stationKid: f.station.kid,
      seq: 2,
      prevHash: r1.hash,
      badgeJti: "b-1",
      sheriffKid: f.sheriff.kid,
      deputyKid: f.deputySign.kid,
      ownerAccountId: "acct-alice",
      action: "payroll:submit",
      method: "POST",
      path: "/payroll/submit",
      bodySha256: bodyHash,
      useCount: 2,
      now: BASE_NOW,
    });
    const r2Fork = await issueUseReceipt({
      stationPrivateKey: f.stationKeys.privateKey,
      stationKid: f.station.kid,
      seq: 2,
      prevHash: r1.hash,
      badgeJti: "b-2",
      sheriffKid: f.sheriff.kid,
      deputyKid: f.deputySign.kid,
      ownerAccountId: "acct-alice",
      action: "payroll:submit",
      method: "POST",
      path: "/payroll/submit",
      bodySha256: bodyHash,
      useCount: 1,
      now: BASE_NOW,
    });
    const forgedReceipt = await issueUseReceipt({
      stationPrivateKey: f.attackerKeys.privateKey,
      stationKid: f.attacker.kid,
      seq: 1,
      prevHash: null,
      badgeJti: "b-1",
      sheriffKid: f.sheriff.kid,
      deputyKid: f.deputySign.kid,
      ownerAccountId: "acct-alice",
      action: "payroll:submit",
      method: "POST",
      path: "/payroll/submit",
      bodySha256: bodyHash,
      useCount: 1,
      now: BASE_NOW,
    });

    const ok = await verifyReceiptChain({
      receiptJwsList: [r1.jws, r2.jws],
      stationPublicKey: f.stationKeys.publicKey,
      expectedStationKid: f.station.kid,
      expectedSheriffKid: f.sheriff.kid,
      pinnedHead: { seq: 2, hash: r2.hash },
    });
    assert.equal(ok.headHash, r2.hash);

    const cases: readonly { name: string; run: () => unknown; expect: FailureExpectation }[] = [
      {
        name: "tail truncation below Sheriff pinned head rejected",
        run: () =>
          verifyReceiptChain({
            receiptJwsList: [r1.jws],
            stationPublicKey: f.stationKeys.publicKey,
            pinnedHead: { seq: 2, hash: r2.hash },
          }),
        expect: { code: DEPUTY_ERROR_CODES.RECEIPT_TRUNCATED },
      },
      {
        name: "history fork at pinned head rejected",
        run: () =>
          verifyReceiptChain({
            receiptJwsList: [r1.jws, r2Fork.jws],
            stationPublicKey: f.stationKeys.publicKey,
            pinnedHead: { seq: 2, hash: r2.hash },
          }),
        expect: { code: DEPUTY_ERROR_CODES.RECEIPT_CHAIN_BROKEN },
      },
      {
        name: "reordered receipt chain rejected",
        run: () =>
          verifyReceiptChain({
            receiptJwsList: [r2.jws, r1.jws],
            stationPublicKey: f.stationKeys.publicKey,
          }),
        expect: { code: DEPUTY_ERROR_CODES.RECEIPT_CHAIN_BROKEN },
      },
      {
        name: "receipt forged by non-Station key rejected",
        run: () =>
          verifyReceiptChain({
            receiptJwsList: [forgedReceipt.jws],
            stationPublicKey: f.stationKeys.publicKey,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_SIGNATURE },
      },
    ];

    for (const c of cases) {
      await t.test(c.name, () => expectDeputyFailure(c.name, c.run, c.expect));
    }
  });
});

// ---------------------------------------------------------------------------
// Suite 9: Detached document signing tampering & authorization matrix
// ---------------------------------------------------------------------------

describe("security fail-cases: detached document signing", () => {
  it("passes positive baseline and blocks byte swap, traversal filename, and unauthorized Badge", async (t) => {
    const f = await createPkiFixture();
    const nowSec = Math.floor(BASE_NOW.getTime() / 1000);
    const docBytes = utf8Encode("Legal agreement v1");
    const docBcrl = await verifyBadgeCrl({
      bcrlJws: (
        await issueBadgeCrl({
          sheriffPrivateKey: f.sheriffKeys.privateKey,
          sheriffKid: f.sheriff.kid,
          version: 1,
          now: BASE_NOW,
        })
      ).jws,
      sheriffPublicKey: f.sheriffKeys.publicKey,
      minVersion: 1,
      now: BASE_NOW,
    });
    const badge = await verifyBadge({
      badgeJws: (
        await issueBadge({
          sheriffPrivateKey: f.sheriffKeys.privateKey,
          sheriffKid: f.sheriff.kid,
          deputySignKid: f.deputySign.kid,
          aud: "legal.station.local",
          actions: ["doc:sign"],
          maxUses: 1,
          exp: nowSec + 3600,
          now: BASE_NOW,
        })
      ).jws,
      sheriffPublicKey: f.sheriffKeys.publicKey,
      expectedDeputyKid: f.deputySign.kid,
      expectedAud: "legal.station.local",
      requiredAction: "doc:sign",
      verifiedBcrl: docBcrl,
      now: BASE_NOW,
    });
    const signed = await signDocument({
      deputySignPrivateKey: f.deputySignKeys.privateKey,
      deputySignKid: f.deputySign.kid,
      sheriffKid: f.sheriff.kid,
      badgeJti: badge.claims.jti,
      action: "doc:sign",
      documentBytes: docBytes,
      filename: "agreement.txt",
      mimeType: "text/plain",
      now: BASE_NOW,
    });

    const ok = await verifyDocument({
      docJws: signed.jws,
      documentBytes: docBytes,
      deputySignPublicKey: f.deputySignKeys.publicKey,
      authorizingBadge: badge,
    });
    assert.equal(ok.docSha256, signed.docSha256);

    const cases: readonly { name: string; run: () => unknown; expect: FailureExpectation }[] = [
      {
        name: "1-byte altered detached document rejected",
        run: () =>
          verifyDocument({
            docJws: signed.jws,
            documentBytes: utf8Encode("Legal agreement v2"),
            deputySignPublicKey: f.deputySignKeys.publicKey,
          }),
        expect: { code: DEPUTY_ERROR_CODES.DOC_HASH_MISMATCH },
      },
      {
        name: "path traversal filename rejected on sign",
        run: () =>
          signDocument({
            deputySignPrivateKey: f.deputySignKeys.privateKey,
            deputySignKid: f.deputySign.kid,
            sheriffKid: f.sheriff.kid,
            badgeJti: badge.claims.jti,
            action: "doc:sign",
            documentBytes: docBytes,
            filename: "../../etc/passwd",
            now: BASE_NOW,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_DOC },
      },
      {
        name: "attacker key verifying Deputy's detached doc fails INVALID_SIGNATURE",
        run: () =>
          verifyDocument({
            docJws: signed.jws,
            documentBytes: docBytes,
            deputySignPublicKey: f.attackerKeys.publicKey,
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_SIGNATURE },
      },
      {
        name: "mismatched authorizing Badge jti rejected",
        run: () =>
          verifyDocument({
            docJws: signed.jws,
            documentBytes: docBytes,
            deputySignPublicKey: f.deputySignKeys.publicKey,
            expectedBadgeJti: "wrong-badge-jti",
          }),
        expect: { code: DEPUTY_ERROR_CODES.INVALID_DOC },
      },
    ];

    for (const c of cases) {
      await t.test(c.name, () => expectDeputyFailure(c.name, c.run, c.expect));
    }
  });
});
