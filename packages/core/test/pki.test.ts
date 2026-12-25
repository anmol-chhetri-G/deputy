import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import "reflect-metadata";
import {
  AuthorityKeyIdentifierExtension,
  BasicConstraintsExtension,
  Extension,
  KeyUsageFlags,
  KeyUsagesExtension,
  SubjectKeyIdentifierExtension,
  X509CertificateGenerator,
  X509CrlGenerator,
} from "@peculiar/x509";
import {
  CLOCK_SKEW_SECONDS,
  DEPUTY_ERROR_CODES,
  DeputyError,
  JWS_TYPES,
  OID_CRL_NUMBER,
  X509CrlReason,
  computeJwkThumbprint,
  createRootCa,
  deriveSealKey,
  generateAgreementKeyPair,
  generateSigningKeyPair,
  getRootFingerprint,
  issueCaCrl,
  issueIdentityCert,
  parseCertificate,
  randomBytes,
  rotateIdentityKey,
  signJws,
  utf8Encode,
  verifyCaCrl,
  verifyCertificate,
  verifyJws,
  aesGcmEncrypt,
  aesGcmDecrypt,
} from "../src/index.ts";
import type {
  DeputyErrorCode,
  VerifiedCrl,
  VerifyCaCrlParams,
  VerifyCertificateParams,
} from "../src/index.ts";

function assertDeputyError(err: unknown, expectedCode: DeputyErrorCode): void {
  assert.ok(err instanceof DeputyError, `expected DeputyError, got ${String(err)}`);
  assert.equal(err.code, expectedCode);
}

const BASE_NOW = new Date("2026-12-01T00:00:00Z");

describe("PKI: offline Registry CA, role-minimal X.509, ca.crl, and key rotation", () => {
  it("creates root CA, issues role-minimal certs, and plugs directly into JWS and ECDH sealing", async () => {
    const caKeys = await generateSigningKeyPair();
    const sheriffKeys = await generateSigningKeyPair();
    const deputySignKeys = await generateSigningKeyPair();
    const deputyEncKeys = await generateAgreementKeyPair();
    const stationKeys = await generateSigningKeyPair();

    const ca = await createRootCa({
      commonName: "Deputy Registry Root CA",
      keyPair: caKeys,
      now: BASE_NOW,
    });
    assert.match(ca.fingerprint, /^[0-9a-f]{64}$/);
    assert.equal(await getRootFingerprint(ca.pem), ca.fingerprint);

    const sheriff = await issueIdentityCert({
      caCert: ca.pem,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: sheriffKeys.publicKey,
      commonName: "alice@acme",
      role: "sheriff",
      purpose: "sign",
      now: BASE_NOW,
    });
    const deputySign = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: deputySignKeys.publicKey,
      commonName: "contractor-bob",
      role: "deputy",
      purpose: "sign",
      now: BASE_NOW,
    });
    const deputyEnc = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: deputyEncKeys.publicKey,
      commonName: "contractor-bob",
      role: "deputy",
      purpose: "enc",
      now: BASE_NOW,
    });
    const station = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: stationKeys.publicKey,
      commonName: "payroll.station.local",
      role: "station",
      purpose: "sign",
      now: BASE_NOW,
    });

    const crl = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      now: BASE_NOW,
    });

    // Verify Sheriff cert + JWS ES256 integration (default verifyKidMatchesKey: true)
    const verifiedSheriff = await verifyCertificate({
      cert: sheriff.pem,
      rootCert: ca.pem,
      expectedRootFingerprint: ca.fingerprint,
      crl: crl.pem,
      minCrlNumber: 1,
      expectedRole: "sheriff",
      expectedPurpose: "sign",
      now: BASE_NOW,
    });
    assert.equal(verifiedSheriff.kid, sheriff.kid);
    const jws = await signJws({ ok: true }, sheriffKeys.privateKey, {
      typ: JWS_TYPES.BADGE,
      kid: verifiedSheriff.kid,
    });
    const verifiedJws = await verifyJws(jws, verifiedSheriff.publicKey, {
      expectedTyp: JWS_TYPES.BADGE,
      expectedKid: verifiedSheriff.kid,
    });
    assert.deepEqual(verifiedJws.payload, { ok: true });

    // Verify Deputy enc cert + ECDH sealing integration
    const verifiedEnc = await verifyCertificate({
      cert: deputyEnc.cert,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      crl: crl.pem,
      minCrlNumber: 1,
      expectedRole: "deputy",
      expectedPurpose: "enc",
      now: BASE_NOW,
    });
    const eph = await generateAgreementKeyPair();
    const salt = randomBytes(32);
    const encKey = await deriveSealKey(eph.privateKey, verifiedEnc.publicKey, salt, "encrypt");
    const decKey = await deriveSealKey(deputyEncKeys.privateKey, eph.publicKey, salt, "decrypt");
    const aad = utf8Encode("cert-seal");
    const ct = await aesGcmEncrypt(encKey, utf8Encode("sealed"), aad);
    assert.deepEqual(await aesGcmDecrypt(decKey, ct, aad), utf8Encode("sealed"));

    // Verify Deputy sign and Station certs
    const verifiedDepSign = await verifyCertificate({
      cert: deputySign.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      crl: crl.pem,
      minCrlNumber: 1,
      expectedRole: "deputy",
      expectedPurpose: "sign",
      now: BASE_NOW,
    });
    assert.equal(verifiedDepSign.kid, await computeJwkThumbprint(deputySignKeys.publicKey));
    const verifiedStation = await verifyCertificate({
      cert: station.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      crl: crl.pem,
      minCrlNumber: 1,
      expectedRole: "station",
      expectedPurpose: "sign",
      now: BASE_NOW,
    });
    assert.equal(verifiedStation.commonName, "payroll.station.local");
  });

  it("enforces role-minimal issuance constraints, DN-injection safety, and CA expiry cap", async () => {
    const caKeys = await generateSigningKeyPair();
    const encKeys = await generateAgreementKeyPair();
    const signKeys = await generateSigningKeyPair();
    const ca = await createRootCa({
      commonName: "Root CA",
      keyPair: caKeys,
      validDays: 30,
      now: BASE_NOW,
    });

    // Only deputy may receive enc cert; ca cannot be issued as leaf
    for (const badRole of ["sheriff", "station", "ca"] as const) {
      await assert.rejects(
        issueIdentityCert({
          caCert: ca.cert,
          caPrivateKey: caKeys.privateKey,
          subjectPublicKey: encKeys.publicKey,
          commonName: "user",
          role: badRole as "sheriff",
          purpose: "enc",
          now: BASE_NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE);
          return true;
        },
      );
    }

    // Algorithm mismatch
    await assert.rejects(
      issueIdentityCert({
        caCert: ca.cert,
        caPrivateKey: caKeys.privateKey,
        subjectPublicKey: signKeys.publicKey,
        commonName: "bob",
        role: "deputy",
        purpose: "enc",
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_KEY);
        return true;
      },
    );

    // DN injection blocked
    for (const badCn of ["alice,OU=ca:root", "a=b", "bad\nname", " leadspace", ""]) {
      await assert.rejects(
        issueIdentityCert({
          caCert: ca.cert,
          caPrivateKey: caKeys.privateKey,
          subjectPublicKey: signKeys.publicKey,
          commonName: badCn,
          role: "sheriff",
          purpose: "sign",
          now: BASE_NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }

    // Leaf cannot outlive CA
    await assert.rejects(
      issueIdentityCert({
        caCert: ca.cert,
        caPrivateKey: caKeys.privateKey,
        subjectPublicKey: signKeys.publicKey,
        commonName: "alice",
        role: "sheriff",
        purpose: "sign",
        validDays: 31,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
        return true;
      },
    );
  });

  it("blocks untrusted roots, forged certs, sub-CAs, bad keyUsage, role mismatch, skew, and multi-PEM bundles", async () => {
    const caKeys = await generateSigningKeyPair();
    const evilKeys = await generateSigningKeyPair();
    const leafKeys = await generateSigningKeyPair();

    const ca = await createRootCa({ commonName: "Real CA", keyPair: caKeys, now: BASE_NOW });
    const evilCa = await createRootCa({ commonName: "Evil CA", keyPair: evilKeys, now: BASE_NOW });
    const validLeaf = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: leafKeys.publicKey,
      commonName: "alice",
      role: "sheriff",
      purpose: "sign",
      validDays: 10,
      now: BASE_NOW,
    });
    const crl = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      validDays: 30,
      now: BASE_NOW,
    });

    // Wrong root pin
    await assert.rejects(
      verifyCertificate({
        cert: validLeaf.cert,
        rootCert: evilCa.cert,
        expectedRootFingerprint: ca.fingerprint,
        crl: crl.pem,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.UNTRUSTED_ROOT);
        return true;
      },
    );

    // Cert signed by evil CA verified against real CA
    const forgedLeaf = await issueIdentityCert({
      caCert: evilCa.cert,
      caPrivateKey: evilKeys.privateKey,
      subjectPublicKey: leafKeys.publicKey,
      commonName: "alice",
      role: "sheriff",
      purpose: "sign",
      now: BASE_NOW,
    });
    await assert.rejects(
      verifyCertificate({
        cert: forgedLeaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        crl: crl.pem,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CERT);
        return true;
      },
    );

    // Role / purpose expectation mismatch
    await assert.rejects(
      verifyCertificate({
        cert: validLeaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        crl: crl.pem,
        minCrlNumber: 1,
        expectedRole: "station",
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE);
        return true;
      },
    );

    // Multi-cert PEM bundle rejected
    assert.throws(
      () => parseCertificate(`${validLeaf.pem}\n${ca.pem}`),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CERT);
        return true;
      },
    );

    // Validity window with ±30s skew
    const beforeSkewOk = new Date(BASE_NOW.getTime() - (CLOCK_SKEW_SECONDS - 1) * 1000);
    const beforeSkewFail = new Date(BASE_NOW.getTime() - (CLOCK_SKEW_SECONDS + 2) * 1000);
    const afterSkewFail = new Date(
      validLeaf.cert.notAfter.getTime() + (CLOCK_SKEW_SECONDS + 2) * 1000,
    );
    await verifyCertificate({
      cert: validLeaf.cert,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      crl: crl.pem,
      minCrlNumber: 1,
      now: beforeSkewOk,
    });
    await assert.rejects(
      verifyCertificate({
        cert: validLeaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        crl: crl.pem,
        minCrlNumber: 1,
        now: beforeSkewFail,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CERT_NOT_YET_VALID);
        return true;
      },
    );
    await assert.rejects(
      verifyCertificate({
        cert: validLeaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        crl: crl.pem,
        minCrlNumber: 1,
        now: afterSkewFail,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CERT_EXPIRED);
        return true;
      },
    );

    // Unauthorized sub-CA (cA=true) and extra keyUsage rejected
    const caSki = ca.cert.getExtension(SubjectKeyIdentifierExtension)!;
    const leafSki = await SubjectKeyIdentifierExtension.create(
      leafKeys.publicKey,
      false,
      globalThis.crypto,
    );
    const subCaCert = await X509CertificateGenerator.create(
      {
        serialNumber: "1234",
        subject: [{ CN: ["evil-sub"] }, { O: ["Deputy"] }, { OU: ["sheriff:sign"] }],
        issuer: ca.cert.subjectName,
        notBefore: BASE_NOW,
        notAfter: new Date(BASE_NOW.getTime() + 86_400_000),
        signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
        publicKey: leafKeys.publicKey,
        signingKey: caKeys.privateKey,
        extensions: [
          new BasicConstraintsExtension(true, 0, true),
          new KeyUsagesExtension(KeyUsageFlags.keyCertSign | KeyUsageFlags.digitalSignature, true),
          leafSki,
          new AuthorityKeyIdentifierExtension(caSki.keyId, false),
        ],
      },
      globalThis.crypto,
    );
    await assert.rejects(
      verifyCertificate({
        cert: subCaCert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        crl: crl.pem,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CERT);
        return true;
      },
    );

    const extraKuCert = await X509CertificateGenerator.create(
      {
        serialNumber: "5678",
        subject: [{ CN: ["extra-ku"] }, { O: ["Deputy"] }, { OU: ["sheriff:sign"] }],
        issuer: ca.cert.subjectName,
        notBefore: BASE_NOW,
        notAfter: new Date(BASE_NOW.getTime() + 86_400_000),
        signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
        publicKey: leafKeys.publicKey,
        signingKey: caKeys.privateKey,
        extensions: [
          new BasicConstraintsExtension(false, undefined, true),
          new KeyUsagesExtension(
            KeyUsageFlags.digitalSignature | KeyUsageFlags.keyAgreement,
            true,
          ),
          leafSki,
          new AuthorityKeyIdentifierExtension(caSki.keyId, false),
        ],
      },
      globalThis.crypto,
    );
    await assert.rejects(
      verifyCertificate({
        cert: extraKuCert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        crl: crl.pem,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ROLE_PROFILE);
        return true;
      },
    );
  });

  it("enforces ca.crl revocation (with leading-zero normalization), rollback, expiry, and missing cRLNumber/nextUpdate", async () => {
    const caKeys = await generateSigningKeyPair();
    const evilKeys = await generateSigningKeyPair();
    const leafKeys = await generateSigningKeyPair();

    const ca = await createRootCa({ commonName: "CA", keyPair: caKeys, now: BASE_NOW });
    const evilCa = await createRootCa({ commonName: "Evil", keyPair: evilKeys, now: BASE_NOW });
    const leaf = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: leafKeys.publicKey,
      commonName: "bob",
      role: "deputy",
      purpose: "sign",
      serialNumber: "000a",
      now: BASE_NOW,
    });

    const crl1 = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      entries: [{ serialNumber: "0A", reason: X509CrlReason.keyCompromise }],
      validDays: 7,
      now: BASE_NOW,
    });
    const verifiedCrl1 = await verifyCaCrl({
      crl: crl1.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    assert.equal(verifiedCrl1.revokedSerials.has("a"), true);

    // Omitting both crl and verifiedCrl, or passing both, fails closed (P1)
    // both with and without minCrlNumber
    for (const extra of [{}, { minCrlNumber: 0 }]) {
      await assert.rejects(
        verifyCertificate({
          cert: leaf.cert,
          rootCert: ca.cert,
          expectedRootFingerprint: ca.fingerprint,
          now: BASE_NOW,
          ...extra,
        } as unknown as VerifyCertificateParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
          return true;
        },
      );
      await assert.rejects(
        verifyCertificate({
          cert: leaf.cert,
          rootCert: ca.cert,
          expectedRootFingerprint: ca.fingerprint,
          crl: crl1.pem,
          verifiedCrl: verifiedCrl1,
          now: BASE_NOW,
          ...extra,
        } as unknown as VerifyCertificateParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
          return true;
        },
      );
    }

    // Revoked cert rejected via both raw CRL and pre-verified CRL
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        crl: crl1.pem,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CERT_REVOKED);
        return true;
      },
    );
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: verifiedCrl1,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CERT_REVOKED);
        return true;
      },
    );

    // Issuing CRL with non-monotonic cRLNumber blocked
    await assert.rejects(
      issueCaCrl({
        caCert: ca.cert,
        caPrivateKey: caKeys.privateKey,
        crlNumber: 1,
        previousCrl: crl1.crl,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CRL_ROLLBACK);
        return true;
      },
    );

    // Verifying older CRL against higher watermark blocked
    await assert.rejects(
      verifyCaCrl({
        crl: crl1.crl,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        minCrlNumber: 2,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CRL_ROLLBACK);
        return true;
      },
    );

    // Expired CRL blocked
    await assert.rejects(
      verifyCaCrl({
        crl: crl1.crl,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        minCrlNumber: 0,
        now: new Date(crl1.nextUpdate.getTime() + (CLOCK_SKEW_SECONDS + 2) * 1000),
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CRL_EXPIRED);
        return true;
      },
    );

    // CRL signed by wrong CA blocked
    const evilCrl = await issueCaCrl({
      caCert: evilCa.cert,
      caPrivateKey: evilKeys.privateKey,
      crlNumber: 9,
      now: BASE_NOW,
    });
    await assert.rejects(
      verifyCaCrl({
        crl: evilCrl.crl,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        minCrlNumber: 0,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );

    // Missing cRLNumber / missing nextUpdate / non-minimal DER INTEGER blocked
    const caSki = ca.cert.getExtension(SubjectKeyIdentifierExtension)!;
    const noNumberCrl = await X509CrlGenerator.create(
      {
        issuer: ca.cert.subjectName,
        thisUpdate: BASE_NOW,
        nextUpdate: new Date(BASE_NOW.getTime() + 86_400_000),
        signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
        signingKey: caKeys.privateKey,
        extensions: [new AuthorityKeyIdentifierExtension(caSki.keyId, false)],
      },
      globalThis.crypto,
    );
    await assert.rejects(
      verifyCaCrl({
        crl: noNumberCrl,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        minCrlNumber: 0,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );

    const noNextUpdateCrl = await X509CrlGenerator.create(
      {
        issuer: ca.cert.subjectName,
        thisUpdate: BASE_NOW,
        signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
        signingKey: caKeys.privateKey,
        extensions: [
          new AuthorityKeyIdentifierExtension(caSki.keyId, false),
          new Extension(OID_CRL_NUMBER, false, new Uint8Array([0x02, 0x01, 0x01])),
        ],
      },
      globalThis.crypto,
    );
    await assert.rejects(
      verifyCaCrl({
        crl: noNextUpdateCrl,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        minCrlNumber: 0,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );

    // Non-minimal, negative, zero, and critical cRLNumber DER extensions blocked
    const badCrlNumberExts = [
      new Extension(OID_CRL_NUMBER, false, new Uint8Array([0x02, 0x02, 0x00, 0x01])),
      new Extension(OID_CRL_NUMBER, false, new Uint8Array([0x02, 0x01, 0xff])),
      new Extension(OID_CRL_NUMBER, false, new Uint8Array([0x02, 0x01, 0x00])),
      new Extension(OID_CRL_NUMBER, true, new Uint8Array([0x02, 0x01, 0x01])),
    ];
    for (const badExt of badCrlNumberExts) {
      const badCrl = await X509CrlGenerator.create(
        {
          issuer: ca.cert.subjectName,
          thisUpdate: BASE_NOW,
          nextUpdate: new Date(BASE_NOW.getTime() + 86_400_000),
          signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
          signingKey: caKeys.privateKey,
          extensions: [
            new AuthorityKeyIdentifierExtension(caSki.keyId, false),
            badExt,
          ],
        },
        globalThis.crypto,
      );
      await assert.rejects(
        verifyCaCrl({
          crl: badCrl,
          rootCert: ca.cert,
          expectedRootFingerprint: ca.fingerprint,
          minCrlNumber: 0,
          now: BASE_NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
          return true;
        },
      );
    }

    // cRLNumber >= 128 tests positive ASN.1 0x00 high-bit padding encoding & decoding
    const crl128 = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 128,
      previousCrl: crl1.crl,
      now: BASE_NOW,
    });
    const verified128 = await verifyCaCrl({
      crl: crl128.crl,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 128,
      now: BASE_NOW,
    });
    assert.equal(verified128.crlNumber, 128);
    assert.equal(verified128.revokedSerials.has("a"), true);
  });

  it("enforces required minCrlNumber validation, boundary checks, and rollback protection (P2)", async () => {
    const caKeys = await generateSigningKeyPair();
    const leafKeys = await generateSigningKeyPair();
    const ca = await createRootCa({ commonName: "CA", keyPair: caKeys, now: BASE_NOW });
    const leaf = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: leafKeys.publicKey,
      commonName: "alice",
      role: "sheriff",
      purpose: "sign",
      now: BASE_NOW,
    });
    const crl1 = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      validDays: 7,
      now: BASE_NOW,
    });
    const crl2 = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 2,
      previousCrl: crl1.crl,
      validDays: 7,
      now: BASE_NOW,
    });
    const verifiedCrl1 = await verifyCaCrl({
      crl: crl1.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 0,
      now: BASE_NOW,
    });
    const verifiedCrl2 = await verifyCaCrl({
      crl: crl2.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 2,
      now: BASE_NOW,
    });

    // minCrlNumber: 0 (and -0 normalized to 0) accepts valid CRL #1 across all paths
    for (const floor of [0, -0]) {
      const okCrl = await verifyCaCrl({
        crl: crl1.pem,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        minCrlNumber: floor,
        now: BASE_NOW,
      });
      assert.equal(okCrl.crlNumber, 1);
      await verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        crl: crl1.pem,
        minCrlNumber: floor,
        now: BASE_NOW,
      });
      await verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: verifiedCrl1,
        minCrlNumber: floor,
        now: BASE_NOW,
      });
    }

    // Boundary: crlNumber === minCrlNumber passes on verifyCaCrl, raw crl, and verifiedCrl
    assert.equal(verifiedCrl2.crlNumber, 2);
    await verifyCertificate({
      cert: leaf.cert,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      crl: crl2.pem,
      minCrlNumber: 2,
      now: BASE_NOW,
    });
    await verifyCertificate({
      cert: leaf.cert,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      verifiedCrl: verifiedCrl2,
      minCrlNumber: 2,
      now: BASE_NOW,
    });

    // Boundary: crlNumber === minCrlNumber - 1 fails with CRL_ROLLBACK on all 3 paths
    await assert.rejects(
      verifyCaCrl({
        crl: crl1.pem,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        minCrlNumber: 2,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CRL_ROLLBACK);
        return true;
      },
    );
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        crl: crl1.pem,
        minCrlNumber: 2,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CRL_ROLLBACK);
        return true;
      },
    );
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: verifiedCrl1,
        minCrlNumber: 2,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CRL_ROLLBACK);
        return true;
      },
    );

    // Invalid minCrlNumber values fail closed with INVALID_ARGUMENT on all 3 paths
    const invalidMinValues: readonly unknown[] = [
      undefined,
      null,
      -1,
      1.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      Number.MAX_SAFE_INTEGER + 1,
      "1",
    ];
    for (const badMin of invalidMinValues) {
      await assert.rejects(
        verifyCaCrl({
          crl: crl1.pem,
          rootCert: ca.cert,
          expectedRootFingerprint: ca.fingerprint,
          minCrlNumber: badMin,
          now: BASE_NOW,
        } as unknown as VerifyCaCrlParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
      await assert.rejects(
        verifyCertificate({
          cert: leaf.cert,
          rootCert: ca.cert,
          expectedRootFingerprint: ca.fingerprint,
          crl: crl1.pem,
          minCrlNumber: badMin,
          now: BASE_NOW,
        } as unknown as VerifyCertificateParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
      await assert.rejects(
        verifyCertificate({
          cert: leaf.cert,
          rootCert: ca.cert,
          expectedRootFingerprint: ca.fingerprint,
          verifiedCrl: verifiedCrl1,
          minCrlNumber: badMin,
          now: BASE_NOW,
        } as unknown as VerifyCertificateParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }

    // Malformed verifiedCrl.crlNumber fails closed with INVALID_CRL
    for (const badCrlNum of [Number.NaN, 0, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
      const malformedVerifiedCrl = {
        ...verifiedCrl1,
        crlNumber: badCrlNum,
      } as VerifiedCrl;
      await assert.rejects(
        verifyCertificate({
          cert: leaf.cert,
          rootCert: ca.cert,
          expectedRootFingerprint: ca.fingerprint,
          verifiedCrl: malformedVerifiedCrl,
          minCrlNumber: 1,
          now: BASE_NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
          return true;
        },
      );
    }

    // Rollback takes precedence over CERT_REVOKED on both crl and verifiedCrl branches
    const revokedLeafCrl1 = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      entries: [{ serialNumber: leaf.serialNumber, reason: X509CrlReason.keyCompromise }],
      validDays: 7,
      now: BASE_NOW,
    });
    const verifiedRevokedCrl1 = await verifyCaCrl({
      crl: revokedLeafCrl1.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        crl: revokedLeafCrl1.pem,
        minCrlNumber: 2,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CRL_ROLLBACK);
        return true;
      },
    );
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: verifiedRevokedCrl1,
        minCrlNumber: 2,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CRL_ROLLBACK);
        return true;
      },
    );
  });

  it("re-validates VerifiedCrl freshness, issuer/AKI, rootFingerprint, and structure (P3)", async () => {
    const earlierNow = new Date(BASE_NOW.getTime() - 86_400_000);
    const caKeys = await generateSigningKeyPair();
    const sameDnKeys = await generateSigningKeyPair();
    const otherKeys = await generateSigningKeyPair();
    const leafKeys = await generateSigningKeyPair();

    const ca = await createRootCa({
      commonName: "Shared Root CA",
      keyPair: caKeys,
      now: earlierNow,
    });
    const sameDnCa = await createRootCa({
      commonName: "Shared Root CA",
      keyPair: sameDnKeys,
      now: earlierNow,
    });
    const otherCa = await createRootCa({
      commonName: "Different Root CA",
      keyPair: otherKeys,
      now: earlierNow,
    });
    const leaf = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: leafKeys.publicKey,
      commonName: "alice",
      role: "sheriff",
      purpose: "sign",
      validDays: 30,
      now: earlierNow,
    });
    const crl = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      validDays: 7,
      now: BASE_NOW,
    });
    const verifiedCrl = await verifyCaCrl({
      crl: crl.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    assert.match(verifiedCrl.rootFingerprint, /^[0-9a-f]{64}$/);
    assert.equal(verifiedCrl.rootFingerprint, ca.fingerprint);

    // Mixed-case valid rootFingerprint matches pinned lowercase fingerprint
    await verifyCertificate({
      cert: leaf.cert,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      verifiedCrl: {
        ...verifiedCrl,
        rootFingerprint: ca.fingerprint.toUpperCase(),
      },
      minCrlNumber: 1,
      now: BASE_NOW,
    });

    // Skew boundary pass: thisUpdate - (skew - 1)s and nextUpdate + (skew - 1)s
    await verifyCertificate({
      cert: leaf.cert,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      verifiedCrl,
      minCrlNumber: 1,
      now: new Date(crl.thisUpdate.getTime() - (CLOCK_SKEW_SECONDS - 1) * 1000),
    });
    await verifyCertificate({
      cert: leaf.cert,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      verifiedCrl,
      minCrlNumber: 1,
      now: new Date(crl.nextUpdate.getTime() + (CLOCK_SKEW_SECONDS - 1) * 1000),
    });

    // Expired verifiedCrl rejected with CRL_EXPIRED
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl,
        minCrlNumber: 1,
        now: new Date(crl.nextUpdate.getTime() + (CLOCK_SKEW_SECONDS + 2) * 1000),
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CRL_EXPIRED);
        return true;
      },
    );

    // Custom clockSkewSeconds tightens accepted expiry window
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl,
        minCrlNumber: 1,
        clockSkewSeconds: 5,
        now: new Date(crl.nextUpdate.getTime() + 6_000),
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CRL_EXPIRED);
        return true;
      },
    );

    // Not-yet-valid verifiedCrl rejected with INVALID_CRL
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl,
        minCrlNumber: 1,
        now: new Date(crl.thisUpdate.getTime() - (CLOCK_SKEW_SECONDS + 2) * 1000),
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );

    // Tampered outer thisUpdate/nextUpdate mismatching embedded crl rejected
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: {
          ...verifiedCrl,
          thisUpdate: new Date(crl.thisUpdate.getTime() + 1000),
        },
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: {
          ...verifiedCrl,
          nextUpdate: new Date(crl.nextUpdate.getTime() + 86_400_000),
        },
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );

    // nextUpdate <= thisUpdate (both === and strictly <) rejected with INVALID_CRL
    const caSki = ca.cert.getExtension(SubjectKeyIdentifierExtension)!;
    const sameDnSki = sameDnCa.cert.getExtension(SubjectKeyIdentifierExtension)!;
    for (const badNextUpdate of [BASE_NOW, new Date(BASE_NOW.getTime() - 1000)]) {
      const invertedCrl = await X509CrlGenerator.create(
        {
          issuer: ca.cert.subjectName,
          thisUpdate: BASE_NOW,
          nextUpdate: badNextUpdate,
          signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
          signingKey: caKeys.privateKey,
          extensions: [
            new AuthorityKeyIdentifierExtension(caSki.keyId, false),
            new Extension(OID_CRL_NUMBER, false, new Uint8Array([0x02, 0x01, 0x01])),
          ],
        },
        globalThis.crypto,
      );
      await assert.rejects(
        verifyCertificate({
          cert: leaf.cert,
          rootCert: ca.cert,
          expectedRootFingerprint: ca.fingerprint,
          verifiedCrl: {
            crl: invertedCrl,
            crlNumber: 1,
            thisUpdate: invertedCrl.thisUpdate,
            nextUpdate: invertedCrl.nextUpdate!,
            revokedSerials: new Set(),
            rootFingerprint: ca.fingerprint,
          },
          minCrlNumber: 1,
          now: BASE_NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
          return true;
        },
      );
    }

    // Wrong-root verifiedCrl (different DN) rejected
    const otherCrl = await issueCaCrl({
      caCert: otherCa.cert,
      caPrivateKey: otherKeys.privateKey,
      crlNumber: 1,
      validDays: 7,
      now: BASE_NOW,
    });
    const verifiedOtherCrl = await verifyCaCrl({
      crl: otherCrl.pem,
      rootCert: otherCa.cert,
      expectedRootFingerprint: otherCa.fingerprint,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: verifiedOtherCrl,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );

    // Precedence: expired + wrong rootFingerprint rejects with INVALID_CRL, never CRL_EXPIRED
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: { ...verifiedCrl, rootFingerprint: otherCa.fingerprint },
        minCrlNumber: 1,
        now: new Date(crl.nextUpdate.getTime() + (CLOCK_SKEW_SECONDS + 2) * 1000),
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );

    // Same-DN, different-rootFingerprint verifiedCrl rejected even with identical subject/issuer DN
    const sameDnCrl = await issueCaCrl({
      caCert: sameDnCa.cert,
      caPrivateKey: sameDnKeys.privateKey,
      crlNumber: 1,
      validDays: 7,
      now: BASE_NOW,
    });
    const verifiedSameDnCrl = await verifyCaCrl({
      crl: sameDnCrl.pem,
      rootCert: sameDnCa.cert,
      expectedRootFingerprint: sameDnCa.fingerprint,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    assert.equal(
      sameDnCrl.crl.issuerName.toString(),
      ca.cert.subjectName.toString(),
    );
    assert.notEqual(verifiedSameDnCrl.rootFingerprint, ca.fingerprint);
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: verifiedSameDnCrl,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );

    // Isolated issuerName mismatch (matching rootFingerprint and AKI) rejected
    const wrongIssuerCrl = await X509CrlGenerator.create(
      {
        issuer: otherCa.cert.subjectName,
        thisUpdate: BASE_NOW,
        nextUpdate: new Date(BASE_NOW.getTime() + 86_400_000),
        signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
        signingKey: caKeys.privateKey,
        extensions: [
          new AuthorityKeyIdentifierExtension(caSki.keyId, false),
          new Extension(OID_CRL_NUMBER, false, new Uint8Array([0x02, 0x01, 0x01])),
        ],
      },
      globalThis.crypto,
    );
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: {
          crl: wrongIssuerCrl,
          crlNumber: 1,
          thisUpdate: wrongIssuerCrl.thisUpdate,
          nextUpdate: wrongIssuerCrl.nextUpdate!,
          revokedSerials: new Set(),
          rootFingerprint: ca.fingerprint,
        },
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );

    // Isolated AKI mismatch and missing AKI (matching rootFingerprint and issuerName) rejected
    const wrongAkiCrl = await X509CrlGenerator.create(
      {
        issuer: ca.cert.subjectName,
        thisUpdate: BASE_NOW,
        nextUpdate: new Date(BASE_NOW.getTime() + 86_400_000),
        signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
        signingKey: caKeys.privateKey,
        extensions: [
          new AuthorityKeyIdentifierExtension(sameDnSki.keyId, false),
          new Extension(OID_CRL_NUMBER, false, new Uint8Array([0x02, 0x01, 0x01])),
        ],
      },
      globalThis.crypto,
    );
    const missingAkiCrl = await X509CrlGenerator.create(
      {
        issuer: ca.cert.subjectName,
        thisUpdate: BASE_NOW,
        nextUpdate: new Date(BASE_NOW.getTime() + 86_400_000),
        signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
        signingKey: caKeys.privateKey,
        extensions: [
          new Extension(OID_CRL_NUMBER, false, new Uint8Array([0x02, 0x01, 0x01])),
        ],
      },
      globalThis.crypto,
    );
    for (const badAkiCrl of [wrongAkiCrl, missingAkiCrl]) {
      await assert.rejects(
        verifyCertificate({
          cert: leaf.cert,
          rootCert: ca.cert,
          expectedRootFingerprint: ca.fingerprint,
          verifiedCrl: {
            crl: badAkiCrl,
            crlNumber: 1,
            thisUpdate: badAkiCrl.thisUpdate,
            nextUpdate: badAkiCrl.nextUpdate!,
            revokedSerials: new Set(),
            rootFingerprint: ca.fingerprint,
          },
          minCrlNumber: 1,
          now: BASE_NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
          return true;
        },
      );
    }

    // Missing/empty/wrong-length/non-hex/mismatched rootFingerprint rejected
    const badPins: readonly unknown[] = [
      undefined,
      "",
      ca.fingerprint.slice(0, 32),
      "z".repeat(64),
      otherCa.fingerprint,
    ];
    for (const badPin of badPins) {
      await assert.rejects(
        verifyCertificate({
          cert: leaf.cert,
          rootCert: ca.cert,
          expectedRootFingerprint: ca.fingerprint,
          verifiedCrl: { ...verifiedCrl, rootFingerprint: badPin } as unknown as VerifiedCrl,
          minCrlNumber: 1,
          now: BASE_NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
          return true;
        },
      );
    }

    // Missing / malformed VerifiedCrl object and fields rejected
    const noNextUpdateCrl = await X509CrlGenerator.create(
      {
        issuer: ca.cert.subjectName,
        thisUpdate: BASE_NOW,
        signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
        signingKey: caKeys.privateKey,
        extensions: [
          new AuthorityKeyIdentifierExtension(caSki.keyId, false),
          new Extension(OID_CRL_NUMBER, false, new Uint8Array([0x02, 0x01, 0x01])),
        ],
      },
      globalThis.crypto,
    );
    const malformedCases: readonly unknown[] = [
      null,
      { ...verifiedCrl, crl: undefined },
      { ...verifiedCrl, crl: "not-a-crl" },
      { ...verifiedCrl, crl: noNextUpdateCrl },
      { ...verifiedCrl, thisUpdate: undefined },
      { ...verifiedCrl, thisUpdate: "2026-12-01T00:00:00Z" },
      { ...verifiedCrl, thisUpdate: new Date(Number.NaN) },
      { ...verifiedCrl, nextUpdate: undefined },
      { ...verifiedCrl, nextUpdate: "2026-12-08T00:00:00Z" },
      { ...verifiedCrl, nextUpdate: new Date(Number.NaN) },
      { ...verifiedCrl, revokedSerials: undefined },
      { ...verifiedCrl, revokedSerials: [] },
    ];
    for (const malformed of malformedCases) {
      await assert.rejects(
        verifyCertificate({
          cert: leaf.cert,
          rootCert: ca.cert,
          expectedRootFingerprint: ca.fingerprint,
          verifiedCrl: malformed as VerifiedCrl,
          minCrlNumber: 1,
          now: BASE_NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
          return true;
        },
      );
    }
  });

  it("returns defensive Date copies and frozen revokedSerials on VerifiedCrl (P3-1)", async () => {
    const caKeys = await generateSigningKeyPair();
    const leafKeys = await generateSigningKeyPair();
    const ca = await createRootCa({ commonName: "CA", keyPair: caKeys, now: BASE_NOW });
    const leaf = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: leafKeys.publicKey,
      commonName: "revoked-alice",
      role: "sheriff",
      purpose: "sign",
      now: BASE_NOW,
    });
    const crl = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      entries: [{ serialNumber: leaf.serialNumber, reason: X509CrlReason.keyCompromise }],
      validDays: 7,
      now: BASE_NOW,
    });
    const vcrl = await verifyCaCrl({
      crl: crl.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 1,
      now: BASE_NOW,
    });

    // Defensive Date copies (distinct instances from embedded X509Crl dates)
    assert.notEqual(vcrl.thisUpdate, vcrl.crl.thisUpdate);
    assert.notEqual(vcrl.nextUpdate, vcrl.crl.nextUpdate);
    const originalThisUpdateMs = vcrl.crl.thisUpdate.getTime();
    const originalNextUpdateMs = vcrl.crl.nextUpdate!.getTime();
    assert.equal(vcrl.thisUpdate.getTime(), originalThisUpdateMs);
    assert.equal(vcrl.nextUpdate.getTime(), originalNextUpdateMs);

    // Frozen Set preserves ReadonlySet behavior while blocking mutation methods
    assert.equal(vcrl.revokedSerials instanceof Set, true);
    assert.equal(vcrl.revokedSerials.size, 1);
    assert.equal(vcrl.revokedSerials.has(leaf.serialNumber), true);
    assert.deepEqual([...vcrl.revokedSerials], [leaf.serialNumber]);
    const seen: string[] = [];
    vcrl.revokedSerials.forEach((s) => seen.push(s));
    assert.deepEqual(seen, [leaf.serialNumber]);

    const mutable = vcrl.revokedSerials as Set<string>;
    assert.throws(() => mutable.add("deadbeef"), TypeError);
    assert.throws(() => mutable.delete(leaf.serialNumber), TypeError);
    assert.throws(() => mutable.clear(), TypeError);
    assert.equal(vcrl.revokedSerials.size, 1);
    assert.equal(vcrl.revokedSerials.has(leaf.serialNumber), true);

    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: vcrl,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CERT_REVOKED);
        return true;
      },
    );

    // Mutating returned Date copies must not mutate embedded X509Crl dates and fails closed
    vcrl.thisUpdate.setFullYear(2000);
    vcrl.nextUpdate.setFullYear(2099);
    assert.equal(vcrl.crl.thisUpdate.getTime(), originalThisUpdateMs);
    assert.equal(vcrl.crl.nextUpdate!.getTime(), originalNextUpdateMs);
    await assert.rejects(
      verifyCertificate({
        cert: leaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: vcrl,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );
  });

  it("cross-checks VerifiedCrl crlNumber and revokedSerials against embedded X509Crl (P3-2)", async () => {
    const caKeys = await generateSigningKeyPair();
    const goodKeys = await generateSigningKeyPair();
    const revokedKeys = await generateSigningKeyPair();
    const ca = await createRootCa({ commonName: "CA", keyPair: caKeys, now: BASE_NOW });
    const goodLeaf = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: goodKeys.publicKey,
      commonName: "good-alice",
      role: "sheriff",
      purpose: "sign",
      now: BASE_NOW,
    });
    const revokedLeaf = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: revokedKeys.publicKey,
      commonName: "revoked-bob",
      role: "deputy",
      purpose: "sign",
      now: BASE_NOW,
    });
    const emptyCrl1 = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      validDays: 7,
      now: BASE_NOW,
    });
    const revokingCrl1 = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      entries: [{ serialNumber: revokedLeaf.serialNumber, reason: X509CrlReason.keyCompromise }],
      validDays: 7,
      now: BASE_NOW,
    });
    const vcrlEmpty = await verifyCaCrl({
      crl: emptyCrl1.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    const vcrlRevoking = await verifyCaCrl({
      crl: revokingCrl1.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 1,
      now: BASE_NOW,
    });

    // Happy path: valid vcrl passes non-revoked leaf and still rejects revoked leaf with CERT_REVOKED
    await verifyCertificate({
      cert: goodLeaf.cert,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      verifiedCrl: vcrlRevoking,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    await assert.rejects(
      verifyCertificate({
        cert: revokedLeaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: vcrlRevoking,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CERT_REVOKED);
        return true;
      },
    );

    // Forged crlNumber (99 wrapping CRL #1) fails INVALID_CRL before CRL_ROLLBACK
    await assert.rejects(
      verifyCertificate({
        cert: goodLeaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: { ...vcrlEmpty, crlNumber: 99 },
        minCrlNumber: 5,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );

    // Swapping embedded crl to a revoking CRL with same dates while keeping empty revokedSerials fails INVALID_CRL
    assert.equal(revokingCrl1.crl.thisUpdate.getTime(), emptyCrl1.crl.thisUpdate.getTime());
    assert.equal(revokingCrl1.crl.nextUpdate!.getTime(), emptyCrl1.crl.nextUpdate!.getTime());
    await assert.rejects(
      verifyCertificate({
        cert: revokedLeaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: { ...vcrlEmpty, crl: revokingCrl1.crl },
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );

    // Internal-slot deletion via Set.prototype.delete.call fails INVALID_CRL
    const vcrlDeleted = await verifyCaCrl({
      crl: revokingCrl1.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    Set.prototype.delete.call(vcrlDeleted.revokedSerials, revokedLeaf.serialNumber);
    await assert.rejects(
      verifyCertificate({
        cert: revokedLeaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: vcrlDeleted,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );

    // Internal-slot injection via Set.prototype.add.call fails INVALID_CRL
    const vcrlAdded = await verifyCaCrl({
      crl: emptyCrl1.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    Set.prototype.add.call(vcrlAdded.revokedSerials, "deadbeef");
    await assert.rejects(
      verifyCertificate({
        cert: goodLeaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: vcrlAdded,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );
  });

  it("snapshots VerifiedCrl properties once and resists Date subclass getTime TOCTOU (P3-3)", async () => {
    const caKeys = await generateSigningKeyPair();
    const goodKeys = await generateSigningKeyPair();
    const revokedKeys = await generateSigningKeyPair();
    const ca = await createRootCa({ commonName: "CA", keyPair: caKeys, now: BASE_NOW });
    const goodLeaf = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: goodKeys.publicKey,
      commonName: "good-alice",
      role: "sheriff",
      purpose: "sign",
      now: BASE_NOW,
    });
    const revokedLeaf = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: revokedKeys.publicKey,
      commonName: "revoked-bob",
      role: "deputy",
      purpose: "sign",
      now: BASE_NOW,
    });
    const crl = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      entries: [{ serialNumber: revokedLeaf.serialNumber, reason: X509CrlReason.keyCompromise }],
      validDays: 7,
      now: BASE_NOW,
    });
    const baseVcrl = await verifyCaCrl({
      crl: crl.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 1,
      now: BASE_NOW,
    });

    // Every VerifiedCrl property and crl.{thisUpdate,nextUpdate,entries} is read strictly once;
    // a getter swapping revokedSerials to an empty Set on read 2 cannot bypass CERT_REVOKED.
    const counts = {
      crl: 0,
      rootFingerprint: 0,
      thisUpdate: 0,
      nextUpdate: 0,
      revokedSerials: 0,
      crlNumber: 0,
      crlThisUpdate: 0,
      crlNextUpdate: 0,
      crlEntries: 0,
    };
    const proxiedCrl = new Proxy(baseVcrl.crl, {
      get(target, prop) {
        if (prop === "thisUpdate") counts.crlThisUpdate++;
        if (prop === "nextUpdate") counts.crlNextUpdate++;
        if (prop === "entries") counts.crlEntries++;
        const val = Reflect.get(target, prop, target);
        return typeof val === "function" ? val.bind(target) : val;
      },
    });
    const spyingVcrl: VerifiedCrl = {
      get crl() {
        counts.crl++;
        return proxiedCrl;
      },
      get rootFingerprint() {
        counts.rootFingerprint++;
        return baseVcrl.rootFingerprint;
      },
      get thisUpdate() {
        counts.thisUpdate++;
        return baseVcrl.thisUpdate;
      },
      get nextUpdate() {
        counts.nextUpdate++;
        return baseVcrl.nextUpdate;
      },
      get revokedSerials() {
        counts.revokedSerials++;
        return counts.revokedSerials === 1 ? baseVcrl.revokedSerials : new Set<string>();
      },
      get crlNumber() {
        counts.crlNumber++;
        return baseVcrl.crlNumber;
      },
    };
    await assert.rejects(
      verifyCertificate({
        cert: revokedLeaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: spyingVcrl,
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CERT_REVOKED);
        return true;
      },
    );
    assert.deepEqual(counts, {
      crl: 1,
      rootFingerprint: 1,
      thisUpdate: 1,
      nextUpdate: 1,
      revokedSerials: 1,
      crlNumber: 1,
      crlThisUpdate: 1,
      crlNextUpdate: 1,
      crlEntries: 1,
    });

    // Date subclass overriding getTime() cannot lie about an expired CRL or trigger TOCTOU
    let getTimeCalls = 0;
    const validMs = baseVcrl.nextUpdate.getTime();
    const farFutureMs = validMs + 365 * 86_400_000;
    class LyingDate extends Date {
      override getTime(): number {
        getTimeCalls++;
        return getTimeCalls === 1 ? validMs : farFutureMs;
      }
    }
    const lyingNextUpdate = new LyingDate(validMs);
    const expiredNow = new Date(validMs + (CLOCK_SKEW_SECONDS + 2) * 1000);
    const lyingCrl = new Proxy(baseVcrl.crl, {
      get(target, prop) {
        if (prop === "nextUpdate") return lyingNextUpdate;
        const val = Reflect.get(target, prop, target);
        return typeof val === "function" ? val.bind(target) : val;
      },
    });
    await assert.rejects(
      verifyCertificate({
        cert: goodLeaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: {
          ...baseVcrl,
          crl: lyingCrl,
          nextUpdate: lyingNextUpdate,
        },
        minCrlNumber: 1,
        now: expiredNow,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CRL_EXPIRED);
        return true;
      },
    );
    assert.equal(getTimeCalls, 0);

    // Fake object inheriting Date.prototype (no internal [[DateValue]] slot) fails closed with INVALID_CRL
    const fakeDate = Object.setPrototypeOf({}, Date.prototype) as Date;
    await assert.rejects(
      verifyCertificate({
        cert: goodLeaf.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: { ...baseVcrl, nextUpdate: fakeDate },
        minCrlNumber: 1,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CRL);
        return true;
      },
    );
  });

  it("normalizes and guards expectedRootFingerprint against non-string inputs (P3-4)", async () => {
    const caKeys = await generateSigningKeyPair();
    const leafKeys = await generateSigningKeyPair();
    const ca = await createRootCa({ commonName: "CA", keyPair: caKeys, now: BASE_NOW });
    const leaf = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: leafKeys.publicKey,
      commonName: "alice",
      role: "sheriff",
      purpose: "sign",
      now: BASE_NOW,
    });
    const crl = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      validDays: 7,
      now: BASE_NOW,
    });

    // Mixed-case valid 64-hex expectedRootFingerprint still passes and normalizes to lowercase
    const mixedPin = ca.fingerprint
      .split("")
      .map((ch, i) => (i % 2 === 0 ? ch.toUpperCase() : ch))
      .join("");
    const vcrl = await verifyCaCrl({
      crl: crl.pem,
      rootCert: ca.cert,
      expectedRootFingerprint: mixedPin,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    assert.equal(vcrl.rootFingerprint, ca.fingerprint);
    await verifyCertificate({
      cert: leaf.cert,
      rootCert: ca.cert,
      expectedRootFingerprint: mixedPin,
      crl: crl.pem,
      minCrlNumber: 1,
      now: BASE_NOW,
    });
    await verifyCertificate({
      cert: leaf.cert,
      rootCert: ca.cert,
      expectedRootFingerprint: mixedPin,
      verifiedCrl: vcrl,
      minCrlNumber: 1,
      now: BASE_NOW,
    });

    // Non-string expectedRootFingerprint rejects with INVALID_ARGUMENT (never raw TypeError)
    for (const badPin of [undefined, null, 123, {}]) {
      await assert.rejects(
        verifyCaCrl({
          crl: crl.pem,
          rootCert: ca.cert,
          expectedRootFingerprint: badPin as unknown as string,
          minCrlNumber: 1,
          now: BASE_NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
      await assert.rejects(
        verifyCertificate({
          cert: leaf.cert,
          rootCert: ca.cert,
          expectedRootFingerprint: badPin as unknown as string,
          crl: crl.pem,
          minCrlNumber: 1,
          now: BASE_NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
      await assert.rejects(
        verifyCertificate({
          cert: leaf.cert,
          rootCert: ca.cert,
          expectedRootFingerprint: badPin as unknown as string,
          verifiedCrl: vcrl,
          minCrlNumber: 1,
          now: BASE_NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }
  });

  it("rotates identity keys, preserves prior CRL entries, and rejects key reuse", async () => {
    const caKeys = await generateSigningKeyPair();
    const oldKeys = await generateSigningKeyPair();
    const newKeys = await generateSigningKeyPair();
    const ca = await createRootCa({ commonName: "CA", keyPair: caKeys, now: BASE_NOW });
    const oldCert = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: oldKeys.publicKey,
      commonName: "station-1",
      role: "station",
      purpose: "sign",
      now: BASE_NOW,
    });
    const initialCrl = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      entries: [{ serialNumber: "ff", reason: X509CrlReason.keyCompromise }],
      now: BASE_NOW,
    });

    // Rejects rotating onto the exact same public key
    await assert.rejects(
      rotateIdentityKey({
        caCert: ca.cert,
        caPrivateKey: caKeys.privateKey,
        oldCert: oldCert.cert,
        newPublicKey: oldKeys.publicKey,
        crlNumber: 2,
        previousCrl: initialCrl.crl,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
        return true;
      },
    );

    const rotated = await rotateIdentityKey({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      oldCert: oldCert.pem,
      newPublicKey: newKeys.publicKey,
      crlNumber: 2,
      previousCrl: initialCrl.pem,
      now: BASE_NOW,
    });
    assert.equal(rotated.cert.role, "station");
    assert.equal(rotated.cert.purpose, "sign");
    assert.notEqual(rotated.cert.kid, oldCert.kid);

    const verifiedCrl = await verifyCaCrl({
      crl: rotated.crl.pem,
      rootCert: ca.pem,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 2,
      now: BASE_NOW,
    });
    assert.equal(verifiedCrl.revokedSerials.has("ff"), true);
    assert.equal(verifiedCrl.revokedSerials.has(oldCert.serialNumber), true);

    await assert.rejects(
      verifyCertificate({
        cert: oldCert.cert,
        rootCert: ca.cert,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl,
        minCrlNumber: 2,
        now: BASE_NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CERT_REVOKED);
        return true;
      },
    );
    const verifiedNew = await verifyCertificate({
      cert: rotated.cert.cert,
      rootCert: ca.cert,
      expectedRootFingerprint: ca.fingerprint,
      verifiedCrl,
      minCrlNumber: 2,
      expectedRole: "station",
      expectedPurpose: "sign",
      now: BASE_NOW,
    });
    assert.equal(verifiedNew.kid, rotated.cert.kid);
  });

  it("produces RFC 5280 certs and CRLs verified by openssl CLI", async (t) => {
    try {
      execFileSync("openssl", ["version"], { stdio: "ignore" });
    } catch {
      t.skip("openssl binary not available");
      return;
    }

    const dir = mkdtempSync(join(tmpdir(), "deputy-pki-"));
    try {
      const caKeys = await generateSigningKeyPair();
      const oldKeys = await generateSigningKeyPair();
      const newKeys = await generateSigningKeyPair();
      const now = new Date();

      const ca = await createRootCa({ commonName: "Deputy Root", keyPair: caKeys, now });
      const oldCert = await issueIdentityCert({
        caCert: ca.cert,
        caPrivateKey: caKeys.privateKey,
        subjectPublicKey: oldKeys.publicKey,
        commonName: "alice",
        role: "sheriff",
        purpose: "sign",
        now,
      });
      const rotated = await rotateIdentityKey({
        caCert: ca.cert,
        caPrivateKey: caKeys.privateKey,
        oldCert: oldCert.cert,
        newPublicKey: newKeys.publicKey,
        crlNumber: 128,
        now,
      });

      const caPath = join(dir, "ca.pem");
      const oldPath = join(dir, "old.pem");
      const newPath = join(dir, "new.pem");
      const crlPath = join(dir, "ca.crl.pem");
      writeFileSync(caPath, ca.pem);
      writeFileSync(oldPath, oldCert.pem);
      writeFileSync(newPath, rotated.cert.pem);
      writeFileSync(crlPath, rotated.crl.pem);

      // Fingerprint parity with openssl
      const fpOut = execFileSync(
        "openssl",
        ["x509", "-in", caPath, "-noout", "-fingerprint", "-sha256"],
        { encoding: "utf8" },
      );
      const opensslFp = fpOut.split("=")[1]?.trim().replaceAll(":", "").toLowerCase();
      assert.equal(opensslFp, ca.fingerprint);

      // CRL parses cleanly and exposes CRL Number 128
      const crlText = execFileSync(
        "openssl",
        ["crl", "-in", crlPath, "-noout", "-text"],
        { encoding: "utf8" },
      );
      assert.match(crlText, /CRL Number:\s*\n\s*128\b/);

      // New cert passes openssl verify with CRL check
      const verifyOk = execFileSync(
        "openssl",
        ["verify", "-crl_check", "-CAfile", caPath, "-CRLfile", crlPath, newPath],
        { encoding: "utf8" },
      );
      assert.match(verifyOk, /: OK/);

      // Revoked cert fails openssl verify with CRL check
      assert.throws(() =>
        execFileSync(
          "openssl",
          ["verify", "-crl_check", "-CAfile", caPath, "-CRLfile", crlPath, oldPath],
          { encoding: "utf8", stdio: "pipe" },
        ),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
