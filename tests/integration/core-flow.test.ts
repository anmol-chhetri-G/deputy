/**
 * End-to-end Tier 1 integration test exercising every module in `@deputy/core`:
 * PKI -> encrypted keystores -> Badge issue/seal/unseal -> 2-round PoP session
 * -> directional encrypted reply -> hash-chained UseReceipt audit -> detached
 * document signing -> Badge CRL recall -> CA key rotation.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  DEPUTY_ERROR_CODES,
  DeputyError,
  X509CrlReason,
  createPopRequest,
  createRootCa,
  decryptKeystore,
  decryptSessionResponse,
  encryptKeystore,
  encryptSessionResponse,
  generateAgreementKeyPair,
  generateSigningKeyPair,
  issueAuditChallenge,
  issueBadge,
  issueBadgeCrl,
  issueCaCrl,
  issueChallenge,
  issueIdentityCert,
  issueUseReceipt,
  rotateIdentityKey,
  sealBadge,
  signDocument,
  unsealBadge,
  utf8Decode,
  utf8Encode,
  verifyAndDecryptPopRequest,
  verifyAuditChallenge,
  verifyBadge,
  verifyBadgeCrl,
  verifyCaCrl,
  verifyCertificate,
  verifyChallenge,
  verifyDocument,
  verifyReceiptChain,
} from "../../packages/core/src/index.ts";

const NOW = new Date("2026-12-23T04:00:00Z");
const NOW_SEC = Math.floor(NOW.getTime() / 1000);

describe("Tier 1 end-to-end core protocol flow", () => {
  it("runs the full delegation, PoP, audit, document signing, recall, and rotation lifecycle", async () => {
    // 1. Offline Registry CA & role-minimal certs
    const caKeys = await generateSigningKeyPair();
    const sheriffRaw = await generateSigningKeyPair({ extractable: true });
    const deputySignRaw = await generateSigningKeyPair({ extractable: true });
    const deputyEncRaw = await generateAgreementKeyPair({ extractable: true });
    const stationRaw = await generateSigningKeyPair({ extractable: true });

    const ca = await createRootCa({ commonName: "Deputy Root CA", keyPair: caKeys, now: NOW });
    const sheriffCert = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: sheriffRaw.publicKey,
      commonName: "alice@acme",
      role: "sheriff",
      purpose: "sign",
      now: NOW,
    });
    const deputySignCert = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: deputySignRaw.publicKey,
      commonName: "contractor-bob",
      role: "deputy",
      purpose: "sign",
      now: NOW,
    });
    const deputyEncCert = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: deputyEncRaw.publicKey,
      commonName: "contractor-bob",
      role: "deputy",
      purpose: "enc",
      now: NOW,
    });
    const stationCert = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: stationRaw.publicKey,
      commonName: "payroll.station.local",
      role: "station",
      purpose: "sign",
      now: NOW,
    });
    const caCrl1 = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      now: NOW,
    });

    // 2. Encrypt & unlock .key.json keystores (non-extractable runtime handles)
    const sheriffKs = await encryptKeystore({
      keyPair: sheriffRaw,
      role: "sheriff",
      purpose: "sign",
      password: "sheriff-password",
    });
    const deputySignKs = await encryptKeystore({
      keyPair: deputySignRaw,
      role: "deputy",
      purpose: "sign",
      password: "deputy-sign-password",
    });
    const deputyEncKs = await encryptKeystore({
      keyPair: deputyEncRaw,
      role: "deputy",
      purpose: "enc",
      password: "deputy-enc-password",
    });
    const stationKs = await encryptKeystore({
      keyPair: stationRaw,
      role: "station",
      purpose: "sign",
      password: "station-password",
    });

    const sheriffKey = await decryptKeystore(JSON.stringify(sheriffKs), "sheriff-password");
    const deputySignKey = await decryptKeystore(JSON.stringify(deputySignKs), "deputy-sign-password");
    const deputyEncKey = await decryptKeystore(JSON.stringify(deputyEncKs), "deputy-enc-password");
    const stationKey = await decryptKeystore(JSON.stringify(stationKs), "station-password");
    assert.equal(deputySignKey.privateKey.extractable, false);

    // 3. Sheriff issues & seals Badge -> Deputy unseals
    const badge = await issueBadge({
      sheriffPrivateKey: sheriffKey.privateKey,
      sheriffKid: sheriffCert.kid,
      deputySignKid: deputySignCert.kid,
      aud: "payroll.station.local",
      actions: ["payroll:submit", "doc:sign"],
      maxUses: 1,
      exp: NOW_SEC + 3600,
      now: NOW,
    });
    const sealed = await sealBadge({
      badgeJws: badge.jws,
      deputyEncPublicKey: deputyEncRaw.publicKey,
      sheriffKid: sheriffCert.kid,
    });
    const unsealedBadgeJws = await unsealBadge({
      envelope: JSON.stringify(sealed),
      deputyEncPrivateKey: deputyEncKey.privateKey,
      deputyEncPublicKey: deputyEncRaw.publicKey,
      expectedSenderKid: sheriffCert.kid,
    });

    // 4. Station challenge -> Deputy PoP request -> Station verifies & replies
    const verifiedCaCrl1 = await verifyCaCrl({
      crl: caCrl1.pem,
      rootCert: ca.pem,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 1,
      now: NOW,
    });
    assert.equal(verifiedCaCrl1.rootFingerprint, ca.fingerprint);
    const challenge = await issueChallenge({
      stationPrivateKey: stationKey.privateKey,
      stationKid: stationCert.kid,
      aud: "payroll.station.local",
      now: NOW,
    });
    const verifiedStationCert = await verifyCertificate({
      cert: stationCert.pem,
      rootCert: ca.pem,
      expectedRootFingerprint: ca.fingerprint,
      verifiedCrl: verifiedCaCrl1,
      minCrlNumber: 1,
      expectedRole: "station",
      expectedPurpose: "sign",
      now: NOW,
    });
    const verifiedChallenge = await verifyChallenge({
      challengeJws: challenge.jws,
      stationPublicKey: verifiedStationCert.publicKey,
      expectedStationKid: verifiedStationCert.kid,
      expectedAud: "payroll.station.local",
      now: NOW,
    });

    const reqBody = utf8Encode('{"payrollId":"2026-W52","total":15000}');
    const pop = await createPopRequest({
      deputySignPrivateKey: deputySignKey.privateKey,
      deputySignKid: deputySignCert.kid,
      verifiedChallenge,
      badgeJti: badge.claims.jti,
      method: "POST",
      path: "/payroll/submit",
      body: reqBody,
      now: NOW,
    });

    const verifiedSheriffCert = await verifyCertificate({
      cert: sheriffCert.pem,
      rootCert: ca.pem,
      expectedRootFingerprint: ca.fingerprint,
      verifiedCrl: verifiedCaCrl1,
      minCrlNumber: 1,
      expectedRole: "sheriff",
      expectedPurpose: "sign",
      now: NOW,
    });
    const verifiedDeputyCert = await verifyCertificate({
      cert: deputySignCert.pem,
      rootCert: ca.pem,
      expectedRootFingerprint: ca.fingerprint,
      verifiedCrl: verifiedCaCrl1,
      minCrlNumber: 1,
      expectedRole: "deputy",
      expectedPurpose: "sign",
      now: NOW,
    });
    const bcrl1 = await issueBadgeCrl({
      sheriffPrivateKey: sheriffKey.privateKey,
      sheriffKid: sheriffCert.kid,
      version: 1,
      now: NOW,
    });
    const verifiedBcrl1 = await verifyBadgeCrl({
      bcrlJws: bcrl1.jws,
      sheriffPublicKey: verifiedSheriffCert.publicKey,
      minVersion: 1,
      now: NOW,
    });
    const verifiedBadge = await verifyBadge({
      badgeJws: unsealedBadgeJws,
      sheriffPublicKey: verifiedSheriffCert.publicKey,
      expectedSheriffKid: verifiedSheriffCert.kid,
      expectedDeputyKid: verifiedDeputyCert.kid,
      expectedAud: "payroll.station.local",
      requiredAction: "payroll:submit",
      verifiedBcrl: verifiedBcrl1,
      now: NOW,
    });
    const verifiedReq = await verifyAndDecryptPopRequest({
      transcriptJws: pop.transcriptJws,
      encryptedBody: pop.encryptedBody,
      deputySignPublicKey: verifiedDeputyCert.publicKey,
      expectedDeputyKid: verifiedDeputyCert.kid,
      expectedNonce: challenge.nonce,
      expectedStationKid: stationCert.kid,
      expectedBadgeJti: verifiedBadge.claims.jti,
      expectedMethod: "POST",
      expectedPath: "/payroll/submit",
      stationEphemeralPrivateKey: challenge.ephemeralPrivateKey,
      stationEphemeralPublicKey: challenge.ephemeralPublicKey,
      challengeExpiresAtMs: challenge.expiresAtMs,
      now: NOW,
    });
    assert.deepEqual(verifiedReq.plaintext, reqBody);

    const encRes = await encryptSessionResponse(
      verifiedReq.resKey,
      utf8Encode('{"ok":true}'),
      pop.transcriptJws,
    );
    const decRes = await decryptSessionResponse(pop.resKey, encRes, pop.transcriptJws);
    assert.equal(utf8Decode(decRes), '{"ok":true}');

    // 5. Hash-chained UseReceipt + audit challenge sanity
    const auditCh = await issueAuditChallenge({
      stationPrivateKey: stationKey.privateKey,
      stationKid: stationCert.kid,
      now: NOW,
    });
    await verifyAuditChallenge({
      challengeJws: auditCh.jws,
      stationPublicKey: verifiedStationCert.publicKey,
      expectedStationKid: stationCert.kid,
      now: NOW,
    });
    const receipt = await issueUseReceipt({
      stationPrivateKey: stationKey.privateKey,
      stationKid: stationCert.kid,
      seq: 1,
      prevHash: null,
      badgeJti: verifiedBadge.claims.jti,
      sheriffKid: sheriffCert.kid,
      deputyKid: deputySignCert.kid,
      ownerAccountId: "acct-alice",
      action: "payroll:submit",
      method: "POST",
      path: "/payroll/submit",
      bodySha256: verifiedReq.bodySha256,
      useCount: 1,
      now: NOW,
    });
    const chain = await verifyReceiptChain({
      receiptJwsList: [receipt.jws],
      stationPublicKey: verifiedStationCert.publicKey,
      expectedStationKid: stationCert.kid,
      expectedSheriffKid: sheriffCert.kid,
      pinnedHead: { seq: 1, hash: receipt.hash },
    });
    assert.equal(chain.headSeq, 1);

    // 6. Detached document signing under the Badge
    const docBytes = utf8Encode("Signed payroll attestation #2026-W52");
    const docSig = await signDocument({
      deputySignPrivateKey: deputySignKey.privateKey,
      deputySignKid: deputySignCert.kid,
      sheriffKid: sheriffCert.kid,
      badgeJti: verifiedBadge.claims.jti,
      action: "doc:sign",
      documentBytes: docBytes,
      filename: "attestation.txt",
      mimeType: "text/plain",
      now: NOW,
    });
    const verifiedDoc = await verifyDocument({
      docJws: docSig.jws,
      documentBytes: docBytes,
      deputySignPublicKey: verifiedDeputyCert.publicKey,
      authorizingBadge: verifiedBadge,
    });
    assert.equal(verifiedDoc.docSha256, docSig.docSha256);

    // 7. Recall Badge via BCRL v2 -> rejected (N4/N5 negative checks first)
    await assert.rejects(
      issueBadgeCrl({
        sheriffPrivateKey: sheriffKey.privateKey,
        sheriffKid: sheriffCert.kid,
        version: 2,
        now: NOW,
      }),
      (err) => err instanceof DeputyError && err.code === DEPUTY_ERROR_CODES.INVALID_BCRL,
    );
    await assert.rejects(
      verifyBadgeCrl({
        bcrlJws: bcrl1.jws,
        sheriffPublicKey: verifiedSheriffCert.publicKey,
        minVersion: 2,
        now: NOW,
      }),
      (err) => err instanceof DeputyError && err.code === DEPUTY_ERROR_CODES.BCRL_ROLLBACK,
    );
    const bcrl2 = await issueBadgeCrl({
      sheriffPrivateKey: sheriffKey.privateKey,
      sheriffKid: sheriffCert.kid,
      version: 2,
      previousBcrl: verifiedBcrl1,
      entries: [{ jti: verifiedBadge.claims.jti, revoked_at: NOW_SEC, reason: "done" }],
      now: NOW,
    });
    const verifiedBcrl2 = await verifyBadgeCrl({
      bcrlJws: bcrl2.jws,
      sheriffPublicKey: verifiedSheriffCert.publicKey,
      minVersion: 2,
      now: NOW,
    });
    await assert.rejects(
      verifyBadge({
        badgeJws: unsealedBadgeJws,
        sheriffPublicKey: verifiedSheriffCert.publicKey,
        expectedDeputyKid: deputySignCert.kid,
        expectedAud: "payroll.station.local",
        requiredAction: "payroll:submit",
        verifiedBcrl: verifiedBcrl2,
        now: NOW,
      }),
      (err) => err instanceof DeputyError && err.code === DEPUTY_ERROR_CODES.BADGE_REVOKED,
    );
    // N1/N3 negative checks: wrong Deputy kid and expired verifiedBcrl
    await assert.rejects(
      verifyBadge({
        badgeJws: unsealedBadgeJws,
        sheriffPublicKey: verifiedSheriffCert.publicKey,
        expectedDeputyKid: stationCert.kid,
        expectedAud: "payroll.station.local",
        requiredAction: "payroll:submit",
        verifiedBcrl: verifiedBcrl1,
        now: NOW,
      }),
      (err) => err instanceof DeputyError && err.code === DEPUTY_ERROR_CODES.KID_MISMATCH,
    );
    await assert.rejects(
      verifyBadge({
        badgeJws: unsealedBadgeJws,
        sheriffPublicKey: verifiedSheriffCert.publicKey,
        expectedDeputyKid: deputySignCert.kid,
        expectedAud: "payroll.station.local",
        requiredAction: "payroll:submit",
        verifiedBcrl: verifiedBcrl2,
        now: new Date((verifiedBcrl2.claims.expires_at + 60) * 1000),
      }),
      (err) => err instanceof DeputyError && err.code === DEPUTY_ERROR_CODES.BCRL_EXPIRED,
    );

    // 8. Rotate Deputy signing key via CA -> old cert revoked, new cert valid
    const newDeputySign = await generateSigningKeyPair();
    const rotated = await rotateIdentityKey({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      oldCert: deputySignCert.cert,
      newPublicKey: newDeputySign.publicKey,
      crlNumber: 2,
      previousCrl: caCrl1.crl,
      now: NOW,
    });
    const verifiedCaCrl2 = await verifyCaCrl({
      crl: rotated.crl.pem,
      rootCert: ca.pem,
      expectedRootFingerprint: ca.fingerprint,
      minCrlNumber: 2,
      now: NOW,
    });
    assert.equal(
      rotated.crl.crl.findRevoked(deputySignCert.serialNumber)?.reason,
      X509CrlReason.superseded,
    );
    await assert.rejects(
      verifyCertificate({
        cert: deputySignCert.pem,
        rootCert: ca.pem,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: verifiedCaCrl1,
        minCrlNumber: 2,
        now: NOW,
      }),
      (err) => err instanceof DeputyError && err.code === DEPUTY_ERROR_CODES.CRL_ROLLBACK,
    );
    await assert.rejects(
      verifyCertificate({
        cert: deputySignCert.pem,
        rootCert: ca.pem,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: verifiedCaCrl2,
        minCrlNumber: 2,
        now: NOW,
      }),
      (err) => err instanceof DeputyError && err.code === DEPUTY_ERROR_CODES.CERT_REVOKED,
    );
    const verifiedNew = await verifyCertificate({
      cert: rotated.cert.pem,
      rootCert: ca.pem,
      expectedRootFingerprint: ca.fingerprint,
      verifiedCrl: verifiedCaCrl2,
      minCrlNumber: 2,
      expectedRole: "deputy",
      expectedPurpose: "sign",
      now: NOW,
    });
    assert.equal(verifiedNew.kid, rotated.cert.kid);

    // P3: stale VerifiedCrl and same-DN wrong-root VerifiedCrl fail closed
    await assert.rejects(
      verifyCertificate({
        cert: rotated.cert.pem,
        rootCert: ca.pem,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: verifiedCaCrl2,
        minCrlNumber: 2,
        now: new Date(verifiedCaCrl2.nextUpdate.getTime() + 60_000),
      }),
      (err) => err instanceof DeputyError && err.code === DEPUTY_ERROR_CODES.CRL_EXPIRED,
    );
    const sameDnKeys = await generateSigningKeyPair();
    const sameDnCa = await createRootCa({
      commonName: "Deputy Root CA",
      keyPair: sameDnKeys,
      now: NOW,
    });
    const sameDnCrl1 = await issueCaCrl({
      caCert: sameDnCa.cert,
      caPrivateKey: sameDnKeys.privateKey,
      crlNumber: 1,
      now: NOW,
    });
    const sameDnCrl = await issueCaCrl({
      caCert: sameDnCa.cert,
      caPrivateKey: sameDnKeys.privateKey,
      crlNumber: 2,
      previousCrl: sameDnCrl1.crl,
      now: NOW,
    });
    await assert.rejects(
      issueCaCrl({
        caCert: ca.cert,
        caPrivateKey: caKeys.privateKey,
        crlNumber: 2,
        now: NOW,
      }),
      (err) => err instanceof DeputyError && err.code === DEPUTY_ERROR_CODES.INVALID_CRL,
    );
    const verifiedSameDnCrl = await verifyCaCrl({
      crl: sameDnCrl.pem,
      rootCert: sameDnCa.pem,
      expectedRootFingerprint: sameDnCa.fingerprint,
      minCrlNumber: 2,
      now: NOW,
    });
    await assert.rejects(
      verifyCertificate({
        cert: rotated.cert.pem,
        rootCert: ca.pem,
        expectedRootFingerprint: ca.fingerprint,
        verifiedCrl: verifiedSameDnCrl,
        minCrlNumber: 2,
        now: NOW,
      }),
      (err) => err instanceof DeputyError && err.code === DEPUTY_ERROR_CODES.INVALID_CRL,
    );
  });
});
