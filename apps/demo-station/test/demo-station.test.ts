import { describe, it } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import {
  DEPUTY_ERROR_CODES,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  createPopRequest,
  createRootCa,
  decryptSessionResponse,
  generateSigningKeyPair,
  issueBadge,
  issueBadgeCrl,
  issueCaCrl,
  issueIdentityCert,
  peekJwsHeader,
  base64ToBytes,
  signDocument,
  utf8Decode,
  utf8Encode,
  verifyCertificate,
  verifyChallenge,
} from "@deputy/core";
import { StationStore } from "@deputy/station-sdk";
import { createDemoStationApp } from "../src/app.ts";

describe("@deputy/demo-station endpoints", () => {
  it("serves health, payroll, tenant-isolated labs, and detached legal doc verification", async () => {
    const now = new Date("2026-12-23T06:00:00Z");
    const nowSec = Math.floor(now.getTime() / 1000);

    const caKeys = await generateSigningKeyPair();
    const sheriffKeys = await generateSigningKeyPair();
    const deputyKeys = await generateSigningKeyPair();
    const stationKeys = await generateSigningKeyPair();

    const ca = await createRootCa({ commonName: "Demo CA", keyPair: caKeys, now });
    const sheriff = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: sheriffKeys.publicKey,
      commonName: "alice",
      role: "sheriff",
      purpose: "sign",
      now,
    });
    const deputy = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: deputyKeys.publicKey,
      commonName: "bob",
      role: "deputy",
      purpose: "sign",
      now,
    });
    const stationCert = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: stationKeys.publicKey,
      commonName: "demo.station.local",
      role: "station",
      purpose: "sign",
      now,
    });
    const caCrl = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      now,
    });
    const bcrl = await issueBadgeCrl({
      sheriffPrivateKey: sheriffKeys.privateKey,
      sheriffKid: sheriff.kid,
      version: 1,
      now,
    });

    const store = new StationStore(":memory:");
    store.enrollSheriff({
      sheriffKid: sheriff.kid,
      ownerAccountId: "acct-alice",
      certPem: sheriff.pem,
      now,
    });

    const { app } = createDemoStationApp({
      stationAud: "demo.station.local",
      stationKid: stationCert.kid,
      stationPrivateKey: stationKeys.privateKey,
      stationCertRawDer: new Uint8Array(stationCert.cert.rawData),
      rootCertPem: ca.pem,
      pinnedRootFingerprint: ca.fingerprint,
      store,
      getCaCrlPem: () => caCrl.pem,
      getBadgeCrlJws: (kid) => (kid === sheriff.kid ? bcrl.jws : undefined),
      now: () => now,
    });

    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => server.once("listening", resolve));
    const { port } = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${port}`;

    const callProtected = async (
      path: string,
      badge: { jws: string; claims: { jti: string } },
      bodyObj: Record<string, unknown>,
    ) => {
      const chRes = await fetch(`${baseUrl}/deputy/challenge`, { method: "POST" });
      const ch = (await chRes.json()) as { challengeJws: string; nonce: string };
      const hdr = peekJwsHeader(ch.challengeJws);
      const stCert = await verifyCertificate({
        cert: base64ToBytes(hdr.x5c![0]!),
        rootCert: ca.pem,
        expectedRootFingerprint: ca.fingerprint,
        crl: caCrl.pem,
        minCrlNumber: 1,
        expectedRole: "station",
        expectedPurpose: "sign",
        now,
      });
      const vCh = await verifyChallenge({
        challengeJws: ch.challengeJws,
        stationPublicKey: stCert.publicKey,
        expectedAud: "demo.station.local",
        now,
      });
      const pop = await createPopRequest({
        deputySignPrivateKey: deputyKeys.privateKey,
        deputySignKid: deputy.kid,
        verifiedChallenge: vCh,
        badgeJti: badge.claims.jti,
        method: "POST",
        path,
        body: utf8Encode(JSON.stringify(bodyObj)),
        now,
        x5c: [bytesToBase64(new Uint8Array(deputy.cert.rawData))],
      });
      const res = await fetch(`${baseUrl}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          nonce: ch.nonce,
          badgeJws: badge.jws,
          transcriptJws: pop.transcriptJws,
          encryptedBody: {
            iv: bytesToBase64Url(pop.encryptedBody.iv),
            ciphertext: bytesToBase64Url(pop.encryptedBody.ciphertext),
          },
        }),
      });
      if (res.status !== 200) {
        return { status: res.status, json: (await res.json()) as Record<string, unknown> };
      }
      const out = (await res.json()) as {
        encryptedResponse: { iv: string; ciphertext: string };
      };
      const plain = await decryptSessionResponse(
        pop.resKey,
        {
          iv: base64UrlToBytes(out.encryptedResponse.iv),
          ciphertext: base64UrlToBytes(out.encryptedResponse.ciphertext),
        },
        pop.transcriptJws,
      );
      return { status: 200, json: JSON.parse(utf8Decode(plain)) as Record<string, unknown> };
    };

    try {
      // Health
      const health = await fetch(`${baseUrl}/health`);
      assert.equal(health.status, 200);
      assert.deepEqual(await health.json(), {
        ok: true,
        stationAud: "demo.station.local",
        protocolVersion: 1,
      });

      const sheriffX5c = [bytesToBase64(new Uint8Array(sheriff.cert.rawData))];
      const payrollBadge = await issueBadge({
        sheriffPrivateKey: sheriffKeys.privateKey,
        sheriffKid: sheriff.kid,
        deputySignKid: deputy.kid,
        aud: "demo.station.local",
        actions: ["payroll:submit"],
        maxUses: 2,
        exp: nowSec + 3600,
        now,
        x5c: sheriffX5c,
      });
      const labsBadge = await issueBadge({
        sheriffPrivateKey: sheriffKeys.privateKey,
        sheriffKid: sheriff.kid,
        deputySignKid: deputy.kid,
        aud: "demo.station.local",
        actions: ["labs:read"],
        maxUses: 2,
        exp: nowSec + 3600,
        now,
        x5c: sheriffX5c,
      });
      const legalBadge = await issueBadge({
        sheriffPrivateKey: sheriffKeys.privateKey,
        sheriffKid: sheriff.kid,
        deputySignKid: deputy.kid,
        aud: "demo.station.local",
        actions: ["doc:verify"],
        maxUses: 2,
        exp: nowSec + 3600,
        now,
        x5c: sheriffX5c,
      });

      // 1. Payroll OK + cross-action denied
      const payroll = await callProtected("/payroll/submit", payrollBadge, {
        employeeId: "emp-42",
        amount: 2500,
        period: "2026-W52",
      });
      assert.equal(payroll.status, 200);
      assert.equal(payroll.json.ownerAccountId, "acct-alice");
      assert.equal(payroll.json.status, "submitted");

      const crossAction = await callProtected("/labs/read", payrollBadge, {
        patientId: "patient-101",
      });
      assert.equal(crossAction.status, 403);

      // 2. Labs OK + unknown record 404
      const labOk = await callProtected("/labs/read", labsBadge, {
        patientId: "patient-101",
      });
      assert.equal(labOk.status, 200);
      assert.equal((labOk.json.record as { panel: string }).panel, "CBC");

      const labMissing = await callProtected("/labs/read", labsBadge, {
        patientId: "patient-999",
      });
      assert.equal(labMissing.status, 404);

      // 3. Legal detached doc verify OK + tampered doc rejected
      const docBytes = utf8Encode("Signed NDA v1");
      const docSig = await signDocument({
        deputySignPrivateKey: deputyKeys.privateKey,
        deputySignKid: deputy.kid,
        sheriffKid: sheriff.kid,
        badgeJti: legalBadge.claims.jti,
        action: "doc:verify",
        documentBytes: docBytes,
        filename: "nda.txt",
        mimeType: "text/plain",
        now,
      });
      const legalOk = await callProtected("/legal/verify", legalBadge, {
        docJws: docSig.jws,
        documentBase64: bytesToBase64(docBytes),
        deputyCertPem: deputy.pem,
      });
      assert.equal(legalOk.status, 200);
      assert.equal(legalOk.json.verified, true);
      assert.equal(legalOk.json.filename, "nda.txt");

      const legalTampered = await callProtected("/legal/verify", legalBadge, {
        docJws: docSig.jws,
        documentBase64: bytesToBase64(utf8Encode("Signed NDA v2")),
        deputyCertPem: deputy.pem,
      });
      assert.equal(legalTampered.status, 401);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      store.close();
    }
  });

  it("rejects POST /legal/verify when ca.crl rolls back below the persisted watermark", async () => {
    const now = new Date("2026-12-23T06:00:00Z");
    const nowSec = Math.floor(now.getTime() / 1000);

    const caKeys = await generateSigningKeyPair();
    const sheriffKeys = await generateSigningKeyPair();
    const deputyKeys = await generateSigningKeyPair();
    const stationKeys = await generateSigningKeyPair();

    const ca = await createRootCa({ commonName: "Demo CA", keyPair: caKeys, now });
    const sheriff = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: sheriffKeys.publicKey,
      commonName: "alice",
      role: "sheriff",
      purpose: "sign",
      now,
    });
    const deputy = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: deputyKeys.publicKey,
      commonName: "bob",
      role: "deputy",
      purpose: "sign",
      now,
    });
    const stationCert = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: stationKeys.publicKey,
      commonName: "demo.station.local",
      role: "station",
      purpose: "sign",
      now,
    });
    const caCrl1 = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      now,
    });
    const caCrl2 = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 2,
      previousCrl: caCrl1.crl,
      now,
    });
    const bcrl = await issueBadgeCrl({
      sheriffPrivateKey: sheriffKeys.privateKey,
      sheriffKid: sheriff.kid,
      version: 1,
      now,
    });

    let activeCaCrlPem = caCrl2.pem;
    let downgradeOnNextRead = false;
    const store = new StationStore(":memory:");
    store.enrollSheriff({
      sheriffKid: sheriff.kid,
      ownerAccountId: "acct-alice",
      certPem: sheriff.pem,
      now,
    });

    const { app } = createDemoStationApp({
      stationAud: "demo.station.local",
      stationKid: stationCert.kid,
      stationPrivateKey: stationKeys.privateKey,
      stationCertRawDer: new Uint8Array(stationCert.cert.rawData),
      rootCertPem: ca.pem,
      pinnedRootFingerprint: ca.fingerprint,
      store,
      getCaCrlPem: () => {
        const pem = activeCaCrlPem;
        if (downgradeOnNextRead) {
          downgradeOnNextRead = false;
          activeCaCrlPem = caCrl1.pem;
        }
        return pem;
      },
      getBadgeCrlJws: (kid) => (kid === sheriff.kid ? bcrl.jws : undefined),
      now: () => now,
    });

    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => server.once("listening", resolve));
    const { port } = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${port}`;

    const callLegalVerify = async (
      badge: { jws: string; claims: { jti: string } },
      bodyObj: Record<string, unknown>,
      clientCrlPem: string,
    ) => {
      const chRes = await fetch(`${baseUrl}/deputy/challenge`, { method: "POST" });
      const ch = (await chRes.json()) as { challengeJws: string; nonce: string };
      const hdr = peekJwsHeader(ch.challengeJws);
      const stCert = await verifyCertificate({
        cert: base64ToBytes(hdr.x5c![0]!),
        rootCert: ca.pem,
        expectedRootFingerprint: ca.fingerprint,
        crl: clientCrlPem,
        minCrlNumber: 0,
        expectedRole: "station",
        expectedPurpose: "sign",
        now,
      });
      const vCh = await verifyChallenge({
        challengeJws: ch.challengeJws,
        stationPublicKey: stCert.publicKey,
        expectedAud: "demo.station.local",
        now,
      });
      const pop = await createPopRequest({
        deputySignPrivateKey: deputyKeys.privateKey,
        deputySignKid: deputy.kid,
        verifiedChallenge: vCh,
        badgeJti: badge.claims.jti,
        method: "POST",
        path: "/legal/verify",
        body: utf8Encode(JSON.stringify(bodyObj)),
        now,
        x5c: [bytesToBase64(new Uint8Array(deputy.cert.rawData))],
      });
      const res = await fetch(`${baseUrl}/legal/verify`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          nonce: ch.nonce,
          badgeJws: badge.jws,
          transcriptJws: pop.transcriptJws,
          encryptedBody: {
            iv: bytesToBase64Url(pop.encryptedBody.iv),
            ciphertext: bytesToBase64Url(pop.encryptedBody.ciphertext),
          },
        }),
      });
      return { status: res.status, json: (await res.json()) as Record<string, unknown> };
    };

    try {
      const legalBadge = await issueBadge({
        sheriffPrivateKey: sheriffKeys.privateKey,
        sheriffKid: sheriff.kid,
        deputySignKid: deputy.kid,
        aud: "demo.station.local",
        actions: ["doc:verify"],
        maxUses: 5,
        exp: nowSec + 3600,
        now,
        x5c: [bytesToBase64(new Uint8Array(sheriff.cert.rawData))],
      });
      const docBytes = utf8Encode("Signed NDA v1");
      const docSig = await signDocument({
        deputySignPrivateKey: deputyKeys.privateKey,
        deputySignKid: deputy.kid,
        sheriffKid: sheriff.kid,
        badgeJti: legalBadge.claims.jti,
        action: "doc:verify",
        documentBytes: docBytes,
        now,
      });
      const payload = {
        docJws: docSig.jws,
        documentBase64: bytesToBase64(docBytes),
        deputyCertPem: deputy.pem,
      };

      // Case 1: Phase 1 sees caCrl2 (commits watermark=2), then handler's second read sees caCrl1 -> 403 CRL_ROLLBACK
      downgradeOnNextRead = true;
      const inHandlerRollback = await callLegalVerify(legalBadge, payload, caCrl2.pem);
      assert.equal(inHandlerRollback.status, 403);
      assert.equal(inHandlerRollback.json.error, DEPUTY_ERROR_CODES.CRL_ROLLBACK);
      assert.equal(store.getCrlWatermark("ca"), 2);
      const usesAfterHandlerRollback = store.getBadgeUseCount(legalBadge.claims.jti);

      // Case 2: Subsequent request with downgraded caCrl1 fails closed at Phase 1 without burning another use
      const phase1Rollback = await callLegalVerify(legalBadge, payload, caCrl1.pem);
      assert.equal(phase1Rollback.status, 403);
      assert.equal(phase1Rollback.json.error, DEPUTY_ERROR_CODES.CRL_ROLLBACK);
      assert.equal(store.getBadgeUseCount(legalBadge.claims.jti), usesAfterHandlerRollback);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      store.close();
    }
  });
});
