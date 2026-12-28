import { describe, it } from "node:test";
import assert from "node:assert/strict";
import express from "express";
import { request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import {
  CHALLENGE_TTL_MS,
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  JWS_TYPES,
  base64ToBytes,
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
  sha256Base64Url,
  signJws,
  utf8Decode,
  utf8Encode,
  verifyAndDecryptPopRequest,
  verifyCertificate,
  verifyChallenge,
  verifyReceiptChain,
} from "@deputy-protocol/core";
import { ChallengeCache, StationError, StationStore, createStation } from "../src/index.ts";

async function setupStationHarness(options?: {
  readonly maxChallenges?: number;
  readonly ttlMs?: number;
}) {
  let currentNow = new Date("2026-12-23T05:00:00Z");
  const caKeys = await generateSigningKeyPair();
  const sheriffKeys = await generateSigningKeyPair();
  const unenrolledSheriffKeys = await generateSigningKeyPair();
  const deputyKeys = await generateSigningKeyPair();
  const stationKeys = await generateSigningKeyPair();

  const ca = await createRootCa({ commonName: "Root CA", keyPair: caKeys, now: currentNow });
  const sheriff = await issueIdentityCert({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    subjectPublicKey: sheriffKeys.publicKey,
    commonName: "alice",
    role: "sheriff",
    purpose: "sign",
    now: currentNow,
  });
  const unenrolled = await issueIdentityCert({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    subjectPublicKey: unenrolledSheriffKeys.publicKey,
    commonName: "mallory",
    role: "sheriff",
    purpose: "sign",
    now: currentNow,
  });
  const deputy = await issueIdentityCert({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    subjectPublicKey: deputyKeys.publicKey,
    commonName: "bob",
    role: "deputy",
    purpose: "sign",
    now: currentNow,
  });
  const stationCert = await issueIdentityCert({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    subjectPublicKey: stationKeys.publicKey,
    commonName: "payroll.station.local",
    role: "station",
    purpose: "sign",
    now: currentNow,
  });

  const caCrl1 = await issueCaCrl({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    crlNumber: 1,
    validDays: 7,
    now: currentNow,
  });
  const caCrl2 = await issueCaCrl({
    caCert: ca.cert,
    caPrivateKey: caKeys.privateKey,
    crlNumber: 2,
    previousCrl: caCrl1.crl,
    validDays: 7,
    now: currentNow,
  });
  const bcrl1 = await issueBadgeCrl({
    sheriffPrivateKey: sheriffKeys.privateKey,
    sheriffKid: sheriff.kid,
    version: 1,
    validSeconds: 3600,
    now: currentNow,
  });

  let activeCaCrlPem: string | undefined = caCrl2.pem;
  const activeBcrls = new Map<string, string>([[sheriff.kid, bcrl1.jws]]);

  const store = new StationStore(":memory:");
  store.enrollSheriff({
    sheriffKid: sheriff.kid,
    ownerAccountId: "acct-alice",
    certPem: sheriff.pem,
    now: currentNow,
  });

  const station = createStation({
    stationAud: "payroll.station.local",
    stationKid: stationCert.kid,
    stationPrivateKey: stationKeys.privateKey,
    stationCertRawDer: new Uint8Array(stationCert.cert.rawData),
    rootCertPem: ca.pem,
    pinnedRootFingerprint: ca.fingerprint,
    store,
    getCaCrlPem: () => activeCaCrlPem,
    getBadgeCrlJws: (kid) => activeBcrls.get(kid),
    challengeCacheOptions: {
      maxEntries: options?.maxChallenges ?? 100,
      ttlMs: options?.ttlMs ?? 60_000,
    },
    now: () => currentNow,
  });

  const app = express();
  app.use("/deputy", station.router);
  app.post(
    "/payroll/submit",
    station.protect("payroll:submit", (ctx) => ({
      accepted: true,
      owner: ctx.ownerAccountId,
      useCount: ctx.useCount,
      body: JSON.parse(utf8Decode(ctx.plaintext)),
    })),
  );

  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  const fetchChallenge = async () => {
    const res = await fetch(`${baseUrl}/deputy/challenge`, { method: "POST" });
    const data = (await res.json()) as {
      challengeJws: string;
      nonce: string;
      error?: string;
    };
    return { status: res.status, data };
  };

  const buildRequest = async (opts: {
    badgeJws: string;
    challengeJws: string;
    nonce: string;
    method?: string;
    path?: string;
    body?: Uint8Array;
    deputyPrivateKey?: CryptoKey;
    deputyCertDerB64?: string;
  }) => {
    const hdr = peekJwsHeader(opts.challengeJws);
    const stCert = await verifyCertificate({
      cert: base64ToBytes(hdr.x5c![0]!),
      rootCert: ca.pem,
      expectedRootFingerprint: ca.fingerprint,
      crl: activeCaCrlPem!,
      minCrlNumber: 0,
      expectedRole: "station",
      expectedPurpose: "sign",
      now: currentNow,
    });
    const verifiedCh = await verifyChallenge({
      challengeJws: opts.challengeJws,
      stationPublicKey: stCert.publicKey,
      expectedStationKid: stCert.kid,
      expectedAud: "payroll.station.local",
      now: currentNow,
    });
    const badgeHdr = peekJwsHeader(opts.badgeJws);
    const badgePayloadB64 = opts.badgeJws.split(".")[1]!;
    const badgeJti = (
      JSON.parse(utf8Decode(base64ToBytes(badgePayloadB64.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(badgePayloadB64.length / 4) * 4, "=")))) as {
        jti: string;
      }
    ).jti;
    void badgeHdr;

    const pop = await createPopRequest({
      deputySignPrivateKey: opts.deputyPrivateKey ?? deputyKeys.privateKey,
      deputySignKid: deputy.kid,
      verifiedChallenge: verifiedCh,
      badgeJti,
      method: opts.method ?? "POST",
      path: opts.path ?? "/payroll/submit",
      body: opts.body ?? utf8Encode('{"amount":100}'),
      now: currentNow,
      x5c: [opts.deputyCertDerB64 ?? bytesToBase64(new Uint8Array(deputy.cert.rawData))],
    });
    return {
      pop,
      payload: {
        nonce: opts.nonce,
        badgeJws: opts.badgeJws,
        transcriptJws: pop.transcriptJws,
        encryptedBody: {
          iv: bytesToBase64Url(pop.encryptedBody.iv),
          ciphertext: bytesToBase64Url(pop.encryptedBody.ciphertext),
        },
      },
    };
  };

  const close = () =>
    new Promise<void>((resolve) => {
      server.close(() => {
        store.close();
        resolve();
      });
    });

  return {
    baseUrl,
    store,
    station,
    ca,
    caKeys,
    caCrl1,
    caCrl2,
    bcrl1,
    sheriff,
    sheriffKeys,
    unenrolled,
    unenrolledSheriffKeys,
    deputy,
    deputyKeys,
    stationCert,
    setNow: (d: Date) => {
      currentNow = d;
    },
    getNow: () => currentNow,
    setCaCrlPem: (pem: string | undefined) => {
      activeCaCrlPem = pem;
    },
    setBcrl: (kid: string, jws: string | undefined) => {
      if (jws === undefined) activeBcrls.delete(kid);
      else activeBcrls.set(kid, jws);
    },
    fetchChallenge,
    buildRequest,
    close,
  };
}

describe("@deputy/station-sdk: 3-phase fail-closed Express station", () => {
  it("handles end-to-end encrypted PoP request, reply, receipt chaining, and authenticated audit pull", async () => {
    const h = await setupStationHarness();
    try {
      const nowSec = Math.floor(h.getNow().getTime() / 1000);
      const badge = await issueBadge({
        sheriffPrivateKey: h.sheriffKeys.privateKey,
        sheriffKid: h.sheriff.kid,
        deputySignKid: h.deputy.kid,
        aud: "payroll.station.local",
        actions: ["payroll:submit"],
        maxUses: 2,
        exp: nowSec + 3600,
        now: h.getNow(),
        x5c: [bytesToBase64(new Uint8Array(h.sheriff.cert.rawData))],
      });

      const ch = await h.fetchChallenge();
      assert.equal(ch.status, 200);
      const req = await h.buildRequest({
        badgeJws: badge.jws,
        challengeJws: ch.data.challengeJws,
        nonce: ch.data.nonce,
      });

      const res = await fetch(`${h.baseUrl}/payroll/submit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(req.payload),
      });
      assert.equal(res.status, 200);
      const resJson = (await res.json()) as {
        encryptedResponse: { iv: string; ciphertext: string };
        receiptJws: string;
      };
      const plainRes = await decryptSessionResponse(
        req.pop.resKey,
        {
          iv: base64ToBytes(resJson.encryptedResponse.iv.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(resJson.encryptedResponse.iv.length / 4) * 4, "=")),
          ciphertext: base64ToBytes(resJson.encryptedResponse.ciphertext.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(resJson.encryptedResponse.ciphertext.length / 4) * 4, "=")),
        },
        req.pop.transcriptJws,
      );
      const parsedRes = JSON.parse(utf8Decode(plainRes)) as {
        accepted: boolean;
        owner: string;
        useCount: number;
        body: { amount: number };
      };
      assert.deepEqual(parsedRes, {
        accepted: true,
        owner: "acct-alice",
        useCount: 1,
        body: { amount: 100 },
      });

      // Replay exact same request -> 401 and 0 extra uses burned
      const replayRes = await fetch(`${h.baseUrl}/payroll/submit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(req.payload),
      });
      assert.equal(replayRes.status, 401);
      assert.equal(h.store.getBadgeUseCount(badge.claims.jti), 1);
      assert.equal(h.store.getReceiptHead(h.sheriff.kid).seq, 1);

      // Authenticated Sheriff audit pull
      const auditChRes = await fetch(`${h.baseUrl}/deputy/audit/challenge`, {
        method: "POST",
      });
      assert.equal(auditChRes.status, 200);
      const auditCh = (await auditChRes.json()) as { nonce: string };
      const bodyHash = await sha256Base64Url(
        utf8Encode(JSON.stringify({ nonce: auditCh.nonce, afterSeq: 0 })),
      );
      const proofJws = await signJws(
        {
          v: DEPUTY_PROTOCOL_VERSION,
          action: "audit:pull",
          nonce: auditCh.nonce,
          station_kid: h.stationCert.kid,
          method: "POST",
          path: "/deputy/audit/receipts",
          body_sha256: bodyHash,
          iat: nowSec,
        },
        h.sheriffKeys.privateKey,
        {
          typ: JWS_TYPES.TRANSCRIPT,
          kid: h.sheriff.kid,
          x5c: [bytesToBase64(new Uint8Array(h.sheriff.cert.rawData))],
        },
      );
      const auditRes = await fetch(`${h.baseUrl}/deputy/audit/receipts`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ nonce: auditCh.nonce, proofJws, afterSeq: 0 }),
      });
      assert.equal(auditRes.status, 200);
      const auditJson = (await auditRes.json()) as {
        receipts: string[];
        headSeq: number;
        headHash: string;
      };
      const verifiedChain = await verifyReceiptChain({
        receiptJwsList: auditJson.receipts,
        stationPublicKey: (
          await verifyCertificate({
            cert: h.stationCert.pem,
            rootCert: h.ca.pem,
            expectedRootFingerprint: h.ca.fingerprint,
            crl: h.caCrl2.pem,
            minCrlNumber: 2,
            now: h.getNow(),
          })
        ).publicKey,
        expectedStationKid: h.stationCert.kid,
        expectedSheriffKid: h.sheriff.kid,
        pinnedHead: { seq: auditJson.headSeq, hash: auditJson.headHash },
      });
      assert.equal(verifiedChain.headSeq, 1);

      // Audit challenge replay fails closed
      const auditReplay = await fetch(`${h.baseUrl}/deputy/audit/receipts`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ nonce: auditCh.nonce, proofJws, afterSeq: 0 }),
      });
      assert.equal(auditReplay.status, 401);
    } finally {
      await h.close();
    }
  });

  it("burns 0 uses and writes 0 DB rows on Phase 1/2 failures, unenrolled Sheriff, and CRL rollback", async () => {
    const h = await setupStationHarness();
    try {
      const nowSec = Math.floor(h.getNow().getTime() / 1000);
      const goodBadge = await issueBadge({
        sheriffPrivateKey: h.sheriffKeys.privateKey,
        sheriffKid: h.sheriff.kid,
        deputySignKid: h.deputy.kid,
        aud: "payroll.station.local",
        actions: ["payroll:submit"],
        maxUses: 1,
        exp: nowSec + 3600,
        now: h.getNow(),
        x5c: [bytesToBase64(new Uint8Array(h.sheriff.cert.rawData))],
      });
      const wrongActionBadge = await issueBadge({
        sheriffPrivateKey: h.sheriffKeys.privateKey,
        sheriffKid: h.sheriff.kid,
        deputySignKid: h.deputy.kid,
        aud: "payroll.station.local",
        actions: ["labs:read"],
        maxUses: 1,
        exp: nowSec + 3600,
        now: h.getNow(),
        x5c: [bytesToBase64(new Uint8Array(h.sheriff.cert.rawData))],
      });
      const unenrolledBadge = await issueBadge({
        sheriffPrivateKey: h.unenrolledSheriffKeys.privateKey,
        sheriffKid: h.unenrolled.kid,
        deputySignKid: h.deputy.kid,
        aud: "payroll.station.local",
        actions: ["payroll:submit"],
        maxUses: 1,
        exp: nowSec + 3600,
        now: h.getNow(),
        x5c: [bytesToBase64(new Uint8Array(h.unenrolled.cert.rawData))],
      });

      const ch = await h.fetchChallenge();
      // Tampered ciphertext (Phase 2 failure)
      const tamperedReq = await h.buildRequest({
        badgeJws: goodBadge.jws,
        challengeJws: ch.data.challengeJws,
        nonce: ch.data.nonce,
      });
      tamperedReq.payload.encryptedBody.ciphertext = bytesToBase64Url(
        new Uint8Array(32),
      );
      const r1 = await fetch(`${h.baseUrl}/payroll/submit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(tamperedReq.payload),
      });
      assert.equal(r1.status, 401);

      // Wrong action (Phase 1 -> 403)
      const wrongActionReq = await h.buildRequest({
        badgeJws: wrongActionBadge.jws,
        challengeJws: ch.data.challengeJws,
        nonce: ch.data.nonce,
      });
      const r2 = await fetch(`${h.baseUrl}/payroll/submit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(wrongActionReq.payload),
      });
      assert.equal(r2.status, 403);

      // Unenrolled certified Sheriff (Phase 1 -> 403)
      const unenrolledReq = await h.buildRequest({
        badgeJws: unenrolledBadge.jws,
        challengeJws: ch.data.challengeJws,
        nonce: ch.data.nonce,
      });
      const r3 = await fetch(`${h.baseUrl}/payroll/submit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(unenrolledReq.payload),
      });
      assert.equal(r3.status, 403);

      // Zero uses burned, zero receipts written, AND original challenge nonce is still usable!
      assert.equal(h.store.getBadgeUseCount(goodBadge.claims.jti), 0);
      assert.equal(h.store.getReceiptHead(h.sheriff.kid).seq, 0);

      const goodReq = await h.buildRequest({
        badgeJws: goodBadge.jws,
        challengeJws: ch.data.challengeJws,
        nonce: ch.data.nonce,
      });
      const rOk = await fetch(`${h.baseUrl}/payroll/submit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(goodReq.payload),
      });
      assert.equal(rOk.status, 200);
      assert.equal(h.store.getCrlWatermark("ca"), 2);
      assert.equal(h.store.getCrlWatermark(`bcrl:${h.sheriff.kid}`), 1);

      // Downgrading ca.crl below persisted watermark fails closed with 403 CRL_ROLLBACK
      // using a fresh unconsumed badge so quota exhaustion cannot mask the rejection.
      const rollbackBadge = await issueBadge({
        sheriffPrivateKey: h.sheriffKeys.privateKey,
        sheriffKid: h.sheriff.kid,
        deputySignKid: h.deputy.kid,
        aud: "payroll.station.local",
        actions: ["payroll:submit"],
        maxUses: 1,
        exp: nowSec + 3600,
        now: h.getNow(),
        x5c: [bytesToBase64(new Uint8Array(h.sheriff.cert.rawData))],
      });
      h.setCaCrlPem(h.caCrl1.pem);
      const ch2 = await h.fetchChallenge();
      const rollbackReq = await h.buildRequest({
        badgeJws: rollbackBadge.jws,
        challengeJws: ch2.data.challengeJws,
        nonce: ch2.data.nonce,
      });
      const rRollback = await fetch(`${h.baseUrl}/payroll/submit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(rollbackReq.payload),
      });
      assert.equal(rRollback.status, 403);
      const rRollbackJson = (await rRollback.json()) as { error: string };
      assert.equal(rRollbackJson.error, DEPUTY_ERROR_CODES.CRL_ROLLBACK);
      assert.equal(h.store.getBadgeUseCount(rollbackBadge.claims.jti), 0);
      assert.equal(h.store.getReceiptHead(h.sheriff.kid).seq, 1);

      // POST /deputy/audit/receipts also enforces persisted CA CRL watermark
      const auditChRes = await fetch(`${h.baseUrl}/deputy/audit/challenge`, {
        method: "POST",
      });
      assert.equal(auditChRes.status, 200);
      const auditCh = (await auditChRes.json()) as { nonce: string };
      const auditBodyHash = await sha256Base64Url(
        utf8Encode(JSON.stringify({ nonce: auditCh.nonce, afterSeq: 0 })),
      );
      const auditProofJws = await signJws(
        {
          v: DEPUTY_PROTOCOL_VERSION,
          action: "audit:pull",
          nonce: auditCh.nonce,
          station_kid: h.stationCert.kid,
          method: "POST",
          path: "/deputy/audit/receipts",
          body_sha256: auditBodyHash,
          iat: nowSec,
        },
        h.sheriffKeys.privateKey,
        {
          typ: JWS_TYPES.TRANSCRIPT,
          kid: h.sheriff.kid,
          x5c: [bytesToBase64(new Uint8Array(h.sheriff.cert.rawData))],
        },
      );
      const auditRollbackRes = await fetch(`${h.baseUrl}/deputy/audit/receipts`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          nonce: auditCh.nonce,
          proofJws: auditProofJws,
          afterSeq: 0,
        }),
      });
      assert.equal(auditRollbackRes.status, 403);
      const auditRollbackJson = (await auditRollbackRes.json()) as { error: string };
      assert.equal(auditRollbackJson.error, DEPUTY_ERROR_CODES.CRL_ROLLBACK);
      assert.equal(h.store.getReceiptHead(h.sheriff.kid).seq, 1);

      // Missing Sheriff Badge CRL fails closed with 403 INVALID_BCRL and burns 0 uses
      h.setCaCrlPem(h.caCrl2.pem);
      h.setBcrl(h.sheriff.kid, undefined);
      const ch3 = await h.fetchChallenge();
      const missingBcrlReq = await h.buildRequest({
        badgeJws: rollbackBadge.jws,
        challengeJws: ch3.data.challengeJws,
        nonce: ch3.data.nonce,
      });
      const rMissingBcrl = await fetch(`${h.baseUrl}/payroll/submit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(missingBcrlReq.payload),
      });
      assert.equal(rMissingBcrl.status, 403);
      const rMissingBcrlJson = (await rMissingBcrl.json()) as { error: string };
      assert.equal(rMissingBcrlJson.error, DEPUTY_ERROR_CODES.INVALID_BCRL);
      assert.equal(h.store.getBadgeUseCount(rollbackBadge.claims.jti), 0);
      assert.equal(h.store.getReceiptHead(h.sheriff.kid).seq, 1);
    } finally {
      await h.close();
    }
  });

  it("enforces atomic max_uses=1 under concurrent requests and caps challenge cache without evicting live sessions", async () => {
    const h = await setupStationHarness({ maxChallenges: 3, ttlMs: 10_000 });
    try {
      const nowSec = Math.floor(h.getNow().getTime() / 1000);
      const badge = await issueBadge({
        sheriffPrivateKey: h.sheriffKeys.privateKey,
        sheriffKid: h.sheriff.kid,
        deputySignKid: h.deputy.kid,
        aud: "payroll.station.local",
        actions: ["payroll:submit"],
        maxUses: 1,
        exp: nowSec + 3600,
        now: h.getNow(),
        x5c: [bytesToBase64(new Uint8Array(h.sheriff.cert.rawData))],
      });

      // Fill RAM challenge cache to cap (3); 4th returns 429 without evicting live ones
      const c1 = await h.fetchChallenge();
      const c2 = await h.fetchChallenge();
      const c3 = await h.fetchChallenge();
      const c4 = await h.fetchChallenge();
      assert.equal(c1.status, 200);
      assert.equal(c2.status, 200);
      assert.equal(c3.status, 200);
      assert.equal(c4.status, 429);

      // Fire all 3 concurrently against max_uses = 1 -> strictly 1 succeeds, 2 fail 403
      const reqs = await Promise.all(
        [c1, c2, c3].map((c) =>
          h.buildRequest({
            badgeJws: badge.jws,
            challengeJws: c.data.challengeJws,
            nonce: c.data.nonce,
          }),
        ),
      );
      const responses = await Promise.all(
        reqs.map((r) =>
          fetch(`${h.baseUrl}/payroll/submit`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(r.payload),
          }),
        ),
      );
      const statuses = responses.map((r) => r.status).sort((a, b) => a - b);
      assert.deepEqual(statuses, [200, 403, 403]);
      assert.equal(h.store.getBadgeUseCount(badge.claims.jti), 1);
      assert.equal(h.store.getBadgeUseCount(badge.claims.jti), 1);
      assert.equal(h.store.getReceiptHead(h.sheriff.kid).seq, 1);

      // After TTL passes, expired entries prune cleanly and new challenges succeed
      h.setNow(new Date(h.getNow().getTime() + 11_000));
      const cAfterExpiry = await h.fetchChallenge();
      assert.equal(cAfterExpiry.status, 200);
    } finally {
      await h.close();
    }
  });

  it("isolates receipt hash chains and audit pulls per Sheriff", async () => {
    const h = await setupStationHarness();
    try {
      const now = h.getNow();
      const nowSec = Math.floor(now.getTime() / 1000);
      const bobKeys = await generateSigningKeyPair();
      const carolKeys = await generateSigningKeyPair();
      const bob = await issueIdentityCert({
        caCert: h.ca.cert,
        caPrivateKey: h.caKeys.privateKey,
        subjectPublicKey: bobKeys.publicKey,
        commonName: "bob-sheriff",
        role: "sheriff",
        purpose: "sign",
        now,
      });
      const carol = await issueIdentityCert({
        caCert: h.ca.cert,
        caPrivateKey: h.caKeys.privateKey,
        subjectPublicKey: carolKeys.publicKey,
        commonName: "carol-sheriff",
        role: "sheriff",
        purpose: "sign",
        now,
      });
      h.store.enrollSheriff({
        sheriffKid: bob.kid,
        ownerAccountId: "acct-bob",
        certPem: bob.pem,
        now,
      });
      h.store.enrollSheriff({
        sheriffKid: carol.kid,
        ownerAccountId: "acct-carol",
        certPem: carol.pem,
        now,
      });
      const bobBcrl = await issueBadgeCrl({
        sheriffPrivateKey: bobKeys.privateKey,
        sheriffKid: bob.kid,
        version: 1,
        validSeconds: 3600,
        now,
      });
      const carolBcrl = await issueBadgeCrl({
        sheriffPrivateKey: carolKeys.privateKey,
        sheriffKid: carol.kid,
        version: 1,
        validSeconds: 3600,
        now,
      });
      h.setBcrl(bob.kid, bobBcrl.jws);
      h.setBcrl(carol.kid, carolBcrl.jws);

      const aliceBadge = await issueBadge({
        sheriffPrivateKey: h.sheriffKeys.privateKey,
        sheriffKid: h.sheriff.kid,
        deputySignKid: h.deputy.kid,
        aud: "payroll.station.local",
        actions: ["payroll:submit"],
        maxUses: 3,
        exp: nowSec + 3600,
        now,
        x5c: [bytesToBase64(new Uint8Array(h.sheriff.cert.rawData))],
      });
      const bobBadge = await issueBadge({
        sheriffPrivateKey: bobKeys.privateKey,
        sheriffKid: bob.kid,
        deputySignKid: h.deputy.kid,
        aud: "payroll.station.local",
        actions: ["payroll:submit"],
        maxUses: 2,
        exp: nowSec + 3600,
        now,
        x5c: [bytesToBase64(new Uint8Array(bob.cert.rawData))],
      });

      const submitOnce = async (badgeJws: string, amount: number) => {
        const ch = await h.fetchChallenge();
        assert.equal(ch.status, 200);
        const req = await h.buildRequest({
          badgeJws,
          challengeJws: ch.data.challengeJws,
          nonce: ch.data.nonce,
          body: utf8Encode(JSON.stringify({ amount })),
        });
        const res = await fetch(`${h.baseUrl}/payroll/submit`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(req.payload),
        });
        assert.equal(res.status, 200);
      };

      const pullAudit = async (
        cert: typeof h.sheriff,
        privateKey: CryptoKey,
        afterSeq: number,
      ) => {
        const chRes = await fetch(`${h.baseUrl}/deputy/audit/challenge`, {
          method: "POST",
        });
        assert.equal(chRes.status, 200);
        const ch = (await chRes.json()) as { nonce: string };
        const bodyHash = await sha256Base64Url(
          utf8Encode(JSON.stringify({ nonce: ch.nonce, afterSeq })),
        );
        const proofJws = await signJws(
          {
            v: DEPUTY_PROTOCOL_VERSION,
            action: "audit:pull",
            nonce: ch.nonce,
            station_kid: h.stationCert.kid,
            method: "POST",
            path: "/deputy/audit/receipts",
            body_sha256: bodyHash,
            iat: nowSec,
          },
          privateKey,
          {
            typ: JWS_TYPES.TRANSCRIPT,
            kid: cert.kid,
            x5c: [bytesToBase64(new Uint8Array(cert.cert.rawData))],
          },
        );
        const res = await fetch(`${h.baseUrl}/deputy/audit/receipts`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ nonce: ch.nonce, proofJws, afterSeq }),
        });
        assert.equal(res.status, 200);
        return (await res.json()) as {
          receipts: string[];
          headSeq: number;
          headHash: string | null;
        };
      };

      // Interleave Alice (2 uses) and Bob (1 use); each starts at seq=1, prev_hash=null
      await submitOnce(aliceBadge.jws, 100);
      await submitOnce(bobBadge.jws, 200);
      await submitOnce(aliceBadge.jws, 300);

      assert.equal(h.store.getReceiptHead(h.sheriff.kid).seq, 2);
      assert.equal(h.store.getReceiptHead(bob.kid).seq, 1);
      assert.equal(h.store.getReceiptHead(carol.kid).seq, 0);

      const stationPubKey = (
        await verifyCertificate({
          cert: h.stationCert.pem,
          rootCert: h.ca.pem,
          expectedRootFingerprint: h.ca.fingerprint,
          crl: h.caCrl2.pem,
          minCrlNumber: 2,
          now,
        })
      ).publicKey;

      const aliceFull = await pullAudit(h.sheriff, h.sheriffKeys.privateKey, 0);
      assert.equal(aliceFull.headSeq, 2);
      assert.ok(aliceFull.headHash);
      const aliceChain = await verifyReceiptChain({
        receiptJwsList: aliceFull.receipts,
        stationPublicKey: stationPubKey,
        expectedStationKid: h.stationCert.kid,
        expectedSheriffKid: h.sheriff.kid,
        pinnedHead: { seq: aliceFull.headSeq, hash: aliceFull.headHash },
      });
      assert.deepEqual(
        aliceChain.receipts.map((r) => ({
          seq: r.claims.seq,
          owner: r.claims.owner_account_id,
        })),
        [
          { seq: 1, owner: "acct-alice" },
          { seq: 2, owner: "acct-alice" },
        ],
      );

      // Incremental pull (afterSeq=1) returns only Alice's seq=2 receipt
      const aliceDelta = await pullAudit(h.sheriff, h.sheriffKeys.privateKey, 1);
      assert.equal(aliceDelta.headSeq, 2);
      assert.equal(aliceDelta.receipts.length, 1);
      const aliceDeltaChain = await verifyReceiptChain({
        receiptJwsList: aliceDelta.receipts,
        stationPublicKey: stationPubKey,
        expectedStationKid: h.stationCert.kid,
        expectedSheriffKid: h.sheriff.kid,
        startAfter: { seq: 1, hash: aliceChain.receipts[0]!.hash },
        pinnedHead: { seq: aliceDelta.headSeq, hash: aliceDelta.headHash! },
      });
      assert.equal(aliceDeltaChain.receipts[0]!.claims.seq, 2);

      // Bob receives strictly his own genesis chain (zero Alice receipts leaked)
      const bobFull = await pullAudit(bob, bobKeys.privateKey, 0);
      assert.equal(bobFull.headSeq, 1);
      assert.ok(bobFull.headHash);
      const bobChain = await verifyReceiptChain({
        receiptJwsList: bobFull.receipts,
        stationPublicKey: stationPubKey,
        expectedStationKid: h.stationCert.kid,
        expectedSheriffKid: bob.kid,
        pinnedHead: { seq: bobFull.headSeq, hash: bobFull.headHash },
      });
      assert.equal(bobChain.receipts.length, 1);
      assert.equal(bobChain.receipts[0]!.claims.seq, 1);
      assert.equal(bobChain.receipts[0]!.claims.prev_hash, null);
      assert.equal(bobChain.receipts[0]!.claims.owner_account_id, "acct-bob");

      // Enrolled Sheriff with zero uses receives an empty head
      const carolFull = await pullAudit(carol, carolKeys.privateKey, 0);
      assert.deepEqual(carolFull, { receipts: [], headSeq: 0, headHash: null });
    } finally {
      await h.close();
    }
  });

  it("enforces <= 60s challenge TTL cap and sub-second challengeExpiresAtMs expiry", async () => {
    assert.throws(
      () => new ChallengeCache({ ttlMs: CHALLENGE_TTL_MS + 1 }),
      (err: unknown) => err instanceof StationError && err.code === "INVALID_ARGUMENT",
    );
    const cache = new ChallengeCache({ ttlMs: CHALLENGE_TTL_MS });
    assert.equal(cache.ttlMs, CHALLENGE_TTL_MS);

    const nowMs = Date.parse("2026-12-23T05:00:00Z");
    for (const badNowMs of [
      Number.NaN,
      Number.POSITIVE_INFINITY,
      -1,
      1.5,
    ]) {
      assert.throws(
        () => cache.put("bad-now", { kind: "audit", expiresAtMs: nowMs + 1000 }, badNowMs),
        (err: unknown) => err instanceof StationError && err.code === "INVALID_ARGUMENT",
      );
    }
    for (const badExpiresAtMs of [
      nowMs + CHALLENGE_TTL_MS + 1,
      0,
      Number.NaN,
      nowMs + 1.5,
    ]) {
      assert.throws(
        () => cache.put("bad-nonce", { kind: "audit", expiresAtMs: badExpiresAtMs }, nowMs),
        (err: unknown) => err instanceof StationError && err.code === "INVALID_ARGUMENT",
      );
    }
    assert.equal(cache.size, 0);

    const shortCache = new ChallengeCache({ ttlMs: 10_000 });
    assert.throws(
      () =>
        shortCache.put(
          "too-long",
          { kind: "audit", expiresAtMs: nowMs + 10_001 },
          nowMs,
        ),
      (err: unknown) => err instanceof StationError && err.code === "INVALID_ARGUMENT",
    );
    assert.equal(shortCache.size, 0);

    // Non-multiple ttlMs=59_500 floors to 59s so exp - iat never exceeds ttlMs
    const h = await setupStationHarness({ ttlMs: 59_500 });
    try {
      const ch = await h.fetchChallenge();
      assert.equal(ch.status, 200);
      const chPayload = JSON.parse(
        utf8Decode(base64UrlToBytes(ch.data.challengeJws.split(".")[1]!)),
      ) as { iat: number; exp: number };
      assert.equal(chPayload.exp - chPayload.iat, 59);

      const nowSec = Math.floor(h.getNow().getTime() / 1000);
      const badge = await issueBadge({
        sheriffPrivateKey: h.sheriffKeys.privateKey,
        sheriffKid: h.sheriff.kid,
        deputySignKid: h.deputy.kid,
        aud: "payroll.station.local",
        actions: ["payroll:submit"],
        maxUses: 1,
        exp: nowSec + 3600,
        now: h.getNow(),
        x5c: [bytesToBase64(new Uint8Array(h.sheriff.cert.rawData))],
      });
      const req = await h.buildRequest({
        badgeJws: badge.jws,
        challengeJws: ch.data.challengeJws,
        nonce: ch.data.nonce,
      });
      const cached = h.station.challengeCache.peek(ch.data.nonce, "pop", h.getNow().getTime());
      if (!cached?.ephemeralPrivateKey || !cached.ephemeralPublicKey) {
        assert.fail("Expected cached PoP challenge entry");
      }
      const sEphPriv = cached.ephemeralPrivateKey;
      const sEphPub = cached.ephemeralPublicKey;
      const expiresAtMs = cached.expiresAtMs;
      const deputyPubKey = (
        await verifyCertificate({
          cert: h.deputy.pem,
          rootCert: h.ca.pem,
          expectedRootFingerprint: h.ca.fingerprint,
          crl: h.caCrl2.pem,
          minCrlNumber: 2,
          expectedRole: "deputy",
          expectedPurpose: "sign",
          now: h.getNow(),
        })
      ).publicKey;

      await assert.rejects(
        () =>
          verifyAndDecryptPopRequest({
            transcriptJws: req.pop.transcriptJws,
            encryptedBody: req.pop.encryptedBody,
            deputySignPublicKey: deputyPubKey,
            expectedDeputyKid: h.deputy.kid,
            expectedNonce: ch.data.nonce,
            expectedStationKid: h.stationCert.kid,
            expectedBadgeJti: badge.claims.jti,
            expectedMethod: "POST",
            expectedPath: "/payroll/submit",
            stationEphemeralPrivateKey: sEphPriv,
            stationEphemeralPublicKey: sEphPub,
            challengeExpiresAtMs: expiresAtMs,
            challengeTtlSeconds: 59,
            now: new Date(expiresAtMs + 500),
          }),
        (err: unknown) =>
          err instanceof DeputyError && err.code === DEPUTY_ERROR_CODES.CHALLENGE_EXPIRED,
      );
    } finally {
      await h.close();
    }
  });

  it("runs preCommitVerify before nonce consume and DB commit, passing Phase 1 CRL context and typed verified payload", async () => {
    const now = new Date("2026-12-23T05:00:00Z");
    const nowSec = Math.floor(now.getTime() / 1000);
    const caKeys = await generateSigningKeyPair();
    const sheriffKeys = await generateSigningKeyPair();
    const deputyKeys = await generateSigningKeyPair();
    const stationKeys = await generateSigningKeyPair();

    const ca = await createRootCa({ commonName: "Guard CA", keyPair: caKeys, now });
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
      commonName: "guard.station.local",
      role: "station",
      purpose: "sign",
      now,
    });
    const caCrl1 = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      validDays: 7,
      now,
    });
    const caCrl2 = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 2,
      previousCrl: caCrl1.crl,
      validDays: 7,
      now,
    });
    const bcrl = await issueBadgeCrl({
      sheriffPrivateKey: sheriffKeys.privateKey,
      sheriffKid: sheriff.kid,
      version: 1,
      validSeconds: 3600,
      now,
    });

    const store = new StationStore(":memory:");
    store.enrollSheriff({
      sheriffKid: sheriff.kid,
      ownerAccountId: "acct-alice",
      certPem: sheriff.pem,
      now,
    });
    let caCrlReads = 0;
    const station = createStation({
      stationAud: "guard.station.local",
      stationKid: stationCert.kid,
      stationPrivateKey: stationKeys.privateKey,
      stationCertRawDer: new Uint8Array(stationCert.cert.rawData),
      rootCertPem: ca.pem,
      pinnedRootFingerprint: ca.fingerprint,
      store,
      getCaCrlPem: () => {
        caCrlReads += 1;
        return caCrl2.pem;
      },
      getBadgeCrlJws: (kid) => (kid === sheriff.kid ? bcrl.jws : undefined),
      now: () => now,
    });

    assert.throws(
      () =>
        station.protect("doc:verify", () => ({}), {
          preCommitVerify: "nope" as unknown as () => unknown,
        }),
      (err: unknown) => err instanceof StationError && err.code === "INVALID_ARGUMENT",
    );
    assert.throws(
      () =>
        station.protect(
          "doc:verify",
          () => ({}),
          null as unknown as { preCommitVerify: () => unknown },
        ),
      (err: unknown) => err instanceof StationError && err.code === "INVALID_ARGUMENT",
    );

    let handlerCalls = 0;
    let seenCrlNumber = -1;
    let seenMinCrlNumber = -1;
    const app = express();
    app.use("/deputy", station.router);
    app.post(
      "/guarded",
      station.protect<{ tag: string }>(
        "doc:verify",
        (ctx) => {
          handlerCalls += 1;
          return {
            tag: ctx.verified.tag,
            useCount: ctx.useCount,
            receiptSeq: ctx.receiptSeq,
          };
        },
        {
          preCommitVerify: async (ctx) => {
            seenCrlNumber = ctx.caCrl.crlNumber;
            seenMinCrlNumber = ctx.minCrlNumber;
            const parsed = JSON.parse(utf8Decode(ctx.plaintext)) as { errKind?: string };
            if (parsed.errKind === "station") {
              throw new StationError("INVALID_PAYLOAD", 400, "bad payload");
            }
            if (parsed.errKind === "deputy") {
              throw new DeputyError(DEPUTY_ERROR_CODES.CERT_REVOKED, "signer revoked");
            }
            return { tag: "verified-ok" };
          },
        },
      ),
    );

    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => server.once("listening", resolve));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    try {
      const badge = await issueBadge({
        sheriffPrivateKey: sheriffKeys.privateKey,
        sheriffKid: sheriff.kid,
        deputySignKid: deputy.kid,
        aud: "guard.station.local",
        actions: ["doc:verify"],
        maxUses: 1,
        exp: nowSec + 3600,
        now,
        x5c: [bytesToBase64(new Uint8Array(sheriff.cert.rawData))],
      });

      const chRes = await fetch(`${baseUrl}/deputy/challenge`, { method: "POST" });
      assert.equal(chRes.status, 200);
      const ch = (await chRes.json()) as { challengeJws: string; nonce: string };
      const chHdr = peekJwsHeader(ch.challengeJws);
      const stCert = await verifyCertificate({
        cert: base64ToBytes(chHdr.x5c![0]!),
        rootCert: ca.pem,
        expectedRootFingerprint: ca.fingerprint,
        crl: caCrl2.pem,
        minCrlNumber: 2,
        expectedRole: "station",
        expectedPurpose: "sign",
        now,
      });
      const vCh = await verifyChallenge({
        challengeJws: ch.challengeJws,
        stationPublicKey: stCert.publicKey,
        expectedStationKid: stCert.kid,
        expectedAud: "guard.station.local",
        now,
      });

      const sendWithBody = async (bodyObj: Record<string, unknown>) => {
        const pop = await createPopRequest({
          deputySignPrivateKey: deputyKeys.privateKey,
          deputySignKid: deputy.kid,
          verifiedChallenge: vCh,
          badgeJti: badge.claims.jti,
          method: "POST",
          path: "/guarded",
          body: utf8Encode(JSON.stringify(bodyObj)),
          now,
          x5c: [bytesToBase64(new Uint8Array(deputy.cert.rawData))],
        });
        const res = await fetch(`${baseUrl}/guarded`, {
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
        return { res, pop };
      };

      // 1. StationError inside preCommitVerify -> 400, 0 side effects, nonce stays reusable
      const r1 = await sendWithBody({ errKind: "station" });
      assert.equal(r1.res.status, 400);
      assert.equal(((await r1.res.json()) as { error: string }).error, "INVALID_PAYLOAD");
      assert.equal(caCrlReads, 1);
      assert.equal(handlerCalls, 0);
      assert.equal(store.getBadgeUseCount(badge.claims.jti), 0);
      assert.equal(store.getReceiptHead(sheriff.kid).seq, 0);
      assert.equal(store.getCrlWatermark("ca"), 0);

      // 2. DeputyError inside preCommitVerify -> 403, 0 side effects, same nonce still reusable
      const r2 = await sendWithBody({ errKind: "deputy" });
      assert.equal(r2.res.status, 403);
      assert.equal(
        ((await r2.res.json()) as { error: string }).error,
        DEPUTY_ERROR_CODES.CERT_REVOKED,
      );
      assert.equal(caCrlReads, 2);
      assert.equal(handlerCalls, 0);
      assert.equal(store.getBadgeUseCount(badge.claims.jti), 0);
      assert.equal(store.getReceiptHead(sheriff.kid).seq, 0);
      assert.equal(store.getCrlWatermark("ca"), 0);

      // 3. Valid request reusing the exact same challenge nonce succeeds cleanly
      const r3 = await sendWithBody({});
      assert.equal(r3.res.status, 200);
      const r3Json = (await r3.res.json()) as {
        encryptedResponse: { iv: string; ciphertext: string };
      };
      const plain = await decryptSessionResponse(
        r3.pop.resKey,
        {
          iv: base64UrlToBytes(r3Json.encryptedResponse.iv),
          ciphertext: base64UrlToBytes(r3Json.encryptedResponse.ciphertext),
        },
        r3.pop.transcriptJws,
      );
      assert.deepEqual(JSON.parse(utf8Decode(plain)), {
        tag: "verified-ok",
        useCount: 1,
        receiptSeq: 1,
      });
      assert.equal(caCrlReads, 3);
      assert.equal(handlerCalls, 1);
      assert.equal(seenCrlNumber, 2);
      assert.equal(seenMinCrlNumber, 0);
      assert.equal(store.getBadgeUseCount(badge.claims.jti), 1);
      assert.equal(store.getReceiptHead(sheriff.kid).seq, 1);
      assert.equal(store.getCrlWatermark("ca"), 2);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      store.close();
    }
  });

  it("enforces watermark rollback inside BEGIN IMMEDIATE and preserves updated_at when unchanged", async () => {
    const d1 = new Date("2026-12-23T05:00:00Z");
    const d2 = new Date("2026-12-23T05:01:00Z");
    const d3 = new Date("2026-12-23T05:02:00Z");
    const d4 = new Date("2026-12-23T05:03:00Z");
    const t1 = Math.floor(d1.getTime() / 1000);
    const t3 = Math.floor(d3.getTime() / 1000);
    const t4 = Math.floor(d4.getTime() / 1000);

    const caKeys = await generateSigningKeyPair();
    const sheriffKeys = await generateSigningKeyPair();
    const deputyKeys = await generateSigningKeyPair();
    const stationKeys = await generateSigningKeyPair();
    const ca = await createRootCa({ commonName: "WM CA", keyPair: caKeys, now: d1 });
    const sheriff = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: sheriffKeys.publicKey,
      commonName: "alice",
      role: "sheriff",
      purpose: "sign",
      now: d1,
    });
    const deputy = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: deputyKeys.publicKey,
      commonName: "bob",
      role: "deputy",
      purpose: "sign",
      now: d1,
    });
    const stationCert = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: stationKeys.publicKey,
      commonName: "wm.station.local",
      role: "station",
      purpose: "sign",
      now: d1,
    });
    const bodySha256 = await sha256Base64Url(utf8Encode("{}"));
    const store = new StationStore(":memory:");
    const bcrlScope = `bcrl:${sheriff.kid}`;

    const commit = (caCrlNumber: number | undefined, bcrlVersion: number | undefined, now: Date) =>
      store.commitAuthorizedUse({
        stationPrivateKey: stationKeys.privateKey,
        stationKid: stationCert.kid,
        badgeJti: "badge-wm-1",
        sheriffKid: sheriff.kid,
        deputyKid: deputy.kid,
        ownerAccountId: "acct-alice",
        maxUses: 5,
        action: "payroll:submit",
        method: "POST",
        path: "/payroll/submit",
        bodySha256,
        caCrlNumber,
        bcrlVersion,
        now,
      });

    const getUpdatedAt = (scope: string) =>
      (
        store.db
          .prepare("SELECT updated_at FROM crl_watermarks WHERE scope = ?")
          .get(scope) as { updated_at: number } | undefined
      )?.updated_at;

    try {
      for (const bad of [-1, 1.5, Number.NaN]) {
        await assert.rejects(
          () => commit(bad, 1, d1),
          (err: unknown) =>
            err instanceof StationError &&
            err.code === "INVALID_ARGUMENT" &&
            err.status === 400,
        );
        await assert.rejects(
          () => commit(1, bad, d1),
          (err: unknown) =>
            err instanceof StationError &&
            err.code === "INVALID_ARGUMENT" &&
            err.status === 400,
        );
      }

      // First commit sets both watermarks to 2 at t1; equal commit at t2 must not bump updated_at
      await commit(2, 2, d1);
      assert.equal(store.getCrlWatermark("ca"), 2);
      assert.equal(store.getCrlWatermark(bcrlScope), 2);
      assert.equal(getUpdatedAt("ca"), t1);
      assert.equal(getUpdatedAt(bcrlScope), t1);

      await commit(2, 2, d2);
      assert.equal(getUpdatedAt("ca"), t1);
      assert.equal(getUpdatedAt(bcrlScope), t1);

      // Direct stale commits reject with 403 CRL_ROLLBACK / BCRL_ROLLBACK without side effects
      await assert.rejects(
        () => commit(1, 2, d2),
        (err: unknown) =>
          err instanceof StationError &&
          err.code === "CRL_ROLLBACK" &&
          err.status === 403,
      );
      await assert.rejects(
        () => commit(2, 1, d2),
        (err: unknown) =>
          err instanceof StationError &&
          err.code === "BCRL_ROLLBACK" &&
          err.status === 403,
      );
      assert.equal(store.getBadgeUseCount("badge-wm-1"), 2);
      assert.equal(store.getReceiptHead(sheriff.kid).seq, 2);

      // Concurrent queued commits: CRL #3 advances watermark; stale CRL #2 fails 403 CRL_ROLLBACK
      const caRace = await Promise.allSettled([
        commit(3, 3, d3),
        commit(2, 3, d3),
      ]);
      assert.equal(caRace[0]?.status, "fulfilled");
      assert.equal(caRace[1]?.status, "rejected");
      if (caRace[1]?.status === "rejected") {
        assert.ok(caRace[1].reason instanceof StationError);
        assert.equal(caRace[1].reason.code, "CRL_ROLLBACK");
        assert.equal(caRace[1].reason.status, 403);
      }
      assert.equal(store.getBadgeUseCount("badge-wm-1"), 3);
      assert.equal(store.getReceiptHead(sheriff.kid).seq, 3);
      assert.equal(store.getCrlWatermark("ca"), 3);
      assert.equal(getUpdatedAt("ca"), t3);

      // Concurrent queued commits: BCRL #4 advances watermark; stale BCRL #3 fails 403 BCRL_ROLLBACK
      const bcrlRace = await Promise.allSettled([
        commit(3, 4, d4),
        commit(3, 3, d4),
      ]);
      assert.equal(bcrlRace[0]?.status, "fulfilled");
      assert.equal(bcrlRace[1]?.status, "rejected");
      if (bcrlRace[1]?.status === "rejected") {
        assert.ok(bcrlRace[1].reason instanceof StationError);
        assert.equal(bcrlRace[1].reason.code, "BCRL_ROLLBACK");
        assert.equal(bcrlRace[1].reason.status, 403);
      }
      assert.equal(store.getBadgeUseCount("badge-wm-1"), 4);
      assert.equal(store.getReceiptHead(sheriff.kid).seq, 4);
      assert.equal(store.getCrlWatermark(bcrlScope), 4);
      assert.equal(getUpdatedAt(bcrlScope), t4);
    } finally {
      store.close();
    }
  });

  it("rejects query strings on audit/protected routes and isolates audit/PoP challenge caches", async () => {
    const h = await setupStationHarness();
    try {
      const { port } = new URL(h.baseUrl);
      const rawPost = (path: string, body: string) =>
        new Promise<{ status: number; json: { error?: string } }>((resolve, reject) => {
          const req = httpRequest(
            {
              hostname: "127.0.0.1",
              port: Number(port),
              path,
              method: "POST",
              headers: {
                "content-type": "application/json",
                "content-length": Buffer.byteLength(body),
              },
            },
            (res) => {
              let data = "";
              res.setEncoding("utf8");
              res.on("data", (chunk) => {
                data += chunk;
              });
              res.on("end", () => {
                resolve({
                  status: res.statusCode ?? 0,
                  json: JSON.parse(data) as { error?: string },
                });
              });
            },
          );
          req.on("error", reject);
          req.write(body);
          req.end();
        });

      const nowSec = Math.floor(h.getNow().getTime() / 1000);
      const badge = await issueBadge({
        sheriffPrivateKey: h.sheriffKeys.privateKey,
        sheriffKid: h.sheriff.kid,
        deputySignKid: h.deputy.kid,
        aud: "payroll.station.local",
        actions: ["payroll:submit"],
        maxUses: 1,
        exp: nowSec + 3600,
        now: h.getNow(),
        x5c: [bytesToBase64(new Uint8Array(h.sheriff.cert.rawData))],
      });
      const ch = await h.fetchChallenge();
      const validReq = await h.buildRequest({
        badgeJws: badge.jws,
        challengeJws: ch.data.challengeJws,
        nonce: ch.data.nonce,
      });

      // Use node:http so bare trailing '?' is preserved on the wire (WHATWG fetch strips it)
      for (const badPath of [
        "/deputy/audit/receipts?foo=bar",
        "/deputy/audit/receipts?",
        "/payroll/submit?foo=bar",
        "/payroll/submit?",
      ]) {
        const res = await rawPost(
          badPath,
          badPath.startsWith("/payroll/") ? JSON.stringify(validReq.payload) : "{}",
        );
        assert.equal(res.status, 400);
        assert.equal(res.json.error, "INVALID_REQUEST");
      }
      assert.equal(h.store.getBadgeUseCount(badge.claims.jti), 0);
      assert.equal(h.store.getReceiptHead(h.sheriff.kid).seq, 0);
    } finally {
      await h.close();
    }

    // NEW-6: separate bounded caches with independent TTLs
    const now = new Date("2026-12-23T05:00:00Z");
    const caKeys = await generateSigningKeyPair();
    const stationKeys = await generateSigningKeyPair();
    const ca = await createRootCa({ commonName: "Cache CA", keyPair: caKeys, now });
    const stationCert = await issueIdentityCert({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      subjectPublicKey: stationKeys.publicKey,
      commonName: "cache.station.local",
      role: "station",
      purpose: "sign",
      now,
    });
    const caCrl = await issueCaCrl({
      caCert: ca.cert,
      caPrivateKey: caKeys.privateKey,
      crlNumber: 1,
      validDays: 7,
      now,
    });
    const store = new StationStore(":memory:");
    const station = createStation({
      stationAud: "cache.station.local",
      stationKid: stationCert.kid,
      stationPrivateKey: stationKeys.privateKey,
      stationCertRawDer: new Uint8Array(stationCert.cert.rawData),
      rootCertPem: ca.pem,
      pinnedRootFingerprint: ca.fingerprint,
      store,
      getCaCrlPem: () => caCrl.pem,
      getBadgeCrlJws: () => undefined,
      challengeCacheOptions: { maxEntries: 1 },
      auditChallengeCacheOptions: { maxEntries: 1, ttlMs: 10_000 },
      now: () => now,
    });
    const app = express();
    app.use("/deputy", station.router);
    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => server.once("listening", resolve));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    try {
      const a1 = await fetch(`${baseUrl}/deputy/audit/challenge`, { method: "POST" });
      assert.equal(a1.status, 200);
      const a1Json = (await a1.json()) as { challengeJws: string };
      const a1Claims = JSON.parse(
        utf8Decode(base64UrlToBytes(a1Json.challengeJws.split(".")[1]!)),
      ) as { iat: number; exp: number };
      assert.equal(a1Claims.exp - a1Claims.iat, 10);

      const a2 = await fetch(`${baseUrl}/deputy/audit/challenge`, { method: "POST" });
      assert.equal(a2.status, 429);
      assert.equal(
        ((await a2.json()) as { error: string }).error,
        "CHALLENGE_CAPACITY_EXCEEDED",
      );

      // Filling auditChallengeCache does NOT block /deputy/challenge
      const p1 = await fetch(`${baseUrl}/deputy/challenge`, { method: "POST" });
      assert.equal(p1.status, 200);
      const p1Json = (await p1.json()) as { challengeJws: string };
      const p1Claims = JSON.parse(
        utf8Decode(base64UrlToBytes(p1Json.challengeJws.split(".")[1]!)),
      ) as { iat: number; exp: number };
      assert.equal(p1Claims.exp - p1Claims.iat, 60);

      const p2 = await fetch(`${baseUrl}/deputy/challenge`, { method: "POST" });
      assert.equal(p2.status, 429);
      assert.equal(
        ((await p2.json()) as { error: string }).error,
        "CHALLENGE_CAPACITY_EXCEEDED",
      );

      assert.equal(station.challengeCache.size, 1);
      assert.equal(station.auditChallengeCache.size, 1);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      store.close();
    }
  });
});
