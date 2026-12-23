import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  CLOCK_SKEW_SECONDS,
  DEPUTY_ERROR_CODES,
  DeputyError,
  computeJwkThumbprint,
  createPopRequest,
  decryptSessionResponse,
  encryptSessionResponse,
  generateAgreementKeyPair,
  generateSigningKeyPair,
  issueAuditChallenge,
  issueChallenge,
  utf8Decode,
  utf8Encode,
  verifyAndDecryptPopRequest,
  verifyAuditChallenge,
  verifyChallenge,
} from "../src/index.ts";
import type { DeputyErrorCode } from "../src/index.ts";

function assertDeputyError(err: unknown, expectedCode: DeputyErrorCode): void {
  assert.ok(err instanceof DeputyError, `expected DeputyError, got ${String(err)}`);
  assert.equal(err.code, expectedCode);
}

const NOW = new Date("2026-12-23T01:00:00Z");

describe("2-round PoP sessions & audit challenges", () => {
  it("completes challenge -> PoP request -> decrypt -> encrypted response round-trip", async () => {
    const station = await generateSigningKeyPair();
    const deputy = await generateSigningKeyPair();
    const stationKid = await computeJwkThumbprint(station.publicKey);
    const deputyKid = await computeJwkThumbprint(deputy.publicKey);

    const issued = await issueChallenge({
      stationPrivateKey: station.privateKey,
      stationKid,
      aud: "payroll.station.local",
      now: NOW,
    });
    assert.equal(issued.ephemeralPrivateKey.extractable, false);

    const verifiedChallenge = await verifyChallenge({
      challengeJws: issued.jws,
      stationPublicKey: station.publicKey,
      expectedStationKid: stationKid,
      expectedAud: "payroll.station.local",
      now: NOW,
    });

    const body = utf8Encode('{"amount":4200}');
    const pop = await createPopRequest({
      deputySignPrivateKey: deputy.privateKey,
      deputySignKid: deputyKid,
      verifiedChallenge,
      badgeJti: "badge-jti-1",
      method: "POST",
      path: "/payroll/submit",
      body,
      now: NOW,
    });

    const verifiedReq = await verifyAndDecryptPopRequest({
      transcriptJws: pop.transcriptJws,
      encryptedBody: pop.encryptedBody,
      deputySignPublicKey: deputy.publicKey,
      expectedDeputyKid: deputyKid,
      expectedNonce: issued.nonce,
      expectedStationKid: stationKid,
      expectedBadgeJti: "badge-jti-1",
      expectedMethod: "POST",
      expectedPath: "/payroll/submit",
      stationEphemeralPrivateKey: issued.ephemeralPrivateKey,
      stationEphemeralPublicKey: issued.ephemeralPublicKey,
      now: NOW,
    });
    assert.deepEqual(verifiedReq.plaintext, body);

    const responseBytes = utf8Encode('{"status":"accepted"}');
    const encRes = await encryptSessionResponse(
      verifiedReq.resKey,
      responseBytes,
      pop.transcriptJws,
    );
    const decRes = await decryptSessionResponse(
      pop.resKey,
      encRes,
      pop.transcriptJws,
    );
    assert.equal(utf8Decode(decRes), '{"status":"accepted"}');

    // Custom ttlSeconds > 60 succeeds when caller passes challengeTtlSeconds
    const longCh = await issueChallenge({
      stationPrivateKey: station.privateKey,
      stationKid,
      ttlSeconds: 120,
      now: NOW,
    });
    const longPop = await createPopRequest({
      deputySignPrivateKey: deputy.privateKey,
      deputySignKid: deputyKid,
      verifiedChallenge: await verifyChallenge({
        challengeJws: longCh.jws,
        stationPublicKey: station.publicKey,
        now: NOW,
      }),
      badgeJti: "badge-jti-long",
      method: "POST",
      path: "/payroll/submit",
      body,
      now: NOW,
    });
    const laterNow = new Date(NOW.getTime() + 95_000);
    const verifiedLong = await verifyAndDecryptPopRequest({
      transcriptJws: longPop.transcriptJws,
      encryptedBody: longPop.encryptedBody,
      deputySignPublicKey: deputy.publicKey,
      expectedNonce: longCh.nonce,
      expectedStationKid: stationKid,
      expectedBadgeJti: "badge-jti-long",
      expectedMethod: "POST",
      expectedPath: "/payroll/submit",
      stationEphemeralPrivateKey: longCh.ephemeralPrivateKey,
      stationEphemeralPublicKey: longCh.ephemeralPublicKey,
      challengeTtlSeconds: 120,
      now: laterNow,
    });
    assert.deepEqual(verifiedLong.plaintext, body);
  });

  it("isolates audit challenges from PoP challenges and enforces expiry & aud", async () => {
    const station = await generateSigningKeyPair();
    const stationKid = await computeJwkThumbprint(station.publicKey);

    const audit = await issueAuditChallenge({
      stationPrivateKey: station.privateKey,
      stationKid,
      ttlSeconds: 30,
      now: NOW,
    });
    const verifiedAudit = await verifyAuditChallenge({
      challengeJws: audit.jws,
      stationPublicKey: station.publicKey,
      expectedStationKid: stationKid,
      now: NOW,
    });
    assert.equal(verifiedAudit.nonce, audit.nonce);

    // Cross-protocol confusion blocked
    const popCh = await issueChallenge({
      stationPrivateKey: station.privateKey,
      stationKid,
      aud: "station-1",
      ttlSeconds: 30,
      now: NOW,
    });
    await assert.rejects(
      verifyChallenge({
        challengeJws: audit.jws,
        stationPublicKey: station.publicKey,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_TYP);
        return true;
      },
    );
    await assert.rejects(
      verifyAuditChallenge({
        challengeJws: popCh.jws,
        stationPublicKey: station.publicKey,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_TYP);
        return true;
      },
    );

    // Challenge aud mismatch & expiry blocked
    await assert.rejects(
      verifyChallenge({
        challengeJws: popCh.jws,
        stationPublicKey: station.publicKey,
        expectedAud: "station-2",
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CHALLENGE);
        return true;
      },
    );
    const expiredNow = new Date(NOW.getTime() + (30 + CLOCK_SKEW_SECONDS + 2) * 1000);
    await assert.rejects(
      verifyChallenge({
        challengeJws: popCh.jws,
        stationPublicKey: station.publicKey,
        now: expiredNow,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CHALLENGE_EXPIRED);
        return true;
      },
    );
    await assert.rejects(
      verifyAuditChallenge({
        challengeJws: audit.jws,
        stationPublicKey: station.publicKey,
        now: expiredNow,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CHALLENGE_EXPIRED);
        return true;
      },
    );
  });

  it("blocks nonce/station/badge/method/path swaps, ephemeral key MITM, AAD swap, and response cross-session replay", async () => {
    const station = await generateSigningKeyPair();
    const deputy = await generateSigningKeyPair();
    const mitmEph = await generateAgreementKeyPair();
    const stationKid = await computeJwkThumbprint(station.publicKey);
    const deputyKid = await computeJwkThumbprint(deputy.publicKey);

    const ch = await issueChallenge({
      stationPrivateKey: station.privateKey,
      stationKid,
      now: NOW,
    });
    const verifiedCh = await verifyChallenge({
      challengeJws: ch.jws,
      stationPublicKey: station.publicKey,
      now: NOW,
    });
    const pop = await createPopRequest({
      deputySignPrivateKey: deputy.privateKey,
      deputySignKid: deputyKid,
      verifiedChallenge: verifiedCh,
      badgeJti: "badge-1",
      method: "POST",
      path: "/payroll/submit",
      body: utf8Encode("payload"),
      now: NOW,
    });

    const baseVerify = {
      transcriptJws: pop.transcriptJws,
      encryptedBody: pop.encryptedBody,
      deputySignPublicKey: deputy.publicKey,
      expectedDeputyKid: deputyKid,
      expectedNonce: ch.nonce,
      expectedStationKid: stationKid,
      expectedBadgeJti: "badge-1",
      expectedMethod: "POST",
      expectedPath: "/payroll/submit",
      stationEphemeralPrivateKey: ch.ephemeralPrivateKey,
      stationEphemeralPublicKey: ch.ephemeralPublicKey,
      now: NOW,
    };

    const transcriptMismatches = [
      { ...baseVerify, expectedNonce: "other-nonce" },
      { ...baseVerify, expectedStationKid: "other-station" },
      { ...baseVerify, expectedBadgeJti: "other-badge" },
      { ...baseVerify, expectedMethod: "DELETE" },
      { ...baseVerify, expectedPath: "/admin/delete" },
      {
        ...baseVerify,
        stationEphemeralPrivateKey: mitmEph.privateKey,
        stationEphemeralPublicKey: mitmEph.publicKey,
      },
    ];
    for (const bad of transcriptMismatches) {
      await assert.rejects(verifyAndDecryptPopRequest(bad), (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT);
        return true;
      });
    }

    // Wrong response AAD (swapped transcriptJws) fails with opaque DECRYPT_FAILED
    const ch2 = await issueChallenge({
      stationPrivateKey: station.privateKey,
      stationKid,
      now: NOW,
    });
    const pop2 = await createPopRequest({
      deputySignPrivateKey: deputy.privateKey,
      deputySignKid: deputyKid,
      verifiedChallenge: await verifyChallenge({
        challengeJws: ch2.jws,
        stationPublicKey: station.publicKey,
        now: NOW,
      }),
      badgeJti: "badge-1",
      method: "POST",
      path: "/payroll/submit",
      body: utf8Encode("payload"),
      now: NOW,
    });
    const encRes = await encryptSessionResponse(
      pop.resKey, // symmetric check with wrong transcript JWS AAD
      utf8Encode("res"),
      pop.transcriptJws,
    ).catch(() => null);
    assert.equal(encRes, null); // deputy.resKey lacks encrypt usage!

    const stReq = await verifyAndDecryptPopRequest(baseVerify);
    const realEncRes = await encryptSessionResponse(
      stReq.resKey,
      utf8Encode("res"),
      pop.transcriptJws,
    );
    await assert.rejects(
      decryptSessionResponse(pop.resKey, realEncRes, pop2.transcriptJws),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.DECRYPT_FAILED);
        assert.equal((err as Error).cause, undefined);
        return true;
      },
    );
  });
});
