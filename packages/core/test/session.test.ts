import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  CLOCK_SKEW_SECONDS,
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  JWS_TYPES,
  MAX_CLOCK_SKEW_SECONDS,
  computeJwkThumbprint,
  createPopRequest,
  decryptSessionResponse,
  encryptSessionResponse,
  exportPublicKeyJwk,
  generateAgreementKeyPair,
  generateSigningKeyPair,
  issueAuditChallenge,
  issueChallenge,
  signJws,
  utf8Decode,
  utf8Encode,
  verifyAndDecryptPopRequest,
  verifyAuditChallenge,
  verifyChallenge,
} from "../src/index.ts";
import type {
  DeputyErrorCode,
  IssueChallengeParams,
  VerifyChallengeParams,
  VerifyPopRequestParams,
} from "../src/index.ts";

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
      challengeExpiresAtMs: issued.expiresAtMs,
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
  });

  it("enforces <=60s challenge TTL, required aud/expectedAud, and ms-exact challengeExpiresAtMs (N6)", async () => {
    const station = await generateSigningKeyPair();
    const deputy = await generateSigningKeyPair();
    const stationKid = await computeJwkThumbprint(station.publicKey);
    const deputyKid = await computeJwkThumbprint(deputy.publicKey);
    const nowSec = Math.floor(NOW.getTime() / 1000);
    const body = utf8Encode('{"amount":100}');

    // ttlSeconds outside 1..60 rejected on issueChallenge and issueAuditChallenge
    for (const badTtl of [61, 120, 0, -1, 1.5, Number.NaN]) {
      await assert.rejects(
        issueChallenge({
          stationPrivateKey: station.privateKey,
          stationKid,
          aud: "station-1",
          ttlSeconds: badTtl,
          now: NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
      await assert.rejects(
        issueAuditChallenge({
          stationPrivateKey: station.privateKey,
          stationKid,
          ttlSeconds: badTtl,
          now: NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }

    const ch = await issueChallenge({
      stationPrivateKey: station.privateKey,
      stationKid,
      aud: "station-1",
      ttlSeconds: 60,
      now: NOW,
    });
    const verifiedCh = await verifyChallenge({
      challengeJws: ch.jws,
      stationPublicKey: station.publicKey,
      expectedStationKid: stationKid,
      expectedAud: "station-1",
      now: NOW,
    });
    const pop = await createPopRequest({
      deputySignPrivateKey: deputy.privateKey,
      deputySignKid: deputyKid,
      verifiedChallenge: verifiedCh,
      badgeJti: "badge-jti-n6",
      method: "POST",
      path: "/payroll/submit",
      body,
      now: NOW,
    });

    // Missing/invalid aud on issueChallenge -> INVALID_ARGUMENT
    for (const badAud of [undefined, "", "bad space", 123]) {
      await assert.rejects(
        issueChallenge({
          stationPrivateKey: station.privateKey,
          stationKid,
          aud: badAud,
          now: NOW,
        } as unknown as IssueChallengeParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }

    // Missing/invalid expectedAud on verifyChallenge -> INVALID_ARGUMENT
    for (const badAud of [undefined, "", "bad space", 123]) {
      await assert.rejects(
        verifyChallenge({
          challengeJws: ch.jws,
          stationPublicKey: station.publicKey,
          expectedAud: badAud,
          now: NOW,
        } as unknown as VerifyChallengeParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }

    // Signed challenge missing aud claim -> INVALID_CHALLENGE
    const epk = await exportPublicKeyJwk(ch.ephemeralPublicKey);
    const noAudJws = await signJws(
      {
        v: DEPUTY_PROTOCOL_VERSION,
        iss: stationKid,
        nonce: "nonce-no-aud-1234567890",
        epk,
        iat: nowSec,
        exp: nowSec + 60,
      },
      station.privateKey,
      { typ: JWS_TYPES.CHALLENGE, kid: stationKid },
    );
    await assert.rejects(
      verifyChallenge({
        challengeJws: noAudJws,
        stationPublicKey: station.publicKey,
        expectedAud: "station-1",
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CHALLENGE);
        return true;
      },
    );

    // Forged exp - iat === 61 rejected on both verifyChallenge and verifyAuditChallenge
    const overTtlChJws = await signJws(
      {
        v: DEPUTY_PROTOCOL_VERSION,
        iss: stationKid,
        aud: "station-1",
        nonce: "nonce-overttl-1234567890",
        epk,
        iat: nowSec,
        exp: nowSec + 61,
      },
      station.privateKey,
      { typ: JWS_TYPES.CHALLENGE, kid: stationKid },
    );
    await assert.rejects(
      verifyChallenge({
        challengeJws: overTtlChJws,
        stationPublicKey: station.publicKey,
        expectedAud: "station-1",
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CHALLENGE);
        return true;
      },
    );
    const overTtlAuditJws = await signJws(
      {
        v: DEPUTY_PROTOCOL_VERSION,
        iss: stationKid,
        nonce: "nonce-overttl-audit-1234",
        iat: nowSec,
        exp: nowSec + 61,
      },
      station.privateKey,
      { typ: JWS_TYPES.AUDIT_CHALLENGE, kid: stationKid },
    );
    await assert.rejects(
      verifyAuditChallenge({
        challengeJws: overTtlAuditJws,
        stationPublicKey: station.publicKey,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_CHALLENGE);
        return true;
      },
    );

    // nowSec - iat > 60 + skew -> CHALLENGE_EXPIRED
    const audit60 = await issueAuditChallenge({
      stationPrivateKey: station.privateKey,
      stationKid,
      ttlSeconds: 60,
      now: NOW,
    });
    const pastMaxAge = new Date(NOW.getTime() + (60 + CLOCK_SKEW_SECONDS + 2) * 1000);
    await assert.rejects(
      verifyChallenge({
        challengeJws: ch.jws,
        stationPublicKey: station.publicKey,
        expectedAud: "station-1",
        now: pastMaxAge,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CHALLENGE_EXPIRED);
        return true;
      },
    );
    await assert.rejects(
      verifyAuditChallenge({
        challengeJws: audit60.jws,
        stationPublicKey: station.publicKey,
        now: pastMaxAge,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CHALLENGE_EXPIRED);
        return true;
      },
    );

    // verifyAndDecryptPopRequest: missing/invalid challengeExpiresAtMs & challengeTtlSeconds > 60
    const basePopVerify = {
      transcriptJws: pop.transcriptJws,
      encryptedBody: pop.encryptedBody,
      deputySignPublicKey: deputy.publicKey,
      expectedDeputyKid: deputyKid,
      expectedNonce: ch.nonce,
      expectedStationKid: stationKid,
      expectedBadgeJti: "badge-jti-n6",
      expectedMethod: "POST",
      expectedPath: "/payroll/submit",
      stationEphemeralPrivateKey: ch.ephemeralPrivateKey,
      stationEphemeralPublicKey: ch.ephemeralPublicKey,
      challengeExpiresAtMs: ch.expiresAtMs,
      now: NOW,
    };
    for (const badExp of [
      undefined,
      null,
      0,
      -1,
      1.5,
      Number.NaN,
      Number.MAX_SAFE_INTEGER + 1,
      "1",
    ]) {
      await assert.rejects(
        verifyAndDecryptPopRequest({
          ...basePopVerify,
          challengeExpiresAtMs: badExp,
        } as unknown as VerifyPopRequestParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }
    await assert.rejects(
      verifyAndDecryptPopRequest({
        ...basePopVerify,
        challengeTtlSeconds: 61,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
        return true;
      },
    );

    // Exact challengeExpiresAtMs passes; +1ms and +500ms fail CHALLENGE_EXPIRED (no sec truncation)
    const atExactExpiry = await verifyAndDecryptPopRequest({
      ...basePopVerify,
      now: new Date(ch.expiresAtMs),
    });
    assert.deepEqual(atExactExpiry.plaintext, body);
    for (const deltaMs of [1, 500]) {
      await assert.rejects(
        verifyAndDecryptPopRequest({
          ...basePopVerify,
          now: new Date(ch.expiresAtMs + deltaMs),
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.CHALLENGE_EXPIRED);
          return true;
        },
      );
    }

    // Forged far-future challengeExpiresAtMs rejected as INVALID_TRANSCRIPT
    await assert.rejects(
      verifyAndDecryptPopRequest({
        ...basePopVerify,
        challengeExpiresAtMs: ch.expiresAtMs + 3_600_000,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_TRANSCRIPT);
        return true;
      },
    );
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
        expectedAud: "station-1",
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
        expectedAud: "station-1",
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
      aud: "payroll.station.local",
      now: NOW,
    });
    const verifiedCh = await verifyChallenge({
      challengeJws: ch.jws,
      stationPublicKey: station.publicKey,
      expectedAud: "payroll.station.local",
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
      challengeExpiresAtMs: ch.expiresAtMs,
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
      aud: "payroll.station.local",
      now: NOW,
    });
    const pop2 = await createPopRequest({
      deputySignPrivateKey: deputy.privateKey,
      deputySignKid: deputyKid,
      verifiedChallenge: await verifyChallenge({
        challengeJws: ch2.jws,
        stationPublicKey: station.publicKey,
        expectedAud: "payroll.station.local",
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

  it("caps clockSkewSeconds at MAX_CLOCK_SKEW_SECONDS (NEW-7)", async () => {
    assert.equal(MAX_CLOCK_SKEW_SECONDS, 300);

    const station = await generateSigningKeyPair();
    const deputy = await generateSigningKeyPair();
    const stationKid = await computeJwkThumbprint(station.publicKey);
    const deputyKid = await computeJwkThumbprint(deputy.publicKey);

    const ch = await issueChallenge({
      stationPrivateKey: station.privateKey,
      stationKid,
      aud: "station-1",
      ttlSeconds: 60,
      now: NOW,
    });
    const audit = await issueAuditChallenge({
      stationPrivateKey: station.privateKey,
      stationKid,
      ttlSeconds: 60,
      now: NOW,
    });
    const verifiedCh = await verifyChallenge({
      challengeJws: ch.jws,
      stationPublicKey: station.publicKey,
      expectedStationKid: stationKid,
      expectedAud: "station-1",
      now: NOW,
    });
    const pop = await createPopRequest({
      deputySignPrivateKey: deputy.privateKey,
      deputySignKid: deputyKid,
      verifiedChallenge: verifiedCh,
      badgeJti: "badge-skew",
      method: "POST",
      path: "/payroll/submit",
      body: utf8Encode('{"ok":true}'),
      now: NOW,
    });

    const nearExpiry = new Date(NOW.getTime() + (60 + 299) * 1000);
    const pastMaxSkew = new Date(NOW.getTime() + (60 + 301) * 1000);
    await verifyChallenge({
      challengeJws: ch.jws,
      stationPublicKey: station.publicKey,
      expectedAud: "station-1",
      clockSkewSeconds: MAX_CLOCK_SKEW_SECONDS,
      now: nearExpiry,
    });
    await verifyAuditChallenge({
      challengeJws: audit.jws,
      stationPublicKey: station.publicKey,
      clockSkewSeconds: MAX_CLOCK_SKEW_SECONDS,
      now: nearExpiry,
    });
    await verifyAndDecryptPopRequest({
      transcriptJws: pop.transcriptJws,
      encryptedBody: pop.encryptedBody,
      deputySignPublicKey: deputy.publicKey,
      expectedDeputyKid: deputyKid,
      expectedNonce: ch.nonce,
      expectedStationKid: stationKid,
      expectedBadgeJti: "badge-skew",
      expectedMethod: "POST",
      expectedPath: "/payroll/submit",
      stationEphemeralPrivateKey: ch.ephemeralPrivateKey,
      stationEphemeralPublicKey: ch.ephemeralPublicKey,
      challengeExpiresAtMs: ch.expiresAtMs,
      clockSkewSeconds: MAX_CLOCK_SKEW_SECONDS,
      now: NOW,
    });
    await assert.rejects(
      verifyChallenge({
        challengeJws: ch.jws,
        stationPublicKey: station.publicKey,
        expectedAud: "station-1",
        clockSkewSeconds: MAX_CLOCK_SKEW_SECONDS,
        now: pastMaxSkew,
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
        clockSkewSeconds: MAX_CLOCK_SKEW_SECONDS,
        now: pastMaxSkew,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.CHALLENGE_EXPIRED);
        return true;
      },
    );

    const badSkews: readonly unknown[] = [
      301,
      1e308,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      Number.NaN,
      -1,
      "30",
      null,
    ];
    for (const badSkew of badSkews) {
      await assert.rejects(
        verifyChallenge({
          challengeJws: ch.jws,
          stationPublicKey: station.publicKey,
          expectedAud: "station-1",
          clockSkewSeconds: badSkew,
          now: NOW,
        } as unknown as VerifyChallengeParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
      await assert.rejects(
        verifyAuditChallenge({
          challengeJws: audit.jws,
          stationPublicKey: station.publicKey,
          clockSkewSeconds: badSkew,
          now: NOW,
        } as unknown as Parameters<typeof verifyAuditChallenge>[0]),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
      await assert.rejects(
        verifyAndDecryptPopRequest({
          transcriptJws: pop.transcriptJws,
          encryptedBody: pop.encryptedBody,
          deputySignPublicKey: deputy.publicKey,
          expectedDeputyKid: deputyKid,
          expectedNonce: ch.nonce,
          expectedStationKid: stationKid,
          expectedBadgeJti: "badge-skew",
          expectedMethod: "POST",
          expectedPath: "/payroll/submit",
          stationEphemeralPrivateKey: ch.ephemeralPrivateKey,
          stationEphemeralPublicKey: ch.ephemeralPublicKey,
          challengeExpiresAtMs: ch.expiresAtMs,
          clockSkewSeconds: badSkew,
          now: NOW,
        } as unknown as VerifyPopRequestParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }
  });
});
