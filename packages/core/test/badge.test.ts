import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  CLOCK_SKEW_SECONDS,
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  JWS_TYPES,
  computeJwkThumbprint,
  generateAgreementKeyPair,
  generateSigningKeyPair,
  issueBadge,
  issueBadgeCrl,
  sealBadge,
  signJws,
  unsealBadge,
  verifyBadge,
  verifyBadgeCrl,
} from "../src/index.ts";
import type { DeputyErrorCode } from "../src/index.ts";

function assertDeputyError(err: unknown, expectedCode: DeputyErrorCode): void {
  assert.ok(err instanceof DeputyError, `expected DeputyError, got ${String(err)}`);
  assert.equal(err.code, expectedCode);
}

const NOW = new Date("2026-12-23T00:00:00Z");
const NOW_SEC = Math.floor(NOW.getTime() / 1000);

describe("badges & badge revocation list (BCRL)", () => {
  it("issues, seals, unseals, and verifies a Badge end-to-end", async () => {
    const sheriff = await generateSigningKeyPair();
    const deputySign = await generateSigningKeyPair();
    const deputyEnc = await generateAgreementKeyPair();
    const sheriffKid = await computeJwkThumbprint(sheriff.publicKey);
    const deputySignKid = await computeJwkThumbprint(deputySign.publicKey);

    const badge = await issueBadge({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      deputySignKid,
      aud: "payroll.station.local",
      actions: ["payroll:submit", "payroll:status"],
      maxUses: 3,
      exp: NOW_SEC + 3600,
      now: NOW,
    });
    assert.equal(badge.claims.iat, NOW_SEC);
    assert.equal(badge.claims.nbf, NOW_SEC);

    const envelope = await sealBadge({
      badgeJws: badge.jws,
      deputyEncPublicKey: deputyEnc.publicKey,
      sheriffKid,
    });
    const unsealedJws = await unsealBadge({
      envelope: JSON.stringify(envelope),
      deputyEncPrivateKey: deputyEnc.privateKey,
      deputyEncPublicKey: deputyEnc.publicKey,
      expectedSenderKid: sheriffKid,
    });
    assert.equal(unsealedJws, badge.jws);

    const cleanCrl = await issueBadgeCrl({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      version: 1,
      validSeconds: 3600,
      now: NOW,
    });
    const verifiedCrl = await verifyBadgeCrl({
      bcrlJws: cleanCrl.jws,
      sheriffPublicKey: sheriff.publicKey,
      expectedSheriffKid: sheriffKid,
      minVersion: 1,
      now: NOW,
    });

    const verified = await verifyBadge({
      badgeJws: unsealedJws,
      sheriffPublicKey: sheriff.publicKey,
      expectedSheriffKid: sheriffKid,
      expectedDeputyKid: deputySignKid,
      expectedAud: "payroll.station.local",
      requiredAction: "payroll:submit",
      verifiedBcrl: verifiedCrl,
      now: NOW,
    });
    assert.equal(verified.claims.jti, badge.claims.jti);
    assert.equal(verified.claims.max_uses, 3);
  });

  it("rejects wildcards, wrong aud/action/sub, iss spoofing, skew violations, and malformed claims", async () => {
    const sheriff = await generateSigningKeyPair();
    const otherSheriff = await generateSigningKeyPair();
    const deputyA = await generateSigningKeyPair();
    const deputyB = await generateSigningKeyPair();
    const sheriffKid = await computeJwkThumbprint(sheriff.publicKey);
    const otherSheriffKid = await computeJwkThumbprint(otherSheriff.publicKey);
    const deputyAKid = await computeJwkThumbprint(deputyA.publicKey);
    const deputyBKid = await computeJwkThumbprint(deputyB.publicKey);

    const badge = await issueBadge({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      deputySignKid: deputyAKid,
      aud: "station-1",
      actions: ["labs:read"],
      maxUses: 1,
      nbf: NOW_SEC + 100,
      exp: NOW_SEC + 700,
      now: NOW,
    });

    const validNow = new Date((NOW_SEC + 200) * 1000);
    // Deputy B trying to present Deputy A's badge
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedDeputyKid: deputyBKid,
        expectedAud: "station-1",
        requiredAction: "labs:read",
        now: validNow,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.KID_MISMATCH);
        return true;
      },
    );
    // Wrong audience
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedAud: "station-2",
        requiredAction: "labs:read",
        now: validNow,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BADGE_AUD_MISMATCH);
        return true;
      },
    );
    // Unlisted action
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedAud: "station-1",
        requiredAction: "labs:write",
        now: validNow,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BADGE_ACTION_DENIED);
        return true;
      },
    );
    // Validity window with ±30s skew
    await verifyBadge({
      badgeJws: badge.jws,
      sheriffPublicKey: sheriff.publicKey,
      expectedAud: "station-1",
      requiredAction: "labs:read",
      now: new Date((NOW_SEC + 100 - (CLOCK_SKEW_SECONDS - 1)) * 1000),
    });
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedAud: "station-1",
        requiredAction: "labs:read",
        now: new Date((NOW_SEC + 100 - (CLOCK_SKEW_SECONDS + 2)) * 1000),
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BADGE_NOT_YET_VALID);
        return true;
      },
    );
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedAud: "station-1",
        requiredAction: "labs:read",
        now: new Date((NOW_SEC + 700 + (CLOCK_SKEW_SECONDS + 2)) * 1000),
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BADGE_EXPIRED);
        return true;
      },
    );

    // Wildcards, duplicate actions, bad max_uses, exp <= nbf, extra fields rejected
    for (const badActions of [[], ["*"], ["labs:*"], ["labs:read", "labs:read"], ["bad space"]]) {
      await assert.rejects(
        issueBadge({
          sheriffPrivateKey: sheriff.privateKey,
          sheriffKid,
          deputySignKid: deputyAKid,
          aud: "station-1",
          actions: badActions,
          maxUses: 1,
          exp: NOW_SEC + 60,
          now: NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BADGE);
          return true;
        },
      );
    }
    await assert.rejects(
      issueBadge({
        sheriffPrivateKey: sheriff.privateKey,
        sheriffKid,
        deputySignKid: deputyAKid,
        aud: "station-1",
        actions: ["labs:read"],
        maxUses: 0,
        exp: NOW_SEC + 60,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BADGE);
        return true;
      },
    );
    await assert.rejects(
      issueBadge({
        sheriffPrivateKey: sheriff.privateKey,
        sheriffKid,
        deputySignKid: deputyAKid,
        aud: "station-1",
        actions: ["labs:read"],
        maxUses: 1,
        nbf: NOW_SEC + 60,
        exp: NOW_SEC + 60,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BADGE);
        return true;
      },
    );

    // iss !== header.kid rejected
    const spoofedIssJws = await signJws(
      {
        v: DEPUTY_PROTOCOL_VERSION,
        jti: "jti-1",
        iss: otherSheriffKid,
        sub: deputyAKid,
        aud: "station-1",
        actions: ["labs:read"],
        iat: NOW_SEC,
        nbf: NOW_SEC,
        exp: NOW_SEC + 600,
        max_uses: 1,
      },
      sheriff.privateKey,
      { typ: JWS_TYPES.BADGE, kid: sheriffKid },
    );
    await assert.rejects(
      verifyBadge({
        badgeJws: spoofedIssJws,
        sheriffPublicKey: sheriff.publicKey,
        expectedAud: "station-1",
        requiredAction: "labs:read",
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BADGE);
        return true;
      },
    );

    // BCRL from wrong Sheriff rejected when checking revocation
    const wrongCrl = await issueBadgeCrl({
      sheriffPrivateKey: otherSheriff.privateKey,
      sheriffKid: otherSheriffKid,
      version: 1,
      now: NOW,
    });
    const verifiedWrongCrl = await verifyBadgeCrl({
      bcrlJws: wrongCrl.jws,
      sheriffPublicKey: otherSheriff.publicKey,
      now: NOW,
    });
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedAud: "station-1",
        requiredAction: "labs:read",
        verifiedBcrl: verifiedWrongCrl,
        now: validNow,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
        return true;
      },
    );
  });

  it("enforces BCRL carry-forward revocation, monotonic version rollback, expiry, and iss binding", async () => {
    const sheriff = await generateSigningKeyPair();
    const deputy = await generateSigningKeyPair();
    const otherSheriff = await generateSigningKeyPair();
    const sheriffKid = await computeJwkThumbprint(sheriff.publicKey);
    const deputyKid = await computeJwkThumbprint(deputy.publicKey);
    const otherKid = await computeJwkThumbprint(otherSheriff.publicKey);

    const b1 = await issueBadge({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      deputySignKid: deputyKid,
      aud: "st",
      actions: ["pay"],
      maxUses: 1,
      exp: NOW_SEC + 7200,
      now: NOW,
    });
    const b2 = await issueBadge({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      deputySignKid: deputyKid,
      aud: "st",
      actions: ["pay"],
      maxUses: 1,
      exp: NOW_SEC + 7200,
      now: NOW,
    });

    const crl1 = await issueBadgeCrl({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      version: 1,
      entries: [{ jti: b1.claims.jti, revoked_at: NOW_SEC, reason: "leaked" }],
      validSeconds: 3600,
      now: NOW,
    });
    const vCrl1 = await verifyBadgeCrl({
      bcrlJws: crl1.jws,
      sheriffPublicKey: sheriff.publicKey,
      minVersion: 1,
      now: NOW,
    });

    // Version rollback blocked on issue and verify
    await assert.rejects(
      issueBadgeCrl({
        sheriffPrivateKey: sheriff.privateKey,
        sheriffKid,
        version: 1,
        previousBcrl: vCrl1,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BCRL_ROLLBACK);
        return true;
      },
    );
    await assert.rejects(
      verifyBadgeCrl({
        bcrlJws: crl1.jws,
        sheriffPublicKey: sheriff.publicKey,
        minVersion: 2,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BCRL_ROLLBACK);
        return true;
      },
    );

    // Carry-forward preserves b1 when revoking b2
    const crl2 = await issueBadgeCrl({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      version: 2,
      previousBcrl: vCrl1,
      entries: [{ jti: b2.claims.jti, revoked_at: NOW_SEC + 10 }],
      validSeconds: 3600,
      now: NOW,
    });
    const vCrl2 = await verifyBadgeCrl({
      bcrlJws: crl2.jws,
      sheriffPublicKey: sheriff.publicKey,
      minVersion: 2,
      now: NOW,
    });
    assert.equal(vCrl2.revokedJtis.has(b1.claims.jti), true);
    assert.equal(vCrl2.revokedJtis.has(b2.claims.jti), true);

    await assert.rejects(
      verifyBadge({
        badgeJws: b1.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedAud: "st",
        requiredAction: "pay",
        verifiedBcrl: vCrl2,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BADGE_REVOKED);
        return true;
      },
    );

    // Expired & not-yet-valid BCRL rejected
    await assert.rejects(
      verifyBadgeCrl({
        bcrlJws: crl2.jws,
        sheriffPublicKey: sheriff.publicKey,
        now: new Date((NOW_SEC + 3600 + CLOCK_SKEW_SECONDS + 2) * 1000),
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BCRL_EXPIRED);
        return true;
      },
    );
    await assert.rejects(
      verifyBadgeCrl({
        bcrlJws: crl2.jws,
        sheriffPublicKey: sheriff.publicKey,
        now: new Date((NOW_SEC - CLOCK_SKEW_SECONDS - 2) * 1000),
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
        return true;
      },
    );

    // iss mismatch & duplicate jti rejected
    const spoofedBcrl = await signJws(
      {
        v: DEPUTY_PROTOCOL_VERSION,
        iss: otherKid,
        version: 3,
        issued_at: NOW_SEC,
        expires_at: NOW_SEC + 60,
        revoked: [],
      },
      sheriff.privateKey,
      { typ: JWS_TYPES.BADGE_CRL, kid: sheriffKid },
    );
    await assert.rejects(
      verifyBadgeCrl({
        bcrlJws: spoofedBcrl,
        sheriffPublicKey: sheriff.publicKey,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
        return true;
      },
    );

    await assert.rejects(
      issueBadgeCrl({
        sheriffPrivateKey: sheriff.privateKey,
        sheriffKid,
        version: 3,
        entries: [
          { jti: "dup-jti", revoked_at: NOW_SEC },
          { jti: "dup-jti", revoked_at: NOW_SEC + 1 },
        ],
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
        return true;
      },
    );
  });
});
