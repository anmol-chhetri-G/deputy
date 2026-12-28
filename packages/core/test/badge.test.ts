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
import type {
  BadgeCrlEntry,
  DeputyErrorCode,
  VerifiedBadgeCrl,
  VerifyBadgeCrlParams,
  VerifyBadgeParams,
} from "../src/index.ts";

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

    const badgeCrlNow = new Date((NOW_SEC - 100) * 1000);
    const verifiedSheriffBcrl = await verifyBadgeCrl({
      bcrlJws: (
        await issueBadgeCrl({
          sheriffPrivateKey: sheriff.privateKey,
          sheriffKid,
          version: 1,
          validSeconds: 3600,
          now: badgeCrlNow,
        })
      ).jws,
      sheriffPublicKey: sheriff.publicKey,
      expectedSheriffKid: sheriffKid,
      minVersion: 1,
      now: badgeCrlNow,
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
        verifiedBcrl: verifiedSheriffBcrl,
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
        expectedDeputyKid: deputyAKid,
        expectedAud: "station-2",
        requiredAction: "labs:read",
        verifiedBcrl: verifiedSheriffBcrl,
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
        expectedDeputyKid: deputyAKid,
        expectedAud: "station-1",
        requiredAction: "labs:write",
        verifiedBcrl: verifiedSheriffBcrl,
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
      expectedDeputyKid: deputyAKid,
      expectedAud: "station-1",
      requiredAction: "labs:read",
      verifiedBcrl: verifiedSheriffBcrl,
      now: new Date((NOW_SEC + 100 - (CLOCK_SKEW_SECONDS - 1)) * 1000),
    });
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedDeputyKid: deputyAKid,
        expectedAud: "station-1",
        requiredAction: "labs:read",
        verifiedBcrl: verifiedSheriffBcrl,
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
        expectedDeputyKid: deputyAKid,
        expectedAud: "station-1",
        requiredAction: "labs:read",
        verifiedBcrl: verifiedSheriffBcrl,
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
        expectedDeputyKid: deputyAKid,
        expectedAud: "station-1",
        requiredAction: "labs:read",
        verifiedBcrl: verifiedSheriffBcrl,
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
      minVersion: 1,
      now: NOW,
    });
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedDeputyKid: deputyAKid,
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
        expectedDeputyKid: deputyKid,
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
        minVersion: 2,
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
        minVersion: 2,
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
        minVersion: 1,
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
        version: 1,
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

  it("hardens issueBadgeCrl previousBcrl chaining and verifyBadgeCrl minVersion/immutability (N4-N5)", async () => {
    const sheriff = await generateSigningKeyPair();
    const otherSheriff = await generateSigningKeyPair();
    const sheriffKid = await computeJwkThumbprint(sheriff.publicKey);
    const otherKid = await computeJwkThumbprint(otherSheriff.publicKey);

    const crl1 = await issueBadgeCrl({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      version: 1,
      entries: [{ jti: "jti-1", revoked_at: NOW_SEC, reason: "compromised" }],
      validSeconds: 60,
      now: NOW,
    });
    const vCrl1 = await verifyBadgeCrl({
      bcrlJws: crl1.jws,
      sheriffPublicKey: sheriff.publicKey,
      minVersion: 1,
      now: NOW,
    });

    // N4: version > 1 without previousBcrl -> INVALID_BCRL
    await assert.rejects(
      issueBadgeCrl({
        sheriffPrivateKey: sheriff.privateKey,
        sheriffKid,
        version: 2,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
        return true;
      },
    );

    // N4: version <= previousBcrl.version -> BCRL_ROLLBACK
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

    // N4: non-string sheriffKid -> INVALID_ARGUMENT (never raw TypeError)
    for (const badKid of [undefined, null, 123, ""]) {
      await assert.rejects(
        issueBadgeCrl({
          sheriffPrivateKey: sheriff.privateKey,
          sheriffKid: badKid as unknown as string,
          version: 2,
          previousBcrl: vCrl1,
          now: NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }

    // N4: expired previousBcrl still rotates forward cleanly, preserving original metadata
    const laterNow = new Date((NOW_SEC + 7200) * 1000);
    const crl2 = await issueBadgeCrl({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      version: 2,
      previousBcrl: vCrl1,
      entries: [
        { jti: "jti-1", revoked_at: NOW_SEC + 999, reason: "overwritten" },
        { jti: "jti-2", revoked_at: NOW_SEC + 7200 },
      ],
      validSeconds: 3600,
      now: laterNow,
    });
    assert.deepEqual(crl2.claims.revoked[0], {
      jti: "jti-1",
      revoked_at: NOW_SEC,
      reason: "compromised",
    });
    assert.deepEqual(crl2.claims.revoked[1], {
      jti: "jti-2",
      revoked_at: NOW_SEC + 7200,
    });

    // N4: non-object entries in params.entries -> INVALID_BCRL (not raw TypeError)
    await assert.rejects(
      issueBadgeCrl({
        sheriffPrivateKey: sheriff.privateKey,
        sheriffKid,
        version: 1,
        entries: [null as unknown as BadgeCrlEntry],
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
        return true;
      },
    );

    // N4: malformed previousBcrl cases -> INVALID_BCRL
    const deletedInternal = new Set(vCrl1.revokedJtis);
    Set.prototype.delete.call(deletedInternal, "jti-1");
    const extraSet = new Set([...vCrl1.revokedJtis, "extra"]);
    const spoofedSizeSet = new Set(vCrl1.revokedJtis);
    spoofedSizeSet.add("extra-hidden");
    Object.defineProperty(spoofedSizeSet, "size", { get: () => 1 });
    const fakeSet = Object.create(Set.prototype, {
      size: { get: () => 1 },
      has: { value: () => true },
    });
    const sparseRevoked: BadgeCrlEntry[] = [];
    sparseRevoked.length = 1;
    const badPrevList: readonly unknown[] = [
      null,
      { ...vCrl1, claims: { ...vCrl1.claims, iss: otherKid } },
      { ...vCrl1, claims: { ...vCrl1.claims, version: 99 } },
      { ...vCrl1, revokedJtis: deletedInternal },
      { ...vCrl1, revokedJtis: extraSet },
      { ...vCrl1, revokedJtis: spoofedSizeSet },
      { ...vCrl1, revokedJtis: fakeSet },
      { ...vCrl1, claims: { ...vCrl1.claims, revoked: sparseRevoked } },
    ];
    for (const badPrev of badPrevList) {
      await assert.rejects(
        issueBadgeCrl({
          sheriffPrivateKey: sheriff.privateKey,
          sheriffKid,
          version: 2,
          previousBcrl: badPrev as VerifiedBadgeCrl,
          now: NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
          return true;
        },
      );
    }

    // N4: single-read snapshot proof across previousBcrl getters
    const counts = {
      issuerKid: 0,
      version: 0,
      claims: 0,
      revokedJtis: 0,
      claimsV: 0,
      claimsIss: 0,
      claimsVersion: 0,
      claimsIssuedAt: 0,
      claimsExpiresAt: 0,
      claimsRevoked: 0,
    };
    const spyingPrev: VerifiedBadgeCrl = {
      header: vCrl1.header,
      get issuerKid() {
        counts.issuerKid++;
        return counts.issuerKid === 1 ? vCrl1.issuerKid : otherKid;
      },
      get version() {
        counts.version++;
        return counts.version === 1 ? vCrl1.version : 99;
      },
      get claims() {
        counts.claims++;
        return {
          get v() {
            counts.claimsV++;
            return vCrl1.claims.v;
          },
          get iss() {
            counts.claimsIss++;
            return counts.claimsIss === 1 ? vCrl1.claims.iss : otherKid;
          },
          get version() {
            counts.claimsVersion++;
            return vCrl1.claims.version;
          },
          get issued_at() {
            counts.claimsIssuedAt++;
            return vCrl1.claims.issued_at;
          },
          get expires_at() {
            counts.claimsExpiresAt++;
            return vCrl1.claims.expires_at;
          },
          get revoked() {
            counts.claimsRevoked++;
            return vCrl1.claims.revoked;
          },
        };
      },
      get revokedJtis() {
        counts.revokedJtis++;
        return counts.revokedJtis === 1 ? vCrl1.revokedJtis : new Set<string>();
      },
    };
    const fromSpy = await issueBadgeCrl({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      version: 2,
      previousBcrl: spyingPrev,
      now: NOW,
    });
    assert.equal(fromSpy.claims.revoked[0]?.jti, "jti-1");
    assert.deepEqual(counts, {
      issuerKid: 1,
      version: 1,
      claims: 1,
      revokedJtis: 1,
      claimsV: 1,
      claimsIss: 1,
      claimsVersion: 1,
      claimsIssuedAt: 1,
      claimsExpiresAt: 1,
      claimsRevoked: 1,
    });

    // N5: minVersion 0/-0 pass, === pass vs -1 BCRL_ROLLBACK, invalid values -> INVALID_ARGUMENT
    for (const floor of [0, -0]) {
      const ok = await verifyBadgeCrl({
        bcrlJws: crl1.jws,
        sheriffPublicKey: sheriff.publicKey,
        minVersion: floor,
        now: NOW,
      });
      assert.equal(ok.version, 1);
    }
    const vCrl2 = await verifyBadgeCrl({
      bcrlJws: crl2.jws,
      sheriffPublicKey: sheriff.publicKey,
      minVersion: 2,
      now: laterNow,
    });
    assert.equal(vCrl2.version, 2);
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
    const badMinValues: readonly unknown[] = [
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
    for (const badMin of badMinValues) {
      await assert.rejects(
        verifyBadgeCrl({
          bcrlJws: crl1.jws,
          sheriffPublicKey: sheriff.publicKey,
          minVersion: badMin,
          now: NOW,
        } as unknown as VerifyBadgeCrlParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }

    // N5: returned VerifiedBadgeCrl is deeply frozen and revokedJtis blocks mutations
    assert.equal(Object.isFrozen(vCrl2), true);
    assert.equal(Object.isFrozen(vCrl2.header), true);
    assert.equal(Object.isFrozen(vCrl2.claims), true);
    assert.equal(Object.isFrozen(vCrl2.claims.revoked), true);
    assert.equal(Object.isFrozen(vCrl2.claims.revoked[0]), true);
    assert.equal(Object.isFrozen(vCrl2.revokedJtis), true);
    assert.equal(vCrl2.revokedJtis instanceof Set, true);
    assert.equal(vCrl2.revokedJtis.has("jti-1"), true);
    assert.equal(vCrl2.revokedJtis.has("jti-2"), true);
    const mutable = vCrl2.revokedJtis as Set<string>;
    assert.throws(() => mutable.add("dead"), TypeError);
    assert.throws(() => mutable.delete("jti-1"), TypeError);
    assert.throws(() => mutable.clear(), TypeError);
    assert.equal(vCrl2.revokedJtis.size, 2);
  });

  it("enforces required expectedDeputyKid, required verifiedBcrl, freshness, consistency, and single-read snapshotting (N1-N3)", async () => {
    const sheriff = await generateSigningKeyPair();
    const otherSheriff = await generateSigningKeyPair();
    const deputy = await generateSigningKeyPair();
    const otherDeputy = await generateSigningKeyPair();
    const sheriffKid = await computeJwkThumbprint(sheriff.publicKey);
    const otherSheriffKid = await computeJwkThumbprint(otherSheriff.publicKey);
    const deputyKid = await computeJwkThumbprint(deputy.publicKey);
    const otherDeputyKid = await computeJwkThumbprint(otherDeputy.publicKey);

    const badge = await issueBadge({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      deputySignKid: deputyKid,
      aud: "st",
      actions: ["pay"],
      maxUses: 1,
      nbf: NOW_SEC - 600,
      exp: NOW_SEC + 7200,
      now: new Date((NOW_SEC - 600) * 1000),
    });
    const revokedBadge = await issueBadge({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      deputySignKid: deputyKid,
      aud: "st",
      actions: ["pay"],
      maxUses: 1,
      nbf: NOW_SEC - 600,
      exp: NOW_SEC + 7200,
      now: new Date((NOW_SEC - 600) * 1000),
    });
    const bcrl = await issueBadgeCrl({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      version: 1,
      entries: [{ jti: revokedBadge.claims.jti, revoked_at: NOW_SEC }],
      validSeconds: 3600,
      now: NOW,
    });
    const vBcrl = await verifyBadgeCrl({
      bcrlJws: bcrl.jws,
      sheriffPublicKey: sheriff.publicKey,
      minVersion: 1,
      now: NOW,
    });

    // N1: missing/undefined/empty/whitespace/non-string expectedDeputyKid -> INVALID_ARGUMENT
    for (const badDeputy of [undefined, "", "bad space", 123, null]) {
      await assert.rejects(
        verifyBadge({
          badgeJws: badge.jws,
          sheriffPublicKey: sheriff.publicKey,
          expectedDeputyKid: badDeputy,
          expectedAud: "st",
          requiredAction: "pay",
          verifiedBcrl: vBcrl,
          now: NOW,
        } as unknown as VerifyBadgeParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }
    // Wrong valid expectedDeputyKid -> KID_MISMATCH
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedDeputyKid: otherDeputyKid,
        expectedAud: "st",
        requiredAction: "pay",
        verifiedBcrl: vBcrl,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.KID_MISMATCH);
        return true;
      },
    );

    // N2: missing/undefined/null/primitive verifiedBcrl -> INVALID_BCRL
    for (const badBcrl of [undefined, null, "not-an-object", 42]) {
      await assert.rejects(
        verifyBadge({
          badgeJws: badge.jws,
          sheriffPublicKey: sheriff.publicKey,
          expectedDeputyKid: deputyKid,
          expectedAud: "st",
          requiredAction: "pay",
          verifiedBcrl: badBcrl,
          now: NOW,
        } as unknown as VerifyBadgeParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
          return true;
        },
      );
    }

    // N3: skew boundary pass + custom clockSkewSeconds rejection + expired/not-yet-valid
    await verifyBadge({
      badgeJws: badge.jws,
      sheriffPublicKey: sheriff.publicKey,
      expectedDeputyKid: deputyKid,
      expectedAud: "st",
      requiredAction: "pay",
      verifiedBcrl: vBcrl,
      now: new Date((NOW_SEC - (CLOCK_SKEW_SECONDS - 1)) * 1000),
    });
    await verifyBadge({
      badgeJws: badge.jws,
      sheriffPublicKey: sheriff.publicKey,
      expectedDeputyKid: deputyKid,
      expectedAud: "st",
      requiredAction: "pay",
      verifiedBcrl: vBcrl,
      now: new Date((NOW_SEC + 3600 + (CLOCK_SKEW_SECONDS - 1)) * 1000),
    });
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedDeputyKid: deputyKid,
        expectedAud: "st",
        requiredAction: "pay",
        verifiedBcrl: vBcrl,
        clockSkewSeconds: 5,
        now: new Date((NOW_SEC + 3600 + 6) * 1000),
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BCRL_EXPIRED);
        return true;
      },
    );
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedDeputyKid: deputyKid,
        expectedAud: "st",
        requiredAction: "pay",
        verifiedBcrl: vBcrl,
        now: new Date((NOW_SEC + 3600 + CLOCK_SKEW_SECONDS + 2) * 1000),
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BCRL_EXPIRED);
        return true;
      },
    );
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedDeputyKid: deputyKid,
        expectedAud: "st",
        requiredAction: "pay",
        verifiedBcrl: vBcrl,
        now: new Date((NOW_SEC - CLOCK_SKEW_SECONDS - 2) * 1000),
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
        return true;
      },
    );

    // N3: revoked badge still fails with BADGE_REVOKED
    await assert.rejects(
      verifyBadge({
        badgeJws: revokedBadge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedDeputyKid: deputyKid,
        expectedAud: "st",
        requiredAction: "pay",
        verifiedBcrl: vBcrl,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BADGE_REVOKED);
        return true;
      },
    );

    // N3: malformed claims/fields/revoked entries/duplicates -> INVALID_BCRL
    const tamperedCases: readonly unknown[] = [
      { ...vBcrl, issuerKid: "" },
      { ...vBcrl, version: 0 },
      { ...vBcrl, version: 2 },
      { ...vBcrl, claims: null },
      { ...vBcrl, claims: { ...vBcrl.claims, v: 2 } },
      { ...vBcrl, claims: { ...vBcrl.claims, iss: otherSheriffKid } },
      { ...vBcrl, claims: { ...vBcrl.claims, version: 2 } },
      { ...vBcrl, claims: { ...vBcrl.claims, issued_at: NOW_SEC, expires_at: NOW_SEC } },
      { ...vBcrl, claims: { ...vBcrl.claims, issued_at: NOW_SEC, expires_at: NOW_SEC - 1 } },
      { ...vBcrl, claims: { ...vBcrl.claims, revoked: "bad" } },
      { ...vBcrl, claims: { ...vBcrl.claims, revoked: [null] } },
      { ...vBcrl, claims: { ...vBcrl.claims, revoked: [{ jti: "bad space", revoked_at: NOW_SEC }] } },
      {
        ...vBcrl,
        claims: {
          ...vBcrl.claims,
          revoked: [
            { jti: revokedBadge.claims.jti, revoked_at: NOW_SEC },
            { jti: revokedBadge.claims.jti, revoked_at: NOW_SEC },
          ],
        },
      },
      { ...vBcrl, revokedJtis: new Set<string>([...vBcrl.revokedJtis, "extra-jti"]) },
    ];
    for (const tampered of tamperedCases) {
      await assert.rejects(
        verifyBadge({
          badgeJws: badge.jws,
          sheriffPublicKey: sheriff.publicKey,
          expectedDeputyKid: deputyKid,
          expectedAud: "st",
          requiredAction: "pay",
          verifiedBcrl: tampered as VerifiedBadgeCrl,
          now: NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
          return true;
        },
      );
    }

    // N3: deleted entry via .delete() and Set.prototype.delete.call() -> INVALID_BCRL
    const deletedDirect = new Set(vBcrl.revokedJtis);
    deletedDirect.delete(revokedBadge.claims.jti);
    const deletedInternal = new Set(vBcrl.revokedJtis);
    Set.prototype.delete.call(deletedInternal, revokedBadge.claims.jti);
    for (const shrunk of [deletedDirect, deletedInternal]) {
      await assert.rejects(
        verifyBadge({
          badgeJws: revokedBadge.jws,
          sheriffPublicKey: sheriff.publicKey,
          expectedDeputyKid: deputyKid,
          expectedAud: "st",
          requiredAction: "pay",
          verifiedBcrl: { ...vBcrl, revokedJtis: shrunk },
          now: NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
          return true;
        },
      );
    }

    // N3: spoofed size getter and spoofed [Symbol.hasInstance] fake Set -> INVALID_BCRL
    const spoofedSizeSet = new Set(vBcrl.revokedJtis);
    spoofedSizeSet.add("extra-hidden");
    Object.defineProperty(spoofedSizeSet, "size", { get: () => 1 });
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedDeputyKid: deputyKid,
        expectedAud: "st",
        requiredAction: "pay",
        verifiedBcrl: { ...vBcrl, revokedJtis: spoofedSizeSet },
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
        return true;
      },
    );
    const fakeSet = {
      size: 1,
      has: () => true,
      [Symbol.toStringTag]: "Set",
    };
    Object.defineProperty(fakeSet, "constructor", { value: Set });
    const fakeSetWithInstance = Object.create(Set.prototype, {
      size: { get: () => 1 },
      has: { value: () => true },
    });
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedDeputyKid: deputyKid,
        expectedAud: "st",
        requiredAction: "pay",
        verifiedBcrl: {
          ...vBcrl,
          revokedJtis: fakeSetWithInstance as ReadonlySet<string>,
        },
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_BCRL);
        return true;
      },
    );
    const spoofedHasInstance = {
      [Symbol.hasInstance]: () => true,
    };
    assert.equal(fakeSet instanceof (spoofedHasInstance as unknown as Function), true);

    // N3: single-read snapshot proof across verifiedBcrl and claims getters
    const counts = {
      issuerKid: 0,
      version: 0,
      claims: 0,
      revokedJtis: 0,
      claimsV: 0,
      claimsIss: 0,
      claimsVersion: 0,
      claimsIssuedAt: 0,
      claimsExpiresAt: 0,
      claimsRevoked: 0,
    };
    const spyingClaims = {
      get v() {
        counts.claimsV++;
        return vBcrl.claims.v;
      },
      get iss() {
        counts.claimsIss++;
        return counts.claimsIss === 1 ? vBcrl.claims.iss : otherSheriffKid;
      },
      get version() {
        counts.claimsVersion++;
        return vBcrl.claims.version;
      },
      get issued_at() {
        counts.claimsIssuedAt++;
        return vBcrl.claims.issued_at;
      },
      get expires_at() {
        counts.claimsExpiresAt++;
        return vBcrl.claims.expires_at;
      },
      get revoked() {
        counts.claimsRevoked++;
        return vBcrl.claims.revoked;
      },
    };
    const spyingBcrl: VerifiedBadgeCrl = {
      header: vBcrl.header,
      get issuerKid() {
        counts.issuerKid++;
        return counts.issuerKid === 1 ? vBcrl.issuerKid : otherSheriffKid;
      },
      get version() {
        counts.version++;
        return vBcrl.version;
      },
      get claims() {
        counts.claims++;
        return spyingClaims;
      },
      get revokedJtis() {
        counts.revokedJtis++;
        return counts.revokedJtis === 1 ? vBcrl.revokedJtis : new Set<string>();
      },
    };
    await assert.rejects(
      verifyBadge({
        badgeJws: revokedBadge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedDeputyKid: deputyKid,
        expectedAud: "st",
        requiredAction: "pay",
        verifiedBcrl: spyingBcrl,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BADGE_REVOKED);
        return true;
      },
    );
    assert.deepEqual(counts, {
      issuerKid: 1,
      version: 1,
      claims: 1,
      revokedJtis: 1,
      claimsV: 1,
      claimsIss: 1,
      claimsVersion: 1,
      claimsIssuedAt: 1,
      claimsExpiresAt: 1,
      claimsRevoked: 1,
    });
  });

  it("caps clockSkewSeconds at MAX_CLOCK_SKEW_SECONDS (NEW-7)", async () => {
    assert.equal(MAX_CLOCK_SKEW_SECONDS, 300);

    const sheriff = await generateSigningKeyPair();
    const deputy = await generateSigningKeyPair();
    const sheriffKid = await computeJwkThumbprint(sheriff.publicKey);
    const deputyKid = await computeJwkThumbprint(deputy.publicKey);

    const badge = await issueBadge({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      deputySignKid: deputyKid,
      aud: "st",
      actions: ["pay"],
      maxUses: 1,
      nbf: NOW_SEC,
      exp: NOW_SEC + 3600,
      now: NOW,
    });
    const bcrl = await issueBadgeCrl({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      version: 1,
      validSeconds: 3600,
      now: NOW,
    });
    const vBcrl = await verifyBadgeCrl({
      bcrlJws: bcrl.jws,
      sheriffPublicKey: sheriff.publicKey,
      minVersion: 1,
      now: NOW,
    });

    const nearExpiry = new Date((NOW_SEC + 3600 + 299) * 1000);
    const pastMaxSkew = new Date((NOW_SEC + 3600 + 301) * 1000);
    await verifyBadgeCrl({
      bcrlJws: bcrl.jws,
      sheriffPublicKey: sheriff.publicKey,
      minVersion: 1,
      clockSkewSeconds: MAX_CLOCK_SKEW_SECONDS,
      now: nearExpiry,
    });
    await verifyBadge({
      badgeJws: badge.jws,
      sheriffPublicKey: sheriff.publicKey,
      expectedDeputyKid: deputyKid,
      expectedAud: "st",
      requiredAction: "pay",
      verifiedBcrl: vBcrl,
      clockSkewSeconds: MAX_CLOCK_SKEW_SECONDS,
      now: nearExpiry,
    });
    await assert.rejects(
      verifyBadgeCrl({
        bcrlJws: bcrl.jws,
        sheriffPublicKey: sheriff.publicKey,
        minVersion: 1,
        clockSkewSeconds: MAX_CLOCK_SKEW_SECONDS,
        now: pastMaxSkew,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BCRL_EXPIRED);
        return true;
      },
    );
    await assert.rejects(
      verifyBadge({
        badgeJws: badge.jws,
        sheriffPublicKey: sheriff.publicKey,
        expectedDeputyKid: deputyKid,
        expectedAud: "st",
        requiredAction: "pay",
        verifiedBcrl: vBcrl,
        clockSkewSeconds: MAX_CLOCK_SKEW_SECONDS,
        now: pastMaxSkew,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BCRL_EXPIRED);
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
        verifyBadgeCrl({
          bcrlJws: bcrl.jws,
          sheriffPublicKey: sheriff.publicKey,
          minVersion: 1,
          clockSkewSeconds: badSkew,
          now: NOW,
        } as unknown as VerifyBadgeCrlParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
      await assert.rejects(
        verifyBadge({
          badgeJws: badge.jws,
          sheriffPublicKey: sheriff.publicKey,
          expectedDeputyKid: deputyKid,
          expectedAud: "st",
          requiredAction: "pay",
          verifiedBcrl: vBcrl,
          clockSkewSeconds: badSkew,
          now: NOW,
        } as unknown as VerifyBadgeParams),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }
  });
});
