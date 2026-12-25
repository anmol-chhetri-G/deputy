import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  JWS_TYPES,
  computeJwkThumbprint,
  generateSigningKeyPair,
  issueBadge,
  issueBadgeCrl,
  signDocument,
  signJws,
  utf8Encode,
  verifyBadge,
  verifyBadgeCrl,
  verifyDocument,
} from "../src/index.ts";
import type { DeputyErrorCode } from "../src/index.ts";

function assertDeputyError(err: unknown, expectedCode: DeputyErrorCode): void {
  assert.ok(err instanceof DeputyError, `expected DeputyError, got ${String(err)}`);
  assert.equal(err.code, expectedCode);
}

const NOW = new Date("2026-12-23T03:00:00Z");
const NOW_SEC = Math.floor(NOW.getTime() / 1000);

describe("detached document signing (deputy-doc+jws)", () => {
  it("signs and verifies detached document bytes with authorizing Badge binding", async () => {
    const sheriff = await generateSigningKeyPair();
    const deputy = await generateSigningKeyPair();
    const sheriffKid = await computeJwkThumbprint(sheriff.publicKey);
    const deputyKid = await computeJwkThumbprint(deputy.publicKey);

    const badge = await issueBadge({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      deputySignKid: deputyKid,
      aud: "legal.station.local",
      actions: ["doc:sign"],
      maxUses: 1,
      exp: NOW_SEC + 3600,
      now: NOW,
    });
    const bcrl = await issueBadgeCrl({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      version: 1,
      now: NOW,
    });
    const verifiedBcrl = await verifyBadgeCrl({
      bcrlJws: bcrl.jws,
      sheriffPublicKey: sheriff.publicKey,
      minVersion: 1,
      now: NOW,
    });
    const verifiedBadge = await verifyBadge({
      badgeJws: badge.jws,
      sheriffPublicKey: sheriff.publicKey,
      expectedDeputyKid: deputyKid,
      expectedAud: "legal.station.local",
      requiredAction: "doc:sign",
      verifiedBcrl,
      now: NOW,
    });

    const docBytes = utf8Encode("%PDF-1.7\nContract body v1\n");
    const signed = await signDocument({
      deputySignPrivateKey: deputy.privateKey,
      deputySignKid: deputyKid,
      sheriffKid,
      badgeJti: badge.claims.jti,
      action: "doc:sign",
      documentBytes: docBytes,
      filename: "contract-v1.pdf",
      mimeType: "application/pdf",
      now: NOW,
    });
    assert.equal(signed.claims.filename, "contract-v1.pdf");
    assert.equal(signed.claims.mime_type, "application/pdf");

    const verified = await verifyDocument({
      docJws: signed.jws,
      documentBytes: docBytes,
      deputySignPublicKey: deputy.publicKey,
      expectedDeputyKid: deputyKid,
      expectedSheriffKid: sheriffKid,
      expectedBadgeJti: badge.claims.jti,
      expectedAction: "doc:sign",
      authorizingBadge: verifiedBadge,
    });
    assert.equal(verified.docSha256, signed.docSha256);
  });

  it("rejects tampered bytes, path traversal filenames, bad MIME types, iss spoofing, and mismatched Badge", async () => {
    const sheriff = await generateSigningKeyPair();
    const deputy = await generateSigningKeyPair();
    const otherDeputy = await generateSigningKeyPair();
    const sheriffKid = await computeJwkThumbprint(sheriff.publicKey);
    const deputyKid = await computeJwkThumbprint(deputy.publicKey);
    const otherDeputyKid = await computeJwkThumbprint(otherDeputy.publicKey);
    const docBytes = utf8Encode("original contract");

    const signed = await signDocument({
      deputySignPrivateKey: deputy.privateKey,
      deputySignKid: deputyKid,
      sheriffKid,
      badgeJti: "badge-1",
      action: "doc:sign",
      documentBytes: docBytes,
      now: NOW,
    });

    // 1-byte tampered document fails DOC_HASH_MISMATCH
    await assert.rejects(
      verifyDocument({
        docJws: signed.jws,
        documentBytes: utf8Encode("Original contract"),
        deputySignPublicKey: deputy.publicKey,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.DOC_HASH_MISMATCH);
        return true;
      },
    );

    // Path traversal / unsafe filenames rejected
    for (const badName of ["../evil.pdf", "a/b.pdf", "a\\b.pdf", "bad\n.pdf", ""]) {
      await assert.rejects(
        signDocument({
          deputySignPrivateKey: deputy.privateKey,
          deputySignKid: deputyKid,
          sheriffKid,
          badgeJti: "badge-1",
          action: "doc:sign",
          documentBytes: docBytes,
          filename: badName,
          now: NOW,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_DOC);
          return true;
        },
      );
    }

    // Bad MIME type & wildcard action rejected
    await assert.rejects(
      signDocument({
        deputySignPrivateKey: deputy.privateKey,
        deputySignKid: deputyKid,
        sheriffKid,
        badgeJti: "badge-1",
        action: "doc:sign",
        documentBytes: docBytes,
        mimeType: "not-a-mime",
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_DOC);
        return true;
      },
    );
    await assert.rejects(
      signDocument({
        deputySignPrivateKey: deputy.privateKey,
        deputySignKid: deputyKid,
        sheriffKid,
        badgeJti: "badge-1",
        action: "doc:*",
        documentBytes: docBytes,
        now: NOW,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_DOC);
        return true;
      },
    );

    // iss !== header.kid rejected
    const spoofedIss = await signJws(
      {
        v: DEPUTY_PROTOCOL_VERSION,
        iss: otherDeputyKid,
        sheriff_kid: sheriffKid,
        badge_jti: "badge-1",
        action: "doc:sign",
        doc_sha256: signed.docSha256,
        iat: NOW_SEC,
      },
      deputy.privateKey,
      { typ: JWS_TYPES.DOCUMENT, kid: deputyKid },
    );
    await assert.rejects(
      verifyDocument({
        docJws: spoofedIss,
        documentBytes: docBytes,
        deputySignPublicKey: deputy.publicKey,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_DOC);
        return true;
      },
    );

    const bcrl = await issueBadgeCrl({
      sheriffPrivateKey: sheriff.privateKey,
      sheriffKid,
      version: 1,
      now: NOW,
    });
    const verifiedBcrl = await verifyBadgeCrl({
      bcrlJws: bcrl.jws,
      sheriffPublicKey: sheriff.publicKey,
      minVersion: 1,
      now: NOW,
    });
    // Authorizing Badge without matching action rejected
    const wrongActionBadge = await verifyBadge({
      badgeJws: (
        await issueBadge({
          sheriffPrivateKey: sheriff.privateKey,
          sheriffKid,
          deputySignKid: deputyKid,
          aud: "legal",
          actions: ["doc:read"],
          maxUses: 1,
          exp: NOW_SEC + 3600,
          jti: "badge-1",
          now: NOW,
        })
      ).jws,
      sheriffPublicKey: sheriff.publicKey,
      expectedDeputyKid: deputyKid,
      expectedAud: "legal",
      requiredAction: "doc:read",
      verifiedBcrl,
      now: NOW,
    });
    await assert.rejects(
      verifyDocument({
        docJws: signed.jws,
        documentBytes: docBytes,
        deputySignPublicKey: deputy.publicKey,
        authorizingBadge: wrongActionBadge,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.BADGE_ACTION_DENIED);
        return true;
      },
    );
  });
});
