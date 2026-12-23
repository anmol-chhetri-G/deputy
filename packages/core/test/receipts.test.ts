import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  DEPUTY_ERROR_CODES,
  DeputyError,
  computeJwkThumbprint,
  generateSigningKeyPair,
  issueUseReceipt,
  sha256Base64Url,
  utf8Encode,
  verifyReceiptChain,
  verifyUseReceipt,
} from "../src/index.ts";
import type { DeputyErrorCode } from "../src/index.ts";

function assertDeputyError(err: unknown, expectedCode: DeputyErrorCode): void {
  assert.ok(err instanceof DeputyError, `expected DeputyError, got ${String(err)}`);
  assert.equal(err.code, expectedCode);
}

const NOW = new Date("2026-12-23T02:00:00Z");

describe("hash-chained Use Log / Receipts", () => {
  it("verifies full genesis chain, incremental pulls, and pinned head extension", async () => {
    const station = await generateSigningKeyPair();
    const sheriff = await generateSigningKeyPair();
    const deputy = await generateSigningKeyPair();
    const stationKid = await computeJwkThumbprint(station.publicKey);
    const sheriffKid = await computeJwkThumbprint(sheriff.publicKey);
    const deputyKid = await computeJwkThumbprint(deputy.publicKey);
    const bodyHash = await sha256Base64Url(utf8Encode("{}"));

    const r1 = await issueUseReceipt({
      stationPrivateKey: station.privateKey,
      stationKid,
      seq: 1,
      prevHash: null,
      badgeJti: "badge-1",
      sheriffKid,
      deputyKid,
      ownerAccountId: "acct-alice",
      action: "payroll:submit",
      method: "POST",
      path: "/payroll/submit",
      bodySha256: bodyHash,
      useCount: 1,
      now: NOW,
    });
    const r2 = await issueUseReceipt({
      stationPrivateKey: station.privateKey,
      stationKid,
      seq: 2,
      prevHash: r1.hash,
      badgeJti: "badge-1",
      sheriffKid,
      deputyKid,
      ownerAccountId: "acct-alice",
      action: "payroll:submit",
      method: "POST",
      path: "/payroll/submit",
      bodySha256: bodyHash,
      useCount: 2,
      now: NOW,
    });
    const r3 = await issueUseReceipt({
      stationPrivateKey: station.privateKey,
      stationKid,
      seq: 3,
      prevHash: r2.hash,
      badgeJti: "badge-1",
      sheriffKid,
      deputyKid,
      ownerAccountId: "acct-alice",
      action: "payroll:submit",
      method: "POST",
      path: "/payroll/submit",
      bodySha256: bodyHash,
      useCount: 3,
      now: NOW,
    });

    const full = await verifyReceiptChain({
      receiptJwsList: [r1.jws, r2.jws, r3.jws],
      stationPublicKey: station.publicKey,
      expectedStationKid: stationKid,
      expectedSheriffKid: sheriffKid,
      pinnedHead: { seq: 2, hash: r2.hash },
    });
    assert.equal(full.receipts.length, 3);
    assert.equal(full.headSeq, 3);
    assert.equal(full.headHash, r3.hash);

    // Incremental pull after r1 anchored at r1.hash
    const inc = await verifyReceiptChain({
      receiptJwsList: [r2.jws, r3.jws],
      stationPublicKey: station.publicKey,
      expectedStationKid: stationKid,
      expectedSheriffKid: sheriffKid,
      startAfter: { seq: 1, hash: r1.hash },
      pinnedHead: { seq: 3, hash: r3.hash },
    });
    assert.equal(inc.headSeq, 3);
    assert.equal(inc.headHash, r3.hash);
  });

  it("detects truncation, deletion, reordering, forks, wrong signer, wrong tenant Sheriff, and invalid genesis", async () => {
    const station = await generateSigningKeyPair();
    const rogue = await generateSigningKeyPair();
    const sheriff = await generateSigningKeyPair();
    const otherSheriff = await generateSigningKeyPair();
    const deputy = await generateSigningKeyPair();
    const stationKid = await computeJwkThumbprint(station.publicKey);
    const sheriffKid = await computeJwkThumbprint(sheriff.publicKey);
    const otherSheriffKid = await computeJwkThumbprint(otherSheriff.publicKey);
    const deputyKid = await computeJwkThumbprint(deputy.publicKey);
    const bodyHash = await sha256Base64Url(utf8Encode("{}"));

    const makeReceipt = (seq: number, prevHash: string | null, sKid = sheriffKid) =>
      issueUseReceipt({
        stationPrivateKey: station.privateKey,
        stationKid,
        seq,
        prevHash,
        badgeJti: "b1",
        sheriffKid: sKid,
        deputyKid,
        ownerAccountId: "acct-1",
        action: "labs:read",
        method: "GET",
        path: "/labs/1",
        bodySha256: bodyHash,
        useCount: seq,
        now: NOW,
      });

    const r1 = await makeReceipt(1, null);
    const r2 = await makeReceipt(2, r1.hash);
    const r2Fork = await makeReceipt(2, r1.hash, otherSheriffKid);
    const r3 = await makeReceipt(3, r2.hash);

    // Log truncation (empty or dropped tail)
    await assert.rejects(
      verifyReceiptChain({
        receiptJwsList: [r1.jws],
        stationPublicKey: station.publicKey,
        pinnedHead: { seq: 2, hash: r2.hash },
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.RECEIPT_TRUNCATED);
        return true;
      },
    );
    await assert.rejects(
      verifyReceiptChain({
        receiptJwsList: [],
        stationPublicKey: station.publicKey,
        pinnedHead: { seq: 1, hash: r1.hash },
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.RECEIPT_TRUNCATED);
        return true;
      },
    );

    // Deleted middle entry, reordered, fork at pinned head, and invalid start
    for (const badList of [
      [r1.jws, r3.jws],
      [r2.jws, r1.jws],
      [r2.jws],
    ]) {
      await assert.rejects(
        verifyReceiptChain({
          receiptJwsList: badList,
          stationPublicKey: station.publicKey,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.RECEIPT_CHAIN_BROKEN);
          return true;
        },
      );
    }
    await assert.rejects(
      verifyReceiptChain({
        receiptJwsList: [r1.jws, r2Fork.jws],
        stationPublicKey: station.publicKey,
        pinnedHead: { seq: 2, hash: r2.hash },
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.RECEIPT_CHAIN_BROKEN);
        return true;
      },
    );

    // Wrong Station signer & wrong Sheriff tenant
    await assert.rejects(
      verifyUseReceipt({
        receiptJws: r1.jws,
        stationPublicKey: rogue.publicKey,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_SIGNATURE);
        return true;
      },
    );
    await assert.rejects(
      verifyUseReceipt({
        receiptJws: r1.jws,
        stationPublicKey: station.publicKey,
        expectedSheriffKid: otherSheriffKid,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.KID_MISMATCH);
        return true;
      },
    );

    // Genesis with non-null prev_hash and seq>1 with null prev_hash rejected
    await assert.rejects(makeReceipt(1, bodyHash), (err) => {
      assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_RECEIPT);
      return true;
    });
    await assert.rejects(makeReceipt(2, null), (err) => {
      assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_RECEIPT);
      return true;
    });
  });
});
