import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_MAX_SEAL_BYTES,
  DEFAULT_MAX_SEAL_ENVELOPE_BYTES,
  DEPUTY_ERROR_CODES,
  DeputyError,
  base64UrlToBytes,
  bytesToBase64Url,
  computeJwkThumbprint,
  exportPublicKeyJwk,
  generateAgreementKeyPair,
  generateSigningKeyPair,
  sealData,
  unsealData,
  utf8Encode,
} from "../src/index.ts";
import type { DeputyErrorCode, SealedEnvelope } from "../src/index.ts";

function assertDeputyError(err: unknown, expectedCode: DeputyErrorCode): void {
  assert.ok(err instanceof DeputyError, `expected DeputyError, got ${String(err)}`);
  assert.equal(err.code, expectedCode);
}

function flipB64Url(value: string, atEnd = false): string {
  const bytes = base64UrlToBytes(value);
  const idx = atEnd ? bytes.byteLength - 1 : 0;
  bytes[idx] = (bytes[idx] ?? 0) ^ 0x01;
  return bytesToBase64Url(bytes);
}

describe("hybrid .seal & file encryption", () => {
  it("round-trips badges and empty/binary/1 MiB files with fresh ephemeral keys and no plaintext leak", async () => {
    const deputyEnc = await generateAgreementKeyPair();
    const deputyKid = await computeJwkThumbprint(deputyEnc.publicKey);
    const badgeBytes = utf8Encode("eyJhbGciOiJFUzI1NiJ9.badge-secret-payload.sig");

    const env1 = await sealData({
      plaintext: badgeBytes,
      kind: "badge",
      recipientPublicKey: deputyEnc.publicKey,
      senderKid: "sheriff-kid-1",
    });
    const env2 = await sealData({
      plaintext: badgeBytes,
      kind: "badge",
      recipientPublicKey: deputyEnc.publicKey,
      senderKid: "sheriff-kid-1",
    });
    assert.notEqual(env1.epk.x, env2.epk.x);
    assert.notEqual(env1.salt, env2.salt);
    assert.notEqual(env1.iv, env2.iv);
    assert.notEqual(env1.ciphertext, env2.ciphertext);
    assert.equal(JSON.stringify(env1).includes("badge-secret-payload"), false);

    const openedBadge = await unsealData({
      envelope: JSON.stringify(env1),
      recipientPrivateKey: deputyEnc.privateKey,
      recipientPublicKey: deputyEnc.publicKey,
      expectedKind: "badge",
      expectedSenderKid: "sheriff-kid-1",
    });
    assert.equal(openedBadge.kind, "badge");
    assert.equal(openedBadge.recipientKid, deputyKid);
    assert.equal(openedBadge.senderKid, "sheriff-kid-1");
    assert.deepEqual(openedBadge.plaintext, badgeBytes);

    // 0-byte and 1 MiB binary files
    for (const size of [0, 1024 * 1024]) {
      const fileBytes = new Uint8Array(size);
      for (let i = 0; i < size; i += 4093) {
        fileBytes[i] = i & 0xff;
      }
      const fileEnv = await sealData({
        plaintext: fileBytes,
        kind: "file",
        recipientPublicKey: deputyEnc.publicKey,
      });
      const openedFile = await unsealData({
        envelope: fileEnv,
        recipientPrivateKey: deputyEnc.privateKey,
        recipientPublicKey: deputyEnc.publicKey,
        expectedKind: "file",
      });
      assert.equal(openedFile.senderKid, undefined);
      assert.deepEqual(openedFile.plaintext, fileBytes);
    }
  });

  it("blocks wrong recipient, kind confusion, sender mismatch, and cross-purpose keys", async () => {
    const alice = await generateAgreementKeyPair();
    const bob = await generateAgreementKeyPair();
    const signing = await generateSigningKeyPair();

    const env = await sealData({
      plaintext: utf8Encode("secret"),
      kind: "badge",
      recipientPublicKey: alice.publicKey,
      senderKid: "sheriff-a",
    });

    // Forwarded to Bob (recipient_kid mismatch)
    await assert.rejects(
      unsealData({
        envelope: env,
        recipientPrivateKey: bob.privateKey,
        recipientPublicKey: bob.publicKey,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.KID_MISMATCH);
        return true;
      },
    );

    // Mismatched private key paired with Alice's public key -> opaque DECRYPT_FAILED
    await assert.rejects(
      unsealData({
        envelope: env,
        recipientPrivateKey: bob.privateKey,
        recipientPublicKey: alice.publicKey,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.DECRYPT_FAILED);
        assert.equal((err as Error).cause, undefined);
        return true;
      },
    );

    // Kind confusion (badge presented where file expected)
    await assert.rejects(
      unsealData({
        envelope: env,
        recipientPrivateKey: alice.privateKey,
        recipientPublicKey: alice.publicKey,
        expectedKind: "file",
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_SEAL_FORMAT);
        return true;
      },
    );

    // Sender mismatch
    await assert.rejects(
      unsealData({
        envelope: env,
        recipientPrivateKey: alice.privateKey,
        recipientPublicKey: alice.publicKey,
        expectedSenderKid: "sheriff-b",
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.KID_MISMATCH);
        return true;
      },
    );

    // ECDSA signing key rejected
    await assert.rejects(
      sealData({
        plaintext: utf8Encode("x"),
        kind: "file",
        recipientPublicKey: signing.publicKey,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_KEY);
        return true;
      },
    );
    await assert.rejects(
      unsealData({
        envelope: env,
        recipientPrivateKey: alice.privateKey,
        recipientPublicKey: signing.publicKey,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_KEY);
        return true;
      },
    );
  });

  it("fails closed with opaque DECRYPT_FAILED on any AAD metadata, epk, salt, iv, ciphertext, or tag tamper", async () => {
    const alice = await generateAgreementKeyPair();
    const otherEph = await generateAgreementKeyPair();
    const otherEpk = await exportPublicKeyJwk(otherEph.publicKey);
    const env = await sealData({
      plaintext: utf8Encode("confidential"),
      kind: "badge",
      recipientPublicKey: alice.publicKey,
      senderKid: "sheriff-1",
    });

    const { sender_kid: _dropped, ...withoutSender } = env;
    const tamperedCases: SealedEnvelope[] = [
      { ...env, kind: "file" },
      { ...env, sender_kid: "sheriff-2" },
      withoutSender,
      { ...env, epk: otherEpk },
      { ...env, salt: flipB64Url(env.salt) },
      { ...env, iv: flipB64Url(env.iv) },
      { ...env, ciphertext: flipB64Url(env.ciphertext, false) },
      { ...env, ciphertext: flipB64Url(env.ciphertext, true) },
    ];
    for (const tampered of tamperedCases) {
      await assert.rejects(
        unsealData({
          envelope: tampered,
          recipientPrivateKey: alice.privateKey,
          recipientPublicKey: alice.publicKey,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.DECRYPT_FAILED);
          assert.equal((err as Error).cause, undefined);
          return true;
        },
      );
    }

    // Adding sender_kid to an envelope created without one also fails AAD
    const anonEnv = await sealData({
      plaintext: utf8Encode("anon"),
      kind: "file",
      recipientPublicKey: alice.publicKey,
    });
    await assert.rejects(
      unsealData({
        envelope: { ...anonEnv, sender_kid: "spoofed" },
        recipientPrivateKey: alice.privateKey,
        recipientPublicKey: alice.publicKey,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.DECRYPT_FAILED);
        return true;
      },
    );
  });

  it("rejects malformed envelopes, off-curve epk, duplicate JSON keys, __proto__, and size-limit violations", async () => {
    const alice = await generateAgreementKeyPair();
    const env = await sealData({
      plaintext: utf8Encode("ok"),
      kind: "file",
      recipientPublicKey: alice.publicKey,
    });

    const badEnvelopes: unknown[] = [
      { ...env, extra: true },
      { ...env, v: 2 },
      { ...env, kind: "secret" },
      { ...env, sender_kid: "bad space" },
      { ...env, epk: { ...env.epk, d: "private" } },
      { ...env, salt: bytesToBase64Url(new Uint8Array(16)) },
      { ...env, iv: bytesToBase64Url(new Uint8Array(16)) },
      { ...env, ciphertext: bytesToBase64Url(new Uint8Array(15)) },
      { ...env, ciphertext: "not!base64url" },
      '{"v":1,"v":1}',
      '{"__proto__":{}}',
      "[]",
      "",
    ];
    for (const bad of badEnvelopes) {
      await assert.rejects(
        unsealData({
          envelope: bad as SealedEnvelope,
          recipientPrivateKey: alice.privateKey,
          recipientPublicKey: alice.publicKey,
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_SEAL_FORMAT);
          return true;
        },
      );
    }

    // Off-curve P-256 epk rejected by WebCrypto import
    await assert.rejects(
      unsealData({
        envelope: {
          ...env,
          epk: {
            kty: "EC",
            crv: "P-256",
            x: bytesToBase64Url(new Uint8Array(32)),
            y: bytesToBase64Url(new Uint8Array(32)),
          },
        },
        recipientPrivateKey: alice.privateKey,
        recipientPublicKey: alice.publicKey,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_KEY);
        return true;
      },
    );

    // Oversized plaintext / JSON envelope rejected
    await assert.rejects(
      sealData({
        plaintext: new Uint8Array(100),
        kind: "file",
        recipientPublicKey: alice.publicKey,
        maxPlaintextBytes: 64,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
        return true;
      },
    );
    await assert.rejects(
      unsealData({
        envelope: JSON.stringify(env),
        recipientPrivateKey: alice.privateKey,
        recipientPublicKey: alice.publicKey,
        maxEnvelopeBytes: 32,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_SEAL_FORMAT);
        return true;
      },
    );

    // Default envelope cap must accommodate 4/3 base64url expansion of max plaintext
    assert.ok(
      DEFAULT_MAX_SEAL_ENVELOPE_BYTES >
        Math.ceil((DEFAULT_MAX_SEAL_BYTES * 4) / 3),
    );
  });
});
