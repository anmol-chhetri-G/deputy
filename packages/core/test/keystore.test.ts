import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  DEPUTY_ERROR_CODES,
  DeputyError,
  MAX_PBKDF2_ITERATIONS,
  PBKDF2_ITERATIONS,
  base64UrlToBytes,
  bytesToBase64Url,
  computeJwkThumbprint,
  decryptKeystore,
  deriveSealKey,
  ecdsaSign,
  ecdsaVerify,
  encryptKeystore,
  exportPrivateKeyPkcs8,
  generateAgreementKeyPair,
  generateSigningKeyPair,
  randomBytes,
  utf8Encode,
  aesGcmEncrypt,
  aesGcmDecrypt,
} from "../src/index.ts";
import type { ActorRole, DeputyErrorCode, KeystoreFile } from "../src/index.ts";

function assertDeputyError(err: unknown, expectedCode: DeputyErrorCode): void {
  assert.ok(err instanceof DeputyError, `expected DeputyError, got ${String(err)}`);
  assert.equal(err.code, expectedCode);
}

function flipFirstBitB64Url(value: string): string {
  const bytes = base64UrlToBytes(value);
  bytes[0] = (bytes[0] ?? 0) ^ 0x01;
  return bytesToBase64Url(bytes);
}

function flipLastBitB64Url(value: string): string {
  const bytes = base64UrlToBytes(value);
  const idx = bytes.byteLength - 1;
  bytes[idx] = (bytes[idx] ?? 0) ^ 0x01;
  return bytesToBase64Url(bytes);
}

describe("encrypted .key.json keystore", () => {
  it("round-trips signing and deputy encryption keypairs with non-extractable defaults and no plaintext leak", async () => {
    const signPair = await generateSigningKeyPair({ extractable: true });
    const rawSignPkcs8 = await exportPrivateKeyPkcs8(signPair.privateKey);
    const signKid = await computeJwkThumbprint(signPair.publicKey);
    const unicodePw = "pässwörd-🔑";

    const signKs = await encryptKeystore({
      keyPair: signPair,
      role: "sheriff",
      purpose: "sign",
      password: unicodePw,
    });
    const signJson = JSON.stringify(signKs);
    assert.equal(signJson.includes(bytesToBase64Url(rawSignPkcs8)), false);

    // String password and raw UTF-8 Uint8Array password behave identically (and caller buffer is untouched)
    const pwBytes = utf8Encode(unicodePw);
    const pwSnapshot = pwBytes.slice();
    const openedSign = await decryptKeystore(signJson, pwBytes);
    assert.deepEqual(pwBytes, pwSnapshot);
    assert.equal(openedSign.role, "sheriff");
    assert.equal(openedSign.purpose, "sign");
    assert.equal(openedSign.kid, signKid);
    assert.equal(openedSign.privateKey.extractable, false);

    const msg = utf8Encode("delegation test");
    const sig = await ecdsaSign(openedSign.privateKey, msg);
    assert.equal(await ecdsaVerify(signPair.publicKey, sig, msg), true);

    // Deputy encryption keypair (ECDH P-256) round-trip + extractable opt-in
    const encPair = await generateAgreementKeyPair({ extractable: true });
    const peer = await generateAgreementKeyPair();
    const encKs = await encryptKeystore({
      keyPair: encPair,
      role: "deputy",
      purpose: "enc",
      password: "secret",
    });
    const openedEnc = await decryptKeystore(encKs, "secret", {
      extractable: true,
    });
    assert.equal(openedEnc.purpose, "enc");
    assert.equal(openedEnc.privateKey.extractable, true);

    const salt = randomBytes(32);
    const sealEnc = await deriveSealKey(
      peer.privateKey,
      encPair.publicKey,
      salt,
      "encrypt",
    );
    const sealDec = await deriveSealKey(
      openedEnc.privateKey,
      peer.publicKey,
      salt,
      "decrypt",
    );
    const aad = utf8Encode("seal-aad");
    const ct = await aesGcmEncrypt(sealEnc, utf8Encode("badge"), aad);
    assert.deepEqual(await aesGcmDecrypt(sealDec, ct, aad), utf8Encode("badge"));
  });

  it("enforces role-minimal profile and purpose-key matching", async () => {
    const encPair = await generateAgreementKeyPair({ extractable: true });
    const signPair = await generateSigningKeyPair({ extractable: true });
    const nonExtractable = await generateSigningKeyPair();

    // Only deputies may hold encryption keys
    for (const role of ["ca", "sheriff", "station"] as const satisfies readonly ActorRole[]) {
      await assert.rejects(
        encryptKeystore({
          keyPair: encPair,
          role,
          purpose: "enc",
          password: "secret",
        }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
          return true;
        },
      );
    }

    // Algorithm mismatch
    await assert.rejects(
      encryptKeystore({
        keyPair: encPair,
        role: "deputy",
        purpose: "sign",
        password: "secret",
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_KEY);
        return true;
      },
    );
    await assert.rejects(
      encryptKeystore({
        keyPair: signPair,
        role: "deputy",
        purpose: "enc",
        password: "secret",
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_KEY);
        return true;
      },
    );

    // Non-extractable private key rejected cleanly
    await assert.rejects(
      encryptKeystore({
        keyPair: nonExtractable,
        role: "deputy",
        purpose: "sign",
        password: "secret",
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.KEY_NOT_EXTRACTABLE);
        return true;
      },
    );
  });

  it("fails closed with opaque DECRYPT_FAILED on wrong password or any metadata/ciphertext tamper", async () => {
    const pair = await generateSigningKeyPair({ extractable: true });
    const ks = await encryptKeystore({
      keyPair: pair,
      role: "deputy",
      purpose: "sign",
      password: "correct-horse-battery",
    });

    const tamperedCases: KeystoreFile[] = [
      { ...ks, role: "sheriff" },
      { ...ks, purpose: "enc" },
      { ...ks, kid: `${ks.kid.slice(0, -1)}${ks.kid.endsWith("A") ? "B" : "A"}` },
      { ...ks, kdf: { ...ks.kdf, iterations: PBKDF2_ITERATIONS + 1 } },
      { ...ks, kdf: { ...ks.kdf, salt: flipFirstBitB64Url(ks.kdf.salt) } },
      { ...ks, cipher: { ...ks.cipher, iv: flipFirstBitB64Url(ks.cipher.iv) } },
      { ...ks, ciphertext: flipFirstBitB64Url(ks.ciphertext) },
      { ...ks, ciphertext: flipLastBitB64Url(ks.ciphertext) },
    ];

    await assert.rejects(
      decryptKeystore(ks, "wrong-password"),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.DECRYPT_FAILED);
        assert.equal((err as Error).cause, undefined);
        return true;
      },
    );

    for (const tampered of tamperedCases) {
      await assert.rejects(
        decryptKeystore(tampered, "correct-horse-battery"),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.DECRYPT_FAILED);
          return true;
        },
      );
    }
  });

  it("rejects malformed schemas, duplicate JSON keys, __proto__, downgrade, and DoS parameters", async () => {
    const pair = await generateSigningKeyPair({ extractable: true });
    const ks = await encryptKeystore({
      keyPair: pair,
      role: "station",
      purpose: "sign",
      password: "pw",
    });

    // Iteration downgrade, non-integer/NaN, and CPU DoS rejected before PBKDF2 spins
    for (const badIter of [
      1,
      PBKDF2_ITERATIONS - 1,
      MAX_PBKDF2_ITERATIONS + 1,
      PBKDF2_ITERATIONS + 0.5,
      Number.NaN,
    ]) {
      await assert.rejects(
        decryptKeystore({ ...ks, kdf: { ...ks.kdf, iterations: badIter } }, "pw"),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_KEYSTORE_FORMAT);
          return true;
        },
      );
    }

    // Schema violations
    const badKeystores: unknown[] = [
      { ...ks, extra: 1 },
      { ...ks, v: 2 },
      { ...ks, role: "admin" },
      { ...ks, purpose: "enc" }, // station cannot hold enc key
      { ...ks, kid: "bad kid" },
      { ...ks, kdf: { ...ks.kdf, alg: "scrypt" } },
      { ...ks, kdf: { ...ks.kdf, hash: "SHA-1" } },
      { ...ks, kdf: { ...ks.kdf, salt: bytesToBase64Url(new Uint8Array(8)) } },
      { ...ks, kdf: { ...ks.kdf, extra: true } },
      { ...ks, cipher: { ...ks.cipher, alg: "AES-CBC" } },
      { ...ks, cipher: { ...ks.cipher, keyLength: 128 } },
      { ...ks, cipher: { ...ks.cipher, tagLength: 96 } },
      { ...ks, cipher: { ...ks.cipher, iv: bytesToBase64Url(new Uint8Array(16)) } },
      { ...ks, ciphertext: bytesToBase64Url(new Uint8Array(15)) },
      { ...ks, ciphertext: "not!valid" },
      `{"v":1,"v":1}`,
      `{"__proto__":{}}`,
      "[]",
      "",
      "{".padEnd(65_537, " "),
    ];
    for (const bad of badKeystores) {
      await assert.rejects(
        decryptKeystore(bad as KeystoreFile, "pw"),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_KEYSTORE_FORMAT);
          return true;
        },
      );
    }

    // Empty password rejected
    await assert.rejects(
      decryptKeystore(ks, ""),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
        return true;
      },
    );
  });
});
