import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { calculateJwkThumbprint } from "jose";
import {
  AES_GCM_IV_BYTES,
  AES_GCM_TAG_BITS,
  CHALLENGE_TTL_MS,
  CLOCK_SKEW_SECONDS,
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  HKDF_INFO,
  HKDF_SALT_BYTES,
  JWS_ALGORITHMS,
  JWS_TYPES,
  MAX_PBKDF2_ITERATIONS,
  PBKDF2_ITERATIONS,
  aesGcmDecrypt,
  aesGcmEncrypt,
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  bytesToHex,
  computeJwkThumbprint,
  computeSessionSalt,
  concatBytes,
  constantTimeEqual,
  constantTimeEqualString,
  derivePasswordKey,
  deriveSealKey,
  deriveSessionKeys,
  ecdsaSign,
  ecdsaVerify,
  exportPrivateKeyPkcs8,
  exportPublicKeyJwk,
  exportPublicKeySpki,
  generateAgreementKeyPair,
  generateSigningKeyPair,
  hexToBytes,
  hkdfDeriveAesKey,
  hkdfDeriveBits,
  importAgreementPrivateKeyPkcs8,
  importAgreementPublicKeyJwk,
  importAgreementPublicKeySpki,
  importSigningPrivateKeyPkcs8,
  importSigningPublicKeyJwk,
  importSigningPublicKeySpki,
  randomBytes,
  randomNonce,
  sha256,
  sha256Base64Url,
  sha256Hex,
  utf8Decode,
  utf8Encode,
  zeroize,
} from "../src/index.ts";
import type { EcPublicJwk } from "../src/index.ts";

function assertDeputyError(
  fn: () => unknown | Promise<unknown>,
  expectedCode: string,
): Promise<DeputyError> | DeputyError {
  const check = (err: unknown): DeputyError => {
    assert.ok(err instanceof DeputyError, `Expected DeputyError, got ${String(err)}`);
    assert.equal(err.name, "DeputyError");
    assert.equal(err.code, expectedCode);
    return err;
  };
  try {
    const result = fn();
    if (result instanceof Promise) {
      return result.then(
        () => {
          assert.fail(`Expected DeputyError(${expectedCode}) to be thrown`);
        },
        (err) => check(err),
      );
    }
    assert.fail(`Expected DeputyError(${expectedCode}) to be thrown`);
  } catch (err) {
    return check(err);
  }
}

function makeSubarray(payload: Uint8Array, prefixLen = 7, suffixLen = 5): Uint8Array {
  const backing = new Uint8Array(prefixLen + payload.byteLength + suffixLen);
  backing.fill(0xaa);
  backing.set(payload, prefixLen);
  return backing.subarray(prefixLen, prefixLen + payload.byteLength);
}

/** Converts a 64-byte IEEE P1363 ECDSA P-256 signature into valid ASN.1 DER. */
function p1363ToDer(sig: Uint8Array): Uint8Array {
  const encodeInt = (raw: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < raw.byteLength - 1 && raw[start] === 0) {
      start++;
    }
    const trimmed = raw.subarray(start);
    const needsSignPad = ((trimmed[0] ?? 0) & 0x80) !== 0;
    const bodyLen = trimmed.byteLength + (needsSignPad ? 1 : 0);
    const out = new Uint8Array(2 + bodyLen);
    out[0] = 0x02;
    out[1] = bodyLen;
    out.set(trimmed, needsSignPad ? 3 : 2);
    return out;
  };
  const r = encodeInt(sig.subarray(0, 32));
  const s = encodeInt(sig.subarray(32, 64));
  const out = new Uint8Array(2 + r.byteLength + s.byteLength);
  out[0] = 0x30;
  out[1] = r.byteLength + s.byteLength;
  out.set(r, 2);
  out.set(s, 2 + r.byteLength);
  return out;
}

describe("protocol constants & error model", () => {
  it("exposes exact README domain-separation labels and timing/crypto constants", () => {
    assert.equal(DEPUTY_PROTOCOL_VERSION, 1);
    assert.equal(CLOCK_SKEW_SECONDS, 30);
    assert.equal(CHALLENGE_TTL_MS, 60_000);
    assert.equal(PBKDF2_ITERATIONS, 600_000);
    assert.equal(MAX_PBKDF2_ITERATIONS, 5_000_000);
    assert.equal(HKDF_SALT_BYTES, 32);
    assert.equal(AES_GCM_IV_BYTES, 12);
    assert.equal(AES_GCM_TAG_BITS, 128);
    assert.deepEqual(JWS_ALGORITHMS, ["ES256"]);

    const jwsTypeValues = Object.values(JWS_TYPES);
    assert.equal(jwsTypeValues.length, 7);
    assert.equal(new Set(jwsTypeValues).size, 7);
    assert.deepEqual(JWS_TYPES, {
      BADGE: "deputy-badge+jws",
      BADGE_CRL: "deputy-bcrl+jws",
      CHALLENGE: "deputy-challenge+jws",
      AUDIT_CHALLENGE: "deputy-audit-challenge+jws",
      TRANSCRIPT: "deputy-transcript+jws",
      RECEIPT: "deputy-receipt+jws",
      DOCUMENT: "deputy-doc+jws",
    });

    const hkdfValues = Object.values(HKDF_INFO);
    assert.equal(hkdfValues.length, 3);
    assert.equal(new Set(hkdfValues).size, 3);
    assert.deepEqual(HKDF_INFO, {
      SEAL: "DEPUTY:v1:SEAL",
      REQ: "DEPUTY:v1:REQ",
      RES: "DEPUTY:v1:RES",
    });
  });

  it("constructs DeputyError with code, name, and optional cause", () => {
    const rootCause = new Error("root");
    const err = new DeputyError(
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
      "bad input",
      { cause: rootCause },
    );
    assert.ok(err instanceof Error);
    assert.ok(err instanceof DeputyError);
    assert.equal(err.name, "DeputyError");
    assert.equal(err.code, "INVALID_ARGUMENT");
    assert.equal(err.message, "bad input");
    assert.equal(err.cause, rootCause);
  });
});

describe("encoding, binary utilities & randomness", () => {
  it("round-trips UTF-8 and rejects invalid UTF-8 strictly", () => {
    for (const s of ["", "hello", "pässwörd-🔑-日本語"]) {
      assert.equal(utf8Decode(utf8Encode(s)), s);
    }
    assertDeputyError(
      () => utf8Decode(new Uint8Array([0xff, 0xfe])),
      DEPUTY_ERROR_CODES.INVALID_ENCODING,
    );
    assertDeputyError(
      () => utf8Decode(new Uint8Array([0xc0, 0xaf])),
      DEPUTY_ERROR_CODES.INVALID_ENCODING,
    );
  });

  it("round-trips base64url across boundary and large sizes", () => {
    for (const len of [0, 1, 2, 3, 4, 31, 32, 33, 64, 100_000]) {
      const data = randomBytes(len);
      const encoded = bytesToBase64Url(data);
      assert.ok(!encoded.includes("="));
      assert.ok(!encoded.includes("+"));
      assert.ok(!encoded.includes("/"));
      const decoded = base64UrlToBytes(encoded);
      assert.deepEqual(decoded, data);
    }
    // Check subarray with non-zero byteOffset
    const sub = makeSubarray(new Uint8Array([1, 2, 3, 4, 5]));
    assert.deepEqual(base64UrlToBytes(bytesToBase64Url(sub)), sub);
  });

  it("rejects malformed and non-canonical base64url strings", () => {
    const invalid = [
      "ab+c",
      "ab/c",
      "ab==",
      "abc=",
      "ab cd",
      "abcd\n",
      "A",
      "ABCDE",
      "AB", // canonical for [0x00] is "AA"
      "AR", // canonical for [0x01] is "AQ"
      "AAB", // canonical for [0x00, 0x00] is "AAA"
      "AA-", // trailing char '-' = 62 -> non-zero lower 2 bits
    ];
    for (const s of invalid) {
      assertDeputyError(
        () => base64UrlToBytes(s),
        DEPUTY_ERROR_CODES.INVALID_ENCODING,
      );
    }
    // Confirm canonical counterparts succeed
    assert.deepEqual(base64UrlToBytes("AA"), new Uint8Array([0x00]));
    assert.deepEqual(base64UrlToBytes("AQ"), new Uint8Array([0x01]));
    assert.deepEqual(base64UrlToBytes("AAA"), new Uint8Array([0x00, 0x00]));
  });

  it("round-trips standard base64 and rejects malformed or non-canonical forms", () => {
    for (const len of [0, 1, 2, 3, 4, 31, 32, 33, 64]) {
      const data = randomBytes(len);
      const encoded = bytesToBase64(data);
      assert.equal(encoded.length % 4, 0);
      assert.deepEqual(base64ToBytes(encoded), data);
    }
    const invalid = [
      "AA", // missing padding
      "AAA", // wrong length
      "AB==", // non-zero trailing bits
      "AAB=", // non-zero trailing bits
      "AA==\n",
      "AA==AA==",
      "A===",
      "====",
      "ab-c",
      "ab_c",
    ];
    for (const s of invalid) {
      assertDeputyError(
        () => base64ToBytes(s),
        DEPUTY_ERROR_CODES.INVALID_ENCODING,
      );
    }
  });

  it("round-trips lowercase hex and rejects invalid hex", () => {
    const data = new Uint8Array([0x00, 0x0f, 0xa5, 0xff]);
    assert.equal(bytesToHex(data), "000fa5ff");
    assert.deepEqual(hexToBytes("000fa5ff"), data);
    assert.deepEqual(hexToBytes("000FA5FF"), data);
    assert.deepEqual(hexToBytes(""), new Uint8Array(0));
    for (const bad of ["0", "abc", "0x00", "00 11", "zz"]) {
      assertDeputyError(
        () => hexToBytes(bad),
        DEPUTY_ERROR_CODES.INVALID_ENCODING,
      );
    }
  });

  it("concatenates subarrays and zeroizes buffers cleanly", () => {
    const a = makeSubarray(new Uint8Array([1, 2]));
    const b = new Uint8Array(0);
    const c = makeSubarray(new Uint8Array([3, 4, 5]));
    const joined = concatBytes(a, b, c);
    assert.deepEqual(joined, new Uint8Array([1, 2, 3, 4, 5]));
    zeroize(joined);
    assert.deepEqual(joined, new Uint8Array([0, 0, 0, 0, 0]));
  });

  it("generates CSPRNG bytes/nonces and validates length constraints", () => {
    const a = randomBytes(32);
    const b = randomBytes(32);
    assert.equal(a.byteLength, 32);
    assert.equal(constantTimeEqual(a, b), false);
    // Larger than WebCrypto's 65,536-byte per-call limit
    const large = randomBytes(70_000);
    assert.equal(large.byteLength, 70_000);
    assert.equal(randomNonce().length, 43);
    assert.notEqual(randomNonce(), randomNonce());
    assertDeputyError(() => randomBytes(-1), DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
    assertDeputyError(() => randomBytes(1.5), DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
    assertDeputyError(() => randomNonce(15), DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
  });

  it("compares byte arrays and strings with constantTimeEqual", () => {
    const ref = new Uint8Array([1, 2, 3, 4]);
    assert.equal(constantTimeEqual(ref, new Uint8Array([1, 2, 3, 4])), true);
    assert.equal(constantTimeEqual(new Uint8Array(0), new Uint8Array(0)), true);
    assert.equal(constantTimeEqual(ref, new Uint8Array([0, 2, 3, 4])), false);
    assert.equal(constantTimeEqual(ref, new Uint8Array([1, 0, 3, 4])), false);
    assert.equal(constantTimeEqual(ref, new Uint8Array([1, 2, 3, 0])), false);
    assert.equal(constantTimeEqual(ref, new Uint8Array([1, 2, 3])), false);
    assert.equal(constantTimeEqualString("abc", "abc"), true);
    assert.equal(constantTimeEqualString("abc", "abd"), false);
  });
});

describe("SHA-256 KATs", () => {
  it("matches FIPS 180-4 vectors and handles subarray views", async () => {
    assert.equal(
      await sha256Hex(new Uint8Array(0)),
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    const abc = utf8Encode("abc");
    assert.equal(
      await sha256Hex(abc),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    const abcSub = makeSubarray(abc);
    assert.equal(
      await sha256Hex(abcSub),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    assert.equal(
      await sha256Base64Url(abcSub),
      bytesToBase64Url(await sha256(abc)),
    );
    // Regression: Node Buffer.slice() shares the pooled 64 KiB slab instead of copying
    assert.equal(
      await sha256Hex(Buffer.from("abc")),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });
});

describe("ECDSA P-256 & RFC 7638 JWK thumbprints", () => {
  it("defaults private key extractable to false and supports PKCS#8 round-trip when opted in", async () => {
    const nonExt = await generateSigningKeyPair();
    assert.equal(nonExt.privateKey.extractable, false);
    await assertDeputyError(
      () => exportPrivateKeyPkcs8(nonExt.privateKey),
      DEPUTY_ERROR_CODES.KEY_NOT_EXTRACTABLE,
    );

    const ext = await generateSigningKeyPair({ extractable: true });
    assert.equal(ext.privateKey.extractable, true);
    const pkcs8 = await exportPrivateKeyPkcs8(ext.privateKey);
    const reimported = await importSigningPrivateKeyPkcs8(makeSubarray(pkcs8));
    assert.equal(reimported.extractable, false);

    const msg = utf8Encode("deputy-signing-test");
    const sig = await ecdsaSign(reimported, makeSubarray(msg));
    assert.equal(sig.byteLength, 64);
    assert.equal(await ecdsaVerify(ext.publicKey, makeSubarray(sig), makeSubarray(msg)), true);
  });

  it("exports minimal 4-field JWK and matches jose RFC 7638 thumbprint", async () => {
    const { publicKey } = await generateSigningKeyPair();
    const jwk = await exportPublicKeyJwk(publicKey);
    assert.deepEqual(Object.keys(jwk).sort(), ["crv", "kty", "x", "y"]);

    const fromKey = await computeJwkThumbprint(publicKey);
    const fromJwk = await computeJwkThumbprint(jwk);
    const reordered = {
      y: jwk.y,
      x: jwk.x,
      kty: jwk.kty,
      crv: jwk.crv,
    } as EcPublicJwk;
    const fromReordered = await computeJwkThumbprint(reordered);
    const manualCanonical = `{"crv":"P-256","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`;
    const manualThumbprint = await sha256Base64Url(utf8Encode(manualCanonical));
    const joseThumbprint = await calculateJwkThumbprint(jwk, "sha256");

    assert.equal(fromKey.length, 43);
    assert.equal(fromKey, fromJwk);
    assert.equal(fromKey, fromReordered);
    assert.equal(fromKey, manualThumbprint);
    assert.equal(fromKey, joseThumbprint);

    // SPKI round-trip
    const spki = await exportPublicKeySpki(publicKey);
    const spkiKey = await importSigningPublicKeySpki(makeSubarray(spki));
    assert.equal(await computeJwkThumbprint(spkiKey), fromKey);
  });

  it("rejects private 'd', bad curves, bad lengths, and off-curve points in JWK", async () => {
    const { publicKey } = await generateSigningKeyPair();
    const valid = await exportPublicKeyJwk(publicKey);
    const zero32 = bytesToBase64Url(new Uint8Array(32));

    await assertDeputyError(
      () => computeJwkThumbprint({ ...valid, d: zero32 } as EcPublicJwk),
      DEPUTY_ERROR_CODES.INVALID_KEY,
    );
    await assertDeputyError(
      () => importSigningPublicKeyJwk({ ...valid, d: zero32 } as EcPublicJwk),
      DEPUTY_ERROR_CODES.INVALID_KEY,
    );
    await assertDeputyError(
      () =>
        importSigningPublicKeyJwk({
          ...valid,
          crv: "P-384",
        } as unknown as EcPublicJwk),
      DEPUTY_ERROR_CODES.INVALID_KEY,
    );
    await assertDeputyError(
      () =>
        importSigningPublicKeyJwk({
          ...valid,
          x: bytesToBase64Url(new Uint8Array(31)),
        }),
      DEPUTY_ERROR_CODES.INVALID_KEY,
    );
    await assertDeputyError(
      () =>
        importSigningPublicKeyJwk({
          kty: "EC",
          crv: "P-256",
          x: zero32,
          y: zero32,
        }),
      DEPUTY_ERROR_CODES.INVALID_KEY,
    );
  });

  it("fails closed on tampered, wrong-key, truncated, padded, and DER signatures", async () => {
    const alice = await generateSigningKeyPair();
    const bob = await generateSigningKeyPair();
    const msg = utf8Encode("authorize payroll:submit");
    const sig = await ecdsaSign(alice.privateKey, msg);

    assert.equal(await ecdsaVerify(alice.publicKey, sig, msg), true);

    const flippedMsg = msg.slice();
    flippedMsg[0] = (flippedMsg[0] ?? 0) ^ 1;
    assert.equal(await ecdsaVerify(alice.publicKey, sig, flippedMsg), false);

    const flippedSig = sig.slice();
    flippedSig[0] = (flippedSig[0] ?? 0) ^ 1;
    assert.equal(await ecdsaVerify(alice.publicKey, flippedSig, msg), false);

    assert.equal(await ecdsaVerify(bob.publicKey, sig, msg), false);
    assert.equal(await ecdsaVerify(alice.publicKey, sig.subarray(0, 63), msg), false);
    const padded = new Uint8Array(65);
    padded.set(sig);
    assert.equal(await ecdsaVerify(alice.publicKey, padded, msg), false);

    // Valid ASN.1 DER encoding of the exact same (r, s) must be rejected
    const der = p1363ToDer(sig);
    assert.notEqual(der.byteLength, 64);
    assert.equal(await ecdsaVerify(alice.publicKey, der, msg), false);
  });

  it("enforces cross-purpose isolation between ECDSA and ECDH keys", async () => {
    const signPair = await generateSigningKeyPair();
    const encPair = await generateAgreementKeyPair();
    const msg = utf8Encode("hello");
    const salt = randomBytes(HKDF_SALT_BYTES);

    await assertDeputyError(
      () => ecdsaSign(encPair.privateKey, msg),
      DEPUTY_ERROR_CODES.INVALID_KEY,
    );
    await assertDeputyError(
      () => ecdsaVerify(encPair.publicKey, new Uint8Array(64), msg),
      DEPUTY_ERROR_CODES.INVALID_KEY,
    );
    await assertDeputyError(
      () => deriveSealKey(signPair.privateKey, encPair.publicKey, salt, "encrypt"),
      DEPUTY_ERROR_CODES.INVALID_KEY,
    );
    await assertDeputyError(
      () => deriveSealKey(encPair.privateKey, signPair.publicKey, salt, "encrypt"),
      DEPUTY_ERROR_CODES.INVALID_KEY,
    );
  });
});

describe("ECDH P-256 & HKDF-SHA256", () => {
  it("matches RFC 5869 Appendix A.1 (SHA-256) test vector", async () => {
    const ikm = hexToBytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const salt = hexToBytes("000102030405060708090a0b0c");
    const info = hexToBytes("f0f1f2f3f4f5f6f7f8f9");
    const okm = await hkdfDeriveBits(ikm, salt, info, 42 * 8);
    assert.equal(
      bytesToHex(okm),
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
  });

  it("defaults ECDH private key extractable to false and supports JWK/SPKI/PKCS#8 round-trips", async () => {
    const nonExt = await generateAgreementKeyPair();
    assert.equal(nonExt.privateKey.extractable, false);

    const ext = await generateAgreementKeyPair({ extractable: true });
    const pkcs8 = await exportPrivateKeyPkcs8(ext.privateKey);
    const spki = await exportPublicKeySpki(ext.publicKey);
    const jwk = await exportPublicKeyJwk(ext.publicKey);

    const privRe = await importAgreementPrivateKeyPkcs8(makeSubarray(pkcs8));
    assert.equal(privRe.extractable, false);
    const pubFromSpki = await importAgreementPublicKeySpki(makeSubarray(spki));
    const pubFromJwk = await importAgreementPublicKeyJwk(jwk);
    assert.deepEqual(pubFromSpki.usages, []);
    assert.deepEqual(pubFromJwk.usages, []);

    const zero32 = bytesToBase64Url(new Uint8Array(32));
    await assertDeputyError(
      () => importAgreementPublicKeyJwk({ ...jwk, d: zero32 } as EcPublicJwk),
      DEPUTY_ERROR_CODES.INVALID_KEY,
    );
    await assertDeputyError(
      () =>
        importAgreementPublicKeyJwk({
          kty: "EC",
          crv: "P-256",
          x: zero32,
          y: zero32,
        }),
      DEPUTY_ERROR_CODES.INVALID_KEY,
    );
  });

  it("derives non-extractable single-usage seal keys and isolates salts/peers", async () => {
    const sender = await generateAgreementKeyPair();
    const receiver = await generateAgreementKeyPair();
    const attacker = await generateAgreementKeyPair();
    const salt = randomBytes(HKDF_SALT_BYTES);
    const aad = utf8Encode("seal-aad");
    const pt = utf8Encode("secret badge jws");

    const encKey = await deriveSealKey(sender.privateKey, receiver.publicKey, salt, "encrypt");
    const decKey = await deriveSealKey(receiver.privateKey, sender.publicKey, salt, "decrypt");
    assert.equal(encKey.extractable, false);
    assert.equal(decKey.extractable, false);
    assert.deepEqual(encKey.usages, ["encrypt"]);
    assert.deepEqual(decKey.usages, ["decrypt"]);

    const sealed = await aesGcmEncrypt(encKey, pt, aad);
    assert.deepEqual(await aesGcmDecrypt(decKey, sealed, aad), pt);

    const wrongSaltKey = await deriveSealKey(
      receiver.privateKey,
      sender.publicKey,
      randomBytes(HKDF_SALT_BYTES),
      "decrypt",
    );
    await assertDeputyError(
      () => aesGcmDecrypt(wrongSaltKey, sealed, aad),
      DEPUTY_ERROR_CODES.DECRYPT_FAILED,
    );

    const wrongPeerKey = await deriveSealKey(
      attacker.privateKey,
      sender.publicKey,
      salt,
      "decrypt",
    );
    await assertDeputyError(
      () => aesGcmDecrypt(wrongPeerKey, sealed, aad),
      DEPUTY_ERROR_CODES.DECRYPT_FAILED,
    );
  });

  it("enforces directional session keys, nonce binding, and HKDF domain separation", async () => {
    const stationEph = await generateAgreementKeyPair();
    const deputyEph = await generateAgreementKeyPair();
    const nonce = randomNonce();

    const salt = await computeSessionSalt({
      nonce,
      stationEphemeralPub: stationEph.publicKey,
      deputyEphemeralPub: deputyEph.publicKey,
    });
    assert.equal(salt.byteLength, 32);

    const deputy = await deriveSessionKeys({
      ownPrivateKey: deputyEph.privateKey,
      peerPublicKey: stationEph.publicKey,
      salt,
      role: "deputy",
    });
    const station = await deriveSessionKeys({
      ownPrivateKey: stationEph.privateKey,
      peerPublicKey: deputyEph.publicKey,
      salt,
      role: "station",
    });

    assert.equal(deputy.reqKey.extractable, false);
    assert.equal(deputy.resKey.extractable, false);
    assert.equal(station.reqKey.extractable, false);
    assert.equal(station.resKey.extractable, false);
    assert.deepEqual(deputy.reqKey.usages, ["encrypt"]);
    assert.deepEqual(station.reqKey.usages, ["decrypt"]);
    assert.deepEqual(station.resKey.usages, ["encrypt"]);
    assert.deepEqual(deputy.resKey.usages, ["decrypt"]);

    const aad = utf8Encode("transcript-jws");
    const reqPt = utf8Encode("{\"amount\":100}");
    const resPt = utf8Encode("{\"ok\":true}");

    const encReq = await aesGcmEncrypt(deputy.reqKey, reqPt, aad);
    assert.deepEqual(await aesGcmDecrypt(station.reqKey, encReq, aad), reqPt);

    const encRes = await aesGcmEncrypt(station.resKey, resPt, aad);
    assert.deepEqual(await aesGcmDecrypt(deputy.resKey, encRes, aad), resPt);

    // Cross-direction reflection must fail
    await assertDeputyError(
      () => aesGcmDecrypt(deputy.resKey, encReq, aad),
      DEPUTY_ERROR_CODES.DECRYPT_FAILED,
    );

    // SEAL key with identical salt and shared secret must not decrypt REQ or RES
    const sealDec = await deriveSealKey(
      stationEph.privateKey,
      deputyEph.publicKey,
      salt,
      "decrypt",
    );
    await assertDeputyError(
      () => aesGcmDecrypt(sealDec, encReq, aad),
      DEPUTY_ERROR_CODES.DECRYPT_FAILED,
    );

    // Different nonce yields distinct keys
    const otherSalt = await computeSessionSalt({
      nonce: randomNonce(),
      stationEphemeralPub: stationEph.publicKey,
      deputyEphemeralPub: deputyEph.publicKey,
    });
    assert.equal(constantTimeEqual(salt, otherSalt), false);
    const otherStation = await deriveSessionKeys({
      ownPrivateKey: stationEph.privateKey,
      peerPublicKey: deputyEph.publicKey,
      salt: otherSalt,
      role: "station",
    });
    await assertDeputyError(
      () => aesGcmDecrypt(otherStation.reqKey, encReq, aad),
      DEPUTY_ERROR_CODES.DECRYPT_FAILED,
    );

    // Direct hkdfDeriveAesKey sanity check
    const rawKey = await hkdfDeriveAesKey(
      randomBytes(32),
      salt,
      utf8Encode(HKDF_INFO.SEAL),
      ["encrypt"],
    );
    assert.equal(rawKey.extractable, false);
    assert.deepEqual(rawKey.usages, ["encrypt"]);
  });
});

describe("PBKDF2-HMAC-SHA256", () => {
  it("matches UTF-8 string and Uint8Array passwords and isolates wrong passwords/salts", async () => {
    const salt = randomBytes(32);
    const password = "pässwörd-🔑";
    const keyFromStr = await derivePasswordKey(password, salt);
    const keyFromBytes = await derivePasswordKey(utf8Encode(password), salt);
    assert.equal(keyFromStr.extractable, false);
    assert.equal(keyFromBytes.extractable, false);

    const aad = utf8Encode("keystore-meta");
    const pt = utf8Encode("pkcs8-bytes");
    const enc = await aesGcmEncrypt(keyFromStr, pt, aad);
    assert.deepEqual(await aesGcmDecrypt(keyFromBytes, enc, aad), pt);

    const wrongPw = await derivePasswordKey("wrong-password", salt);
    await assertDeputyError(
      () => aesGcmDecrypt(wrongPw, enc, aad),
      DEPUTY_ERROR_CODES.DECRYPT_FAILED,
    );

    const wrongSalt = await derivePasswordKey(password, randomBytes(32));
    await assertDeputyError(
      () => aesGcmDecrypt(wrongSalt, enc, aad),
      DEPUTY_ERROR_CODES.DECRYPT_FAILED,
    );
  });

  it("rejects empty password, short salt, and out-of-bounds iterations", async () => {
    const salt = randomBytes(32);
    await assertDeputyError(
      () => derivePasswordKey("", salt),
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
    );
    await assertDeputyError(
      () => derivePasswordKey("secret", randomBytes(15)),
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
    );
    await assertDeputyError(
      () => derivePasswordKey("secret", salt, { iterations: PBKDF2_ITERATIONS - 1 }),
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
    );
    await assertDeputyError(
      () => derivePasswordKey("secret", salt, { iterations: MAX_PBKDF2_ITERATIONS + 1 }),
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
    );
    await assertDeputyError(
      () => derivePasswordKey("secret", salt, { usages: [] }),
      DEPUTY_ERROR_CODES.INVALID_ARGUMENT,
    );
  });
});

describe("AES-256-GCM", () => {
  it("round-trips empty, small, and 1 MiB payloads with unique 12-byte IVs and subarray views", async () => {
    const key = await hkdfDeriveAesKey(
      randomBytes(32),
      randomBytes(32),
      utf8Encode(HKDF_INFO.SEAL),
      ["encrypt", "decrypt"],
    );
    const aad = utf8Encode("envelope-aad");

    for (const pt of [
      new Uint8Array(0),
      utf8Encode("{\"badge\":true}"),
      randomBytes(1024 * 1024),
    ]) {
      const enc1 = await aesGcmEncrypt(key, makeSubarray(pt), makeSubarray(aad));
      const enc2 = await aesGcmEncrypt(key, pt, aad);
      assert.equal(enc1.iv.byteLength, 12);
      assert.equal(enc2.iv.byteLength, 12);
      assert.equal(constantTimeEqual(enc1.iv, enc2.iv), false);

      const dec = await aesGcmDecrypt(
        key,
        { iv: makeSubarray(enc1.iv), ciphertext: makeSubarray(enc1.ciphertext) },
        makeSubarray(aad),
      );
      assert.deepEqual(dec, pt);
    }

    // Empty AAD explicitly passed
    const emptyAad = new Uint8Array(0);
    const encEmptyAad = await aesGcmEncrypt(key, utf8Encode("x"), emptyAad);
    assert.deepEqual(
      await aesGcmDecrypt(key, encEmptyAad, emptyAad),
      utf8Encode("x"),
    );
  });

  it("throws opaque DECRYPT_FAILED on any tamper, wrong key, bad IV length, or truncation", async () => {
    const key = await hkdfDeriveAesKey(
      randomBytes(32),
      randomBytes(32),
      utf8Encode(HKDF_INFO.SEAL),
      ["encrypt", "decrypt"],
    );
    const otherKey = await hkdfDeriveAesKey(
      randomBytes(32),
      randomBytes(32),
      utf8Encode(HKDF_INFO.SEAL),
      ["decrypt"],
    );
    const aad = utf8Encode("meta");
    const pt = utf8Encode("sensitive-payroll-payload");
    const enc = await aesGcmEncrypt(key, pt, aad);

    const flippedCt = enc.ciphertext.slice();
    flippedCt[0] = (flippedCt[0] ?? 0) ^ 1;
    const flippedTag = enc.ciphertext.slice();
    const last = flippedTag.byteLength - 1;
    flippedTag[last] = (flippedTag[last] ?? 0) ^ 1;
    const flippedIv = enc.iv.slice();
    flippedIv[0] = (flippedIv[0] ?? 0) ^ 1;
    const flippedAad = aad.slice();
    flippedAad[0] = (flippedAad[0] ?? 0) ^ 1;

    const cases: Array<() => Promise<unknown>> = [
      () => aesGcmDecrypt(key, { iv: enc.iv, ciphertext: flippedCt }, aad),
      () => aesGcmDecrypt(key, { iv: enc.iv, ciphertext: flippedTag }, aad),
      () => aesGcmDecrypt(key, { iv: flippedIv, ciphertext: enc.ciphertext }, aad),
      () => aesGcmDecrypt(key, enc, flippedAad),
      () => aesGcmDecrypt(otherKey, enc, aad),
      () => aesGcmDecrypt(key, { iv: enc.iv, ciphertext: enc.ciphertext.subarray(0, 15) }, aad),
      () => aesGcmDecrypt(key, { iv: enc.iv.subarray(0, 11), ciphertext: enc.ciphertext }, aad),
    ];

    for (const run of cases) {
      const err = await assertDeputyError(run, DEPUTY_ERROR_CODES.DECRYPT_FAILED);
      assert.equal(err.message, "AES-GCM authentication failed");
      assert.equal(err.cause, undefined);
    }
  });
});
