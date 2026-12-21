import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { CompactSign, compactVerify } from "jose";
import {
  DEFAULT_MAX_JWS_LENGTH,
  DEFAULT_MAX_X5C_LENGTH,
  DEPUTY_ERROR_CODES,
  DEPUTY_PROTOCOL_VERSION,
  DeputyError,
  JWS_TYPES,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  computeJwkThumbprint,
  ecdsaSign,
  exportPublicKeySpki,
  generateSigningKeyPair,
  peekJwsHeader,
  signJws,
  utf8Decode,
  utf8Encode,
  verifyJws,
} from "../src/index.ts";
import type { BadgeClaims, DeputyErrorCode, JwsType } from "../src/index.ts";

function assertDeputyError(err: unknown, expectedCode: DeputyErrorCode): void {
  assert.ok(err instanceof DeputyError, `expected DeputyError, got ${String(err)}`);
  assert.equal(err.code, expectedCode);
}

async function rawSignHeaderAndPayload(
  headerJson: string,
  payloadBytes: Uint8Array,
  privateKey: CryptoKey,
): Promise<string> {
  const headerB64 = bytesToBase64Url(utf8Encode(headerJson));
  const payloadB64 = bytesToBase64Url(payloadBytes);
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = await ecdsaSign(privateKey, utf8Encode(signingInput));
  return `${signingInput}.${bytesToBase64Url(sig)}`;
}

function flipFirstBit(bytes: Uint8Array): Uint8Array {
  const out = bytes.slice();
  out[0] = (out[0] ?? 0) ^ 0x01;
  return out;
}

describe("strict JWS ES256 & jose interop", () => {
  it("interoperates bidirectionally with jose across all 7 JWS_TYPES", async () => {
    const { publicKey, privateKey } = await generateSigningKeyPair();
    const kid = await computeJwkThumbprint(publicKey);
    const fakeDerCert = bytesToBase64(new Uint8Array([0x30, 0x03, 0x01, 0x02, 0x03]));

    for (const typ of Object.values(JWS_TYPES)) {
      const payload = { v: DEPUTY_PROTOCOL_VERSION, typ, n: 42 };

      // Deputy -> jose
      const deputyJws = await signJws(payload, privateKey, {
        typ,
        kid,
        x5c: [fakeDerCert],
      });
      const joseVerified = await compactVerify(deputyJws, publicKey, {
        algorithms: ["ES256"],
      });
      assert.deepEqual(joseVerified.protectedHeader, {
        alg: "ES256",
        typ,
        kid,
        x5c: [fakeDerCert],
      });
      assert.deepEqual(JSON.parse(utf8Decode(joseVerified.payload)), payload);

      // jose -> Deputy
      const joseJws = await new CompactSign(utf8Encode(JSON.stringify(payload)))
        .setProtectedHeader({ alg: "ES256", typ, kid, x5c: [fakeDerCert] })
        .sign(privateKey);
      const deputyVerified = await verifyJws(joseJws, publicKey, {
        expectedTyp: typ,
        expectedKid: kid,
      });
      assert.deepEqual(deputyVerified.header, {
        alg: "ES256",
        typ,
        kid,
        x5c: [fakeDerCert],
      });
      assert.deepEqual(deputyVerified.payload, payload);
    }
  });

  it("signs typed claim interfaces directly without casting", async () => {
    const { publicKey, privateKey } = await generateSigningKeyPair();
    const kid = await computeJwkThumbprint(publicKey);
    const badge: BadgeClaims = {
      v: DEPUTY_PROTOCOL_VERSION,
      jti: "badge-123",
      iss: kid,
      sub: kid,
      aud: "station-1",
      actions: ["payroll:submit"],
      iat: 1_700_000_000,
      nbf: 1_700_000_000,
      exp: 1_700_003_600,
      max_uses: 1,
    };

    const jws = await signJws(badge, privateKey, { typ: JWS_TYPES.BADGE, kid });
    const verified = await verifyJws(jws, publicKey, {
      expectedTyp: JWS_TYPES.BADGE,
      expectedKid: kid,
    });
    assert.deepEqual(verified.payload, badge);
  });

  it("rejects algorithm confusion attacks including none, HS256, RS256, ES384, and missing alg", async () => {
    const { publicKey, privateKey } = await generateSigningKeyPair();
    const kid = await computeJwkThumbprint(publicKey);
    const spki = await exportPublicKeySpki(publicKey);
    const payloadBytes = utf8Encode(JSON.stringify({ ok: true }));

    // alg: none (unsigned and signed)
    const algNoneHeader = bytesToBase64Url(
      utf8Encode(JSON.stringify({ alg: "none", typ: JWS_TYPES.BADGE, kid })),
    );
    const payloadB64 = bytesToBase64Url(payloadBytes);
    const fakeSig = bytesToBase64Url(new Uint8Array(64));
    await assert.rejects(
      verifyJws(`${algNoneHeader}.${payloadB64}.${fakeSig}`, publicKey, {
        expectedTyp: JWS_TYPES.BADGE,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.UNSUPPORTED_JWS_ALG);
        return true;
      },
    );

    // HS256 key-confusion using public SPKI bytes as HMAC secret
    const hmacKey = await globalThis.crypto.subtle.importKey(
      "raw",
      spki,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const hsHeader = bytesToBase64Url(
      utf8Encode(JSON.stringify({ alg: "HS256", typ: JWS_TYPES.BADGE, kid })),
    );
    const hsInput = `${hsHeader}.${payloadB64}`;
    const hsSig = new Uint8Array(
      await globalThis.crypto.subtle.sign("HMAC", hmacKey, utf8Encode(hsInput)),
    );
    await assert.rejects(
      verifyJws(`${hsInput}.${bytesToBase64Url(hsSig)}`, publicKey, {
        expectedTyp: JWS_TYPES.BADGE,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_SIGNATURE);
        return true;
      },
    );
    // With a 64-byte dummy sig, HS256 explicitly reports UNSUPPORTED_JWS_ALG
    for (const badAlg of ["HS256", "RS256", "ES384", "es256", undefined]) {
      const hdr =
        badAlg === undefined
          ? { typ: JWS_TYPES.BADGE, kid }
          : { alg: badAlg, typ: JWS_TYPES.BADGE, kid };
      const jws = await rawSignHeaderAndPayload(
        JSON.stringify(hdr),
        payloadBytes,
        privateKey,
      );
      await assert.rejects(
        verifyJws(jws, publicKey, { expectedTyp: JWS_TYPES.BADGE }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.UNSUPPORTED_JWS_ALG);
          return true;
        },
      );
    }
  });

  it("rejects forbidden and unknown header parameters (jwk, jku, x5u, x5t, crit, b64, zip, cty)", async () => {
    const { publicKey, privateKey } = await generateSigningKeyPair();
    const kid = await computeJwkThumbprint(publicKey);
    const payloadBytes = utf8Encode("{}");
    const forbiddenHeaders: Record<string, unknown>[] = [
      { jwk: { kty: "EC" } },
      { jku: "https://evil.example/jwks.json" },
      { x5u: "https://evil.example/cert.pem" },
      { x5t: "abc" },
      { crit: ["exp"] },
      { b64: false },
      { zip: "DEF" },
      { cty: "application/json" },
      { unknownParam: 1 },
    ];

    for (const extra of forbiddenHeaders) {
      const jws = await rawSignHeaderAndPayload(
        JSON.stringify({ alg: "ES256", typ: JWS_TYPES.BADGE, kid, ...extra }),
        payloadBytes,
        privateKey,
      );
      assert.throws(
        () => peekJwsHeader(jws),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_HEADER);
          return true;
        },
      );
      await assert.rejects(
        verifyJws(jws, publicKey, { expectedTyp: JWS_TYPES.BADGE }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_HEADER);
          return true;
        },
      );
    }
  });

  it("enforces strict typ domain separation and kid binding", async () => {
    const alice = await generateSigningKeyPair();
    const bob = await generateSigningKeyPair();
    const aliceKid = await computeJwkThumbprint(alice.publicKey);
    const bobKid = await computeJwkThumbprint(bob.publicKey);

    // Cross-type replay blocked
    const auditJws = await signJws({ nonce: "n1" }, alice.privateKey, {
      typ: JWS_TYPES.AUDIT_CHALLENGE,
      kid: aliceKid,
    });
    await assert.rejects(
      verifyJws(auditJws, alice.publicKey, { expectedTyp: JWS_TYPES.CHALLENGE }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_TYP);
        return true;
      },
    );

    // Missing / unknown typ blocked
    for (const badTyp of [undefined, "JWT", "deputy-unknown+jws"]) {
      const hdr =
        badTyp === undefined
          ? { alg: "ES256", kid: aliceKid }
          : { alg: "ES256", typ: badTyp, kid: aliceKid };
      const jws = await rawSignHeaderAndPayload(
        JSON.stringify(hdr),
        utf8Encode("{}"),
        alice.privateKey,
      );
      await assert.rejects(
        verifyJws(jws, alice.publicKey, { expectedTyp: JWS_TYPES.BADGE }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_TYP);
          return true;
        },
      );
    }

    // Invalid typ passed to signJws / verifyJws blocked
    await assert.rejects(
      signJws({}, alice.privateKey, {
        typ: "JWT" as JwsType,
        kid: aliceKid,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_TYP);
        return true;
      },
    );

    // Kid spoofing: Alice signs claiming Bob's kid -> fails by default
    const spoofed = await signJws({ msg: "hi" }, alice.privateKey, {
      typ: JWS_TYPES.BADGE,
      kid: bobKid,
    });
    await assert.rejects(
      verifyJws(spoofed, alice.publicKey, { expectedTyp: JWS_TYPES.BADGE }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.KID_MISMATCH);
        return true;
      },
    );
    // Opt-out allows non-thumbprint test kid
    const optedOut = await verifyJws(spoofed, alice.publicKey, {
      expectedTyp: JWS_TYPES.BADGE,
      verifyKidMatchesKey: false,
    });
    assert.equal(optedOut.header.kid, bobKid);

    // expectedKid mismatch blocked
    const validAlice = await signJws({ msg: "hi" }, alice.privateKey, {
      typ: JWS_TYPES.BADGE,
      kid: aliceKid,
    });
    await assert.rejects(
      verifyJws(validAlice, alice.publicKey, {
        expectedTyp: JWS_TYPES.BADGE,
        expectedKid: bobKid,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.KID_MISMATCH);
        return true;
      },
    );

    // Bad kid syntax blocked
    for (const badKid of ["", "has space", "bad\nline", "ü", "a".repeat(129)]) {
      await assert.rejects(
        signJws({}, alice.privateKey, { typ: JWS_TYPES.BADGE, kid: badKid }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_HEADER);
          return true;
        },
      );
    }
  });

  it("validates x5c shape strictly without trusting self-embedded certs", async () => {
    const { publicKey, privateKey } = await generateSigningKeyPair();
    const kid = await computeJwkThumbprint(publicKey);
    const cert = bytesToBase64(new Uint8Array([0x30, 0x01, 0xff]));
    const sparse: string[] = [];
    sparse.length = 1;

    const badX5cValues: unknown[] = [
      "not-an-array",
      [],
      sparse,
      [""],
      ["-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"],
      [`${cert}\n`],
      ["not!base64"],
      ["AB=="], // non-zero trailing padding bits
      Array.from({ length: DEFAULT_MAX_X5C_LENGTH + 1 }, () => cert),
    ];

    for (const badX5c of badX5cValues) {
      const jws = await rawSignHeaderAndPayload(
        JSON.stringify({ alg: "ES256", typ: JWS_TYPES.BADGE, kid, x5c: badX5c }),
        utf8Encode("{}"),
        privateKey,
      );
      await assert.rejects(
        verifyJws(jws, publicKey, { expectedTyp: JWS_TYPES.BADGE }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_HEADER);
          return true;
        },
      );
    }
  });

  it("rejects framing, whitespace, BOM, non-canonical base64url, and tampered/DER signatures", async () => {
    const alice = await generateSigningKeyPair();
    const bob = await generateSigningKeyPair();
    const kid = await computeJwkThumbprint(alice.publicKey);
    const jws = await signJws({ a: 1 }, alice.privateKey, {
      typ: JWS_TYPES.RECEIPT,
      kid,
    });
    const parts = jws.split(".");
    const h = parts[0]!;
    const p = parts[1]!;
    const s = parts[2]!;

    // Bad segment counts / empty segments / whitespace / BOM
    const badFormats = [
      "",
      "onlyone",
      `${h}.${p}`,
      `${h}.${p}.${s}.extra`,
      `.${p}.${s}`,
      `${h}..${s}`,
      `${h}.${p}.`,
      ` ${jws}`,
      `${jws}\n`,
      `${h}. ${p}.${s}`,
      `\ufeff${jws}`,
    ];
    for (const bad of badFormats) {
      await assert.rejects(
        verifyJws(bad, alice.publicKey, { expectedTyp: JWS_TYPES.RECEIPT }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT);
          return true;
        },
      );
    }

    // Wrong key & bit flips in header, payload, signature
    await assert.rejects(
      verifyJws(jws, bob.publicKey, { expectedTyp: JWS_TYPES.RECEIPT }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_SIGNATURE);
        return true;
      },
    );
    const flippedH = bytesToBase64Url(flipFirstBit(base64UrlToBytes(h)));
    const flippedP = bytesToBase64Url(flipFirstBit(base64UrlToBytes(p)));
    const flippedS = bytesToBase64Url(flipFirstBit(base64UrlToBytes(s)));
    for (const tampered of [
      `${flippedH}.${p}.${s}`,
      `${h}.${flippedP}.${s}`,
      `${h}.${p}.${flippedS}`,
      `${h}.${p}.${bytesToBase64Url(new Uint8Array(63))}`,
      `${h}.${p}.${bytesToBase64Url(new Uint8Array(65))}`,
      `${h}.${p}.${bytesToBase64Url(new Uint8Array([0x30, 0x44, ...new Uint8Array(68)]))}`,
    ]) {
      await assert.rejects(
        verifyJws(tampered, alice.publicKey, { expectedTyp: JWS_TYPES.RECEIPT }),
        (err) => {
          assert.ok(err instanceof DeputyError);
          assert.ok(
            err.code === DEPUTY_ERROR_CODES.INVALID_SIGNATURE ||
              err.code === DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT ||
              err.code === DEPUTY_ERROR_CODES.UNSUPPORTED_JWS_ALG ||
              err.code === DEPUTY_ERROR_CODES.INVALID_JWS_HEADER ||
              err.code === DEPUTY_ERROR_CODES.INVALID_JWS_TYP,
          );
          return true;
        },
      );
    }

    // Non-canonical trailing base64url bits in signature segment (64 bytes = 86 chars, 2 unused bits)
    const sigChars = [...s];
    const lastIdx = sigChars.length - 1;
    const alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const lastPos = alphabet.indexOf(sigChars[lastIdx]!);
    sigChars[lastIdx] = alphabet[lastPos ^ 0x01]!;
    await assert.rejects(
      verifyJws(`${h}.${p}.${sigChars.join("")}`, alice.publicKey, {
        expectedTyp: JWS_TYPES.RECEIPT,
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ENCODING);
        return true;
      },
    );
  });

  it("blocks duplicate/escaped/forbidden JSON keys, surrogates, depth bombs, non-finite numbers, and invalid UTF-8", async () => {
    const { publicKey, privateKey } = await generateSigningKeyPair();
    const kid = await computeJwkThumbprint(publicKey);

    // Header parser-differential attacks
    const badHeaderJson = [
      `{"alg":"none","alg":"ES256","typ":"${JWS_TYPES.BADGE}","kid":"${kid}"}`,
      `{"\\u0061lg":"none","alg":"ES256","typ":"${JWS_TYPES.BADGE}","kid":"${kid}"}`,
      `{"alg":"ES256","typ":"${JWS_TYPES.BADGE}","typ":"${JWS_TYPES.RECEIPT}","kid":"${kid}"}`,
      `{"alg":"ES256","typ":"${JWS_TYPES.BADGE}","kid":"${kid}","__proto__":{}}`,
      `{"alg":"ES256","typ":"${JWS_TYPES.BADGE}","kid":"${kid}","__pro\\u0074o__":{}}`,
    ];
    for (const hdr of badHeaderJson) {
      const jws = await rawSignHeaderAndPayload(hdr, utf8Encode("{}"), privateKey);
      assert.throws(
        () => peekJwsHeader(jws),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT);
          return true;
        },
      );
    }

    // Payload parser-differential attacks (signed honestly so parser runs!)
    const validHeader = JSON.stringify({
      alg: "ES256",
      typ: JWS_TYPES.DOCUMENT,
      kid,
    });
    const badPayloads = [
      utf8Encode('{"a":1,"a":2}'),
      utf8Encode('{"\\u0061":1,"a":2}'),
      utf8Encode('{"__proto__":{"admin":true}}'),
      utf8Encode('{"constructor":{}}'),
      utf8Encode('{"prototype":{}}'),
      utf8Encode('{"x":"\\uD800"}'),
      utf8Encode('{"x":1e9999}'),
      utf8Encode('{"a":1,}'),
      utf8Encode("[]"),
      utf8Encode("null"),
      utf8Encode('"str"'),
      utf8Encode("123"),
      utf8Encode("true"),
      utf8Encode(`{"a":${"[".repeat(200)}${"]".repeat(200)}}`),
      new Uint8Array([0xff, 0xfe]), // invalid UTF-8
    ];
    for (const body of badPayloads) {
      const jws = await rawSignHeaderAndPayload(validHeader, body, privateKey);
      await assert.rejects(
        verifyJws(jws, publicKey, { expectedTyp: JWS_TYPES.DOCUMENT }),
        (err) => {
          assert.ok(err instanceof DeputyError);
          assert.ok(
            err.code === DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT ||
              err.code === DEPUTY_ERROR_CODES.INVALID_ENCODING,
          );
          return true;
        },
      );
    }

    // Valid single "toString" key and valid emoji surrogate pair succeed
    const goodPayload = utf8Encode('{"toString":"ok","emoji":"\\uD83D\\uDE00"}');
    const goodJws = await rawSignHeaderAndPayload(
      validHeader,
      goodPayload,
      privateKey,
    );
    const verified = await verifyJws(goodJws, publicKey, {
      expectedTyp: JWS_TYPES.DOCUMENT,
    });
    assert.deepEqual(verified.payload, { toString: "ok", emoji: "😀" });
  });

  it("enforces verify-before-parse and validatePayload ordering", async () => {
    const { publicKey, privateKey } = await generateSigningKeyPair();
    const kid = await computeJwkThumbprint(publicKey);
    const headerB64 = bytesToBase64Url(
      utf8Encode(JSON.stringify({ alg: "ES256", typ: JWS_TYPES.BADGE, kid })),
    );
    const badSigB64 = bytesToBase64Url(new Uint8Array(64));

    // Malformed / invalid base64url / invalid UTF-8 payload with bad sig -> INVALID_SIGNATURE
    let validatorCalled = false;
    await assert.rejects(
      verifyJws(`${headerB64}.not!valid!b64.${badSigB64}`, publicKey, {
        expectedTyp: JWS_TYPES.BADGE,
        validatePayload: () => {
          validatorCalled = true;
          return {};
        },
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_SIGNATURE);
        return true;
      },
    );
    assert.equal(validatorCalled, false);

    // Valid signature triggers validatePayload and propagates DeputyError untouched
    const valid = await signJws({ x: 1 }, privateKey, {
      typ: JWS_TYPES.BADGE,
      kid,
    });
    await assert.rejects(
      verifyJws(valid, publicKey, {
        expectedTyp: JWS_TYPES.BADGE,
        validatePayload: () => {
          validatorCalled = true;
          throw new DeputyError(DEPUTY_ERROR_CODES.INVALID_ARGUMENT, "bad claim");
        },
      }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_ARGUMENT);
        return true;
      },
    );
    assert.equal(validatorCalled, true);

    // peekJwsHeader works on unverified header even when signature is invalid
    const peeked = peekJwsHeader(`${headerB64}.not!valid!b64.${badSigB64}`);
    assert.deepEqual(peeked, { alg: "ES256", typ: JWS_TYPES.BADGE, kid });
  });

  it("rejects unsafe JS objects in signJws and enforces maxLength (including borderline 4/3 expansion)", async () => {
    const { publicKey, privateKey } = await generateSigningKeyPair();
    const kid = await computeJwkThumbprint(publicKey);

    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;

    const polluted = JSON.parse('{"__proto__":{"pwn":true}}') as object;

    const badObjects: unknown[] = [
      null,
      [],
      new Date(),
      { n: Number.NaN },
      { n: Number.POSITIVE_INFINITY },
      { n: Number.NEGATIVE_INFINITY },
      { b: 1n },
      { fn: () => 1 },
      { arr: [undefined] },
      { toJSON: () => ({ evil: true }) },
      cyclic,
      polluted,
    ];
    for (const obj of badObjects) {
      await assert.rejects(
        signJws(obj as object, privateKey, { typ: JWS_TYPES.BADGE, kid }),
        (err) => {
          assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT);
          return true;
        },
      );
    }

    // Optional undefined object property is omitted cleanly
    const withOpt = await signJws(
      { ok: true, opt: undefined },
      privateKey,
      { typ: JWS_TYPES.BADGE, kid },
    );
    const verifiedOpt = await verifyJws(withOpt, publicKey, {
      expectedTyp: JWS_TYPES.BADGE,
    });
    assert.deepEqual(verifiedOpt.payload, { ok: true });

    // Borderline ~220 KB payload fails default 256 KiB cap (4/3 base64url expansion)
    const big = { data: "a".repeat(220_000) };
    await assert.rejects(
      signJws(big, privateKey, { typ: JWS_TYPES.BADGE_CRL, kid }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT);
        return true;
      },
    );
    // Succeeds when caller passes an explicit larger maxLength
    const largeJws = await signJws(big, privateKey, {
      typ: JWS_TYPES.BADGE_CRL,
      kid,
      maxLength: DEFAULT_MAX_JWS_LENGTH * 2,
    });
    assert.ok(largeJws.length > DEFAULT_MAX_JWS_LENGTH);
    await assert.rejects(
      verifyJws(largeJws, publicKey, { expectedTyp: JWS_TYPES.BADGE_CRL }),
      (err) => {
        assertDeputyError(err, DEPUTY_ERROR_CODES.INVALID_JWS_FORMAT);
        return true;
      },
    );
    const verifiedLarge = await verifyJws(largeJws, publicKey, {
      expectedTyp: JWS_TYPES.BADGE_CRL,
      maxLength: DEFAULT_MAX_JWS_LENGTH * 2,
    });
    assert.equal(verifiedLarge.payload.data, big.data);
  });
});
