import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DEPUTY_PROTOCOL_VERSION } from "../src/index.ts";
import * as x509 from "@peculiar/x509";

describe("toolchain smoke (core)", () => {
  it("loads WebCrypto and @peculiar/x509 with reflect-metadata", () => {
    assert.equal(DEPUTY_PROTOCOL_VERSION, 1);
    assert.ok(globalThis.crypto?.subtle);
    assert.equal(typeof x509.X509CertificateGenerator.createSelfSigned, "function");
  });
});
