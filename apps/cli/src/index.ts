#!/usr/bin/env node
/**
 * Unified `deputy` CLI covering offline Registry CA, Sheriff, Deputy,
 * key rotation, hybrid file sealing, detached document signing, and receipt auditing.
 */

import { readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { Command } from "commander";
import {
  DEPUTY_PROTOCOL_VERSION,
  JWS_TYPES,
  X509CrlReason,
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64Url,
  computeJwkThumbprint,
  createPopRequest,
  createRootCa,
  decryptKeystore,
  decryptSessionResponse,
  encryptKeystore,
  generateAgreementKeyPair,
  generateSigningKeyPair,
  importAgreementPublicKeySpki,
  importSigningPublicKeySpki,
  issueBadge,
  issueBadgeCrl,
  issueCaCrl,
  issueIdentityCert,
  parseCertificate,
  peekJwsHeader,
  rotateIdentityKey,
  sealBadge,
  sealData,
  sha256Base64Url,
  signDocument,
  signJws,
  unsealBadge,
  unsealData,
  utf8Decode,
  utf8Encode,
  verifyCaCrl,
  verifyCertificate,
  verifyChallenge,
  verifyDocument,
  verifyReceiptChain,
  verifyAuditChallenge,
  verifyBadgeCrl,
} from "@deputy/core";
import type { LeafRole } from "@deputy/core";
import {
  certPemToDerB64,
  readOptionalText,
  readPassword,
  writePublicFileAtomic,
  writeSecretFileAtomic,
} from "./io.ts";

function parsePositiveInt(value: string, label: string): number {
  const n = Number.parseInt(value, 10);
  if (!Number.isSafeInteger(n) || n < 1) {
    throw new Error(`${label} must be a positive integer`);
  }
  return n;
}

function parseNonNegInt(value: string, label: string): number {
  const n = Number.parseInt(value, 10);
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new Error(`${label} must be a non-negative integer`);
  }
  return n;
}

function parseMinCrlNumber(value: string): number {
  if (!/^\d+$/.test(value)) {
    throw new Error("min-crl-number must be a non-negative safe integer");
  }
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new Error("min-crl-number must be a non-negative safe integer");
  }
  return n;
}

function parseStrictNonNegInt(value: string, label: string): number {
  if (!/^\d+$/.test(value)) {
    throw new Error(`${label} must be a non-negative safe integer`);
  }
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new Error(`${label} must be a non-negative safe integer`);
  }
  return n;
}

function parseStrictPositiveInt(value: string, label: string): number {
  if (!/^\d+$/.test(value)) {
    throw new Error(`${label} must be a positive safe integer`);
  }
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n < 1) {
    throw new Error(`${label} must be a positive safe integer`);
  }
  return n;
}

function parseCrlReason(reason?: string): X509CrlReason {
  switch ((reason ?? "keyCompromise").toLowerCase()) {
    case "unspecified":
      return X509CrlReason.unspecified;
    case "keycompromise":
      return X509CrlReason.keyCompromise;
    case "superseded":
      return X509CrlReason.superseded;
    case "cessationofoperation":
      return X509CrlReason.cessationOfOperation;
    default:
      throw new Error(`Unsupported CRL reason: ${reason}`);
  }
}

async function verifyRequiredCaCrl(opts: {
  caCrlPath: string;
  rootCertPem: string;
  rootPin: string;
  minCrlNumber: number;
}) {
  return verifyCaCrl({
    crl: readFileSync(opts.caCrlPath, "utf8"),
    rootCert: opts.rootCertPem,
    expectedRootFingerprint: opts.rootPin,
    minCrlNumber: opts.minCrlNumber,
  });
}

function decodeBadgeJti(badgeJws: string): string {
  const seg = badgeJws.split(".")[1];
  if (!seg) {
    throw new Error("Invalid compact Badge JWS");
  }
  const parsed = JSON.parse(utf8Decode(base64UrlToBytes(seg))) as { jti?: unknown };
  if (typeof parsed.jti !== "string" || parsed.jti.length === 0) {
    throw new Error("Badge JWS missing jti");
  }
  return parsed.jti;
}

function outputJson(data: unknown): void {
  process.stdout.write(`${JSON.stringify(data, null, 2)}\n`);
}

export function buildCli(): Command {
  const program = new Command();
  program
    .name("deputy")
    .description("Scoped, expiring, revocable cryptographic delegation CLI")
    .version("0.1.0");

  // -------------------------------------------------------------------------
  // CA commands
  // -------------------------------------------------------------------------
  const ca = program.command("ca").description("Offline Registry CA operations");

  ca.command("init")
    .requiredOption("--cn <name>", "Root CA common name")
    .requiredOption("--out <dir>", "Output directory for ca.key.json, ca.pem, ca.crl")
    .option("--password <pw>", "Keystore password")
    .option("--password-env <var>", "Environment variable holding keystore password")
    .option("--days <n>", "Root CA validity in days", "3650")
    .action(async (opts) => {
      const password = readPassword(opts);
      const validDays = parsePositiveInt(opts.days, "days");
      const keyPair = await generateSigningKeyPair({ extractable: true });
      const root = await createRootCa({
        commonName: opts.cn,
        keyPair,
        validDays,
      });
      const ks = await encryptKeystore({
        keyPair,
        role: "ca",
        purpose: "sign",
        password,
      });
      const crl = await issueCaCrl({
        caCert: root.cert,
        caPrivateKey: keyPair.privateKey,
        crlNumber: 1,
      });
      writeSecretFileAtomic(join(opts.out, "ca.key.json"), JSON.stringify(ks, null, 2));
      writePublicFileAtomic(join(opts.out, "ca.pem"), root.pem);
      writePublicFileAtomic(join(opts.out, "ca.crl"), crl.pem);
      outputJson({
        role: "ca",
        kid: root.kid,
        fingerprint: root.fingerprint,
        crlNumber: crl.crlNumber,
      });
    });

  ca.command("issue")
    .requiredOption("--ca-key <file>", "CA encrypted keystore (.key.json)")
    .requiredOption("--ca-cert <file>", "CA certificate PEM")
    .option("--ca-password <pw>", "CA keystore password")
    .option("--ca-password-env <var>", "Env var holding CA keystore password")
    .requiredOption("--cn <name>", "Subject common name")
    .requiredOption("--role <role>", "sheriff | deputy | station")
    .requiredOption("--out <dir>", "Output directory")
    .option("--password <pw>", "New actor keystore password")
    .option("--password-env <var>", "Env var holding new actor keystore password")
    .option("--days <n>", "Leaf validity in days", "365")
    .action(async (opts) => {
      const role = opts.role as string;
      if (role !== "sheriff" && role !== "deputy" && role !== "station") {
        throw new Error(`Invalid role '${role}'; expected sheriff, deputy, or station`);
      }
      const caPassword = readPassword({
        password: opts.caPassword,
        passwordEnv: opts.caPasswordEnv,
      });
      const actorPassword = readPassword({
        password: opts.password,
        passwordEnv: opts.passwordEnv,
      });
      const validDays = parsePositiveInt(opts.days, "days");
      const caKey = await decryptKeystore(readFileSync(opts.caKey, "utf8"), caPassword);
      const caCertPem = readFileSync(opts.caCert, "utf8");

      const signPair = await generateSigningKeyPair({ extractable: true });
      const signCert = await issueIdentityCert({
        caCert: caCertPem,
        caPrivateKey: caKey.privateKey,
        subjectPublicKey: signPair.publicKey,
        commonName: opts.cn,
        role: role as LeafRole,
        purpose: "sign",
        validDays,
      });
      const signKs = await encryptKeystore({
        keyPair: signPair,
        role: role as LeafRole,
        purpose: "sign",
        password: actorPassword,
      });
      writeSecretFileAtomic(join(opts.out, `${role}-sign.key.json`), JSON.stringify(signKs, null, 2));
      writePublicFileAtomic(join(opts.out, `${role}-sign.pem`), signCert.pem);

      const summary: Record<string, unknown> = {
        role,
        signKid: signCert.kid,
        signSerial: signCert.serialNumber,
      };
      if (role === "deputy") {
        const encPair = await generateAgreementKeyPair({ extractable: true });
        const encCert = await issueIdentityCert({
          caCert: caCertPem,
          caPrivateKey: caKey.privateKey,
          subjectPublicKey: encPair.publicKey,
          commonName: opts.cn,
          role: "deputy",
          purpose: "enc",
          validDays,
        });
        const encKs = await encryptKeystore({
          keyPair: encPair,
          role: "deputy",
          purpose: "enc",
          password: actorPassword,
        });
        writeSecretFileAtomic(join(opts.out, "deputy-enc.key.json"), JSON.stringify(encKs, null, 2));
        writePublicFileAtomic(join(opts.out, "deputy-enc.pem"), encCert.pem);
        summary.encKid = encCert.kid;
        summary.encSerial = encCert.serialNumber;
      }
      outputJson(summary);
    });

  ca.command("revoke")
    .requiredOption("--ca-key <file>")
    .requiredOption("--ca-cert <file>")
    .option("--ca-password <pw>")
    .option("--ca-password-env <var>")
    .requiredOption("--serial <hex>")
    .requiredOption("--crl-number <n>")
    .option("--prev-crl <file>")
    .option("--reason <reason>", "keyCompromise | superseded | cessationOfOperation | unspecified", "keyCompromise")
    .option("--days <n>", "CRL validity in days", "7")
    .requiredOption("--out <file>")
    .action(async (opts) => {
      const caPassword = readPassword({
        password: opts.caPassword,
        passwordEnv: opts.caPasswordEnv,
      });
      const caKey = await decryptKeystore(readFileSync(opts.caKey, "utf8"), caPassword);
      const caCertPem = readFileSync(opts.caCert, "utf8");
      const crl = await issueCaCrl({
        caCert: caCertPem,
        caPrivateKey: caKey.privateKey,
        crlNumber: parsePositiveInt(opts.crlNumber, "crl-number"),
        previousCrl: readOptionalText(opts.prevCrl),
        entries: [{ serialNumber: opts.serial, reason: parseCrlReason(opts.reason) }],
        validDays: parsePositiveInt(opts.days, "days"),
      });
      writePublicFileAtomic(opts.out, crl.pem);
      outputJson({ crlNumber: crl.crlNumber, out: opts.out });
    });

  ca.command("rotate")
    .requiredOption("--ca-key <file>")
    .requiredOption("--ca-cert <file>")
    .option("--ca-password <pw>")
    .option("--ca-password-env <var>")
    .requiredOption("--old-cert <file>")
    .requiredOption("--out <dir>")
    .option("--password <pw>")
    .option("--password-env <var>")
    .requiredOption("--crl-number <n>")
    .option("--prev-crl <file>")
    .option("--days <n>", "Replacement cert validity in days", "365")
    .option("--crl-days <n>", "CRL validity in days", "7")
    .action(async (opts) => {
      const caPassword = readPassword({
        password: opts.caPassword,
        passwordEnv: opts.caPasswordEnv,
      });
      const newPassword = readPassword({
        password: opts.password,
        passwordEnv: opts.passwordEnv,
      });
      const caKey = await decryptKeystore(readFileSync(opts.caKey, "utf8"), caPassword);
      const caCertPem = readFileSync(opts.caCert, "utf8");
      const oldCertPem = readFileSync(opts.oldCert, "utf8");
      const oldCertObj = parseCertificate(oldCertPem);
      const isEnc = oldCertObj.subjectName.getField("OU").includes("deputy:enc");
      const newPair = isEnc
        ? await generateAgreementKeyPair({ extractable: true })
        : await generateSigningKeyPair({ extractable: true });

      const rotated = await rotateIdentityKey({
        caCert: caCertPem,
        caPrivateKey: caKey.privateKey,
        oldCert: oldCertPem,
        newPublicKey: newPair.publicKey,
        crlNumber: parsePositiveInt(opts.crlNumber, "crl-number"),
        previousCrl: readOptionalText(opts.prevCrl),
        validDays: parsePositiveInt(opts.days, "days"),
        crlValidDays: parsePositiveInt(opts.crlDays, "crl-days"),
      });
      const ks = await encryptKeystore({
        keyPair: newPair,
        role: rotated.cert.role,
        purpose: rotated.cert.purpose,
        password: newPassword,
      });
      const prefix = `${rotated.cert.role}-${rotated.cert.purpose}`;
      writeSecretFileAtomic(join(opts.out, `${prefix}.key.json`), JSON.stringify(ks, null, 2));
      writePublicFileAtomic(join(opts.out, `${prefix}.pem`), rotated.cert.pem);
      writePublicFileAtomic(join(opts.out, "ca.crl"), rotated.crl.pem);
      outputJson({
        role: rotated.cert.role,
        purpose: rotated.cert.purpose,
        newKid: rotated.cert.kid,
        newSerial: rotated.cert.serialNumber,
        revokedSerial: rotated.revokedSerialNumber,
        crlNumber: rotated.crl.crlNumber,
      });
    });

  // -------------------------------------------------------------------------
  // Badge & BCRL commands
  // -------------------------------------------------------------------------
  const badge = program.command("badge").description("Issue, seal, and unseal Badges");

  badge.command("issue")
    .requiredOption("--key <file>", "Sheriff keystore (.key.json)")
    .requiredOption("--cert <file>", "Sheriff certificate PEM")
    .option("--password <pw>")
    .option("--password-env <var>")
    .requiredOption("--deputy-cert <file>", "Deputy signing certificate PEM")
    .requiredOption("--aud <station>", "Target Station audience")
    .requiredOption("--action <actions...>", "Exact action names (no wildcards)")
    .requiredOption("--max-uses <n>")
    .option("--ttl-seconds <n>", "Badge lifetime in seconds", "3600")
    .requiredOption("--out <file>", "Output compact JWS file")
    .option("--seal-to <file>", "Optional Deputy ECDH enc certificate PEM to seal to")
    .option("--seal-out <file>", "Output .seal file (when --seal-to is set)")
    .action(async (opts) => {
      const password = readPassword(opts);
      const sheriffKey = await decryptKeystore(readFileSync(opts.key, "utf8"), password);
      const sheriffCertPem = readFileSync(opts.cert, "utf8");
      const deputyCertPem = readFileSync(opts.deputyCert, "utf8");
      const depCert = parseCertificate(deputyCertPem);
      const deputySignKid = await computeJwkThumbprint(
        await importSigningPublicKeySpki(new Uint8Array(depCert.publicKey.rawData)),
      );
      const nowSec = Math.floor(Date.now() / 1000);
      const issued = await issueBadge({
        sheriffPrivateKey: sheriffKey.privateKey,
        sheriffKid: sheriffKey.kid,
        deputySignKid,
        aud: opts.aud,
        actions: opts.action,
        maxUses: parsePositiveInt(opts.maxUses, "max-uses"),
        exp: nowSec + parsePositiveInt(opts.ttlSeconds, "ttl-seconds"),
        x5c: [certPemToDerB64(sheriffCertPem)],
      });
      writePublicFileAtomic(opts.out, issued.jws);
      const summary: Record<string, unknown> = {
        jti: issued.claims.jti,
        aud: issued.claims.aud,
        actions: issued.claims.actions,
        exp: issued.claims.exp,
        out: opts.out,
      };
      if (opts.sealTo) {
        if (!opts.sealOut) {
          throw new Error("--seal-out is required when --seal-to is provided");
        }
        const encCert = parseCertificate(readFileSync(opts.sealTo, "utf8"));
        const encPub = await importAgreementPublicKeySpki(new Uint8Array(encCert.publicKey.rawData));
        const sealed = await sealBadge({
          badgeJws: issued.jws,
          deputyEncPublicKey: encPub,
          sheriffKid: sheriffKey.kid,
        });
        writePublicFileAtomic(opts.sealOut, JSON.stringify(sealed, null, 2));
        summary.sealOut = opts.sealOut;
      }
      outputJson(summary);
    });

  badge.command("unseal")
    .requiredOption("--enc-key <file>", "Deputy ECDH keystore (.key.json)")
    .requiredOption("--enc-cert <file>", "Deputy ECDH certificate PEM")
    .option("--password <pw>")
    .option("--password-env <var>")
    .requiredOption("--in <file>", "Input .seal file")
    .requiredOption("--out <file>", "Output Badge JWS file")
    .option("--sender-kid <kid>")
    .action(async (opts) => {
      const password = readPassword(opts);
      const encKey = await decryptKeystore(readFileSync(opts.encKey, "utf8"), password);
      const encCert = parseCertificate(readFileSync(opts.encCert, "utf8"));
      const encPub = await importAgreementPublicKeySpki(new Uint8Array(encCert.publicKey.rawData));
      const badgeJws = await unsealBadge({
        envelope: readFileSync(opts.in, "utf8"),
        deputyEncPrivateKey: encKey.privateKey,
        deputyEncPublicKey: encPub,
        expectedSenderKid: opts.senderKid,
      });
      writePublicFileAtomic(opts.out, badgeJws);
      outputJson({ out: opts.out, jti: decodeBadgeJti(badgeJws) });
    });

  const bcrl = program.command("bcrl").description("Sheriff Badge CRL operations");

  bcrl.command("issue")
    .requiredOption("--key <file>", "Sheriff keystore (.key.json)")
    .requiredOption("--cert <file>", "Sheriff certificate PEM")
    .option("--password <pw>")
    .option("--password-env <var>")
    .requiredOption("--crl-version <n>", "Monotonic Badge CRL version")
    .option("--revoke <jtis...>", "Badge JTIs to revoke", [])
    .option("--prev-bcrl <file>", "Previous sheriff-badges.crl.jws to carry forward")
    .option("--min-version <n>", "Minimum accepted version for --prev-bcrl", "0")
    .option("--valid-seconds <n>", "CRL lifetime in seconds", "3600")
    .requiredOption("--out <file>")
    .action(async (opts) => {
      const minVersion = parseStrictNonNegInt(opts.minVersion, "min-version");
      const password = readPassword(opts);
      const sheriffKey = await decryptKeystore(readFileSync(opts.key, "utf8"), password);
      const sheriffCertPem = readFileSync(opts.cert, "utf8");
      let previousBcrl;
      const prevText = readOptionalText(opts.prevBcrl);
      if (prevText !== undefined) {
        const c = parseCertificate(sheriffCertPem);
        const pub = await importSigningPublicKeySpki(new Uint8Array(c.publicKey.rawData));
        previousBcrl = await verifyBadgeCrl({
          bcrlJws: prevText.trim(),
          sheriffPublicKey: pub,
          expectedSheriffKid: sheriffKey.kid,
          minVersion,
        });
      }
      const nowSec = Math.floor(Date.now() / 1000);
      const issued = await issueBadgeCrl({
        sheriffPrivateKey: sheriffKey.privateKey,
        sheriffKid: sheriffKey.kid,
        version: parsePositiveInt(opts.crlVersion, "crl-version"),
        previousBcrl,
        entries: (opts.revoke as string[]).map((jti) => ({
          jti,
          revoked_at: nowSec,
        })),
        validSeconds: parsePositiveInt(opts.validSeconds, "valid-seconds"),
        x5c: [certPemToDerB64(sheriffCertPem)],
      });
      writePublicFileAtomic(opts.out, issued.jws);
      outputJson({
        version: issued.claims.version,
        revokedCount: issued.claims.revoked.length,
        out: opts.out,
      });
    });

  // -------------------------------------------------------------------------
  // PoP Request command (Deputy -> Station)
  // -------------------------------------------------------------------------
  const request = program.command("request").description("Execute 2-round PoP HTTP requests");

  request.command("send")
    .requiredOption("--url <baseUrl>", "Station base URL (e.g. http://127.0.0.1:3000)")
    .requiredOption("--path <path>", "Endpoint path (e.g. /payroll/submit)")
    .requiredOption("--badge <file>", "Badge JWS file")
    .requiredOption("--deputy-key <file>", "Deputy signing keystore (.key.json)")
    .requiredOption("--deputy-cert <file>", "Deputy signing certificate PEM")
    .option("--password <pw>")
    .option("--password-env <var>")
    .requiredOption("--root-cert <file>", "Pinned root CA certificate PEM")
    .requiredOption("--root-pin <hex>", "Pinned root CA SHA-256 hex fingerprint")
    .requiredOption("--ca-crl <file>", "Static ca.crl PEM")
    .option("--min-crl-number <n>", "Minimum accepted CA CRL number", "0")
    .requiredOption("--aud <station>", "Expected Station audience")
    .requiredOption("--body <json>", "JSON request body string")
    .action(async (opts) => {
      const minCrlNumber = parseMinCrlNumber(opts.minCrlNumber);
      const password = readPassword(opts);
      const deputyKey = await decryptKeystore(readFileSync(opts.deputyKey, "utf8"), password);
      const deputyCertPem = readFileSync(opts.deputyCert, "utf8");
      const rootCertPem = readFileSync(opts.rootCert, "utf8");
      const badgeJws = readFileSync(opts.badge, "utf8").trim();
      const verifiedCaCrl = await verifyRequiredCaCrl({
        caCrlPath: opts.caCrl,
        rootCertPem,
        rootPin: opts.rootPin,
        minCrlNumber,
      });

      const chRes = await fetch(`${opts.url}/deputy/challenge`, { method: "POST" });
      if (!chRes.ok) {
        throw new Error(`Challenge request failed (${chRes.status}): ${await chRes.text()}`);
      }
      const ch = (await chRes.json()) as { challengeJws: string; nonce: string };
      const chHdr = peekJwsHeader(ch.challengeJws);
      if (!chHdr.x5c || chHdr.x5c.length !== 1) {
        throw new Error("Station challenge must carry exactly one leaf cert in x5c");
      }
      const stationCert = await verifyCertificate({
        cert: base64ToBytes(chHdr.x5c[0]!),
        rootCert: rootCertPem,
        expectedRootFingerprint: opts.rootPin,
        verifiedCrl: verifiedCaCrl,
        minCrlNumber,
        expectedRole: "station",
        expectedPurpose: "sign",
      });
      const verifiedChallenge = await verifyChallenge({
        challengeJws: ch.challengeJws,
        stationPublicKey: stationCert.publicKey,
        expectedStationKid: stationCert.kid,
        expectedAud: opts.aud,
      });
      const pop = await createPopRequest({
        deputySignPrivateKey: deputyKey.privateKey,
        deputySignKid: deputyKey.kid,
        verifiedChallenge,
        badgeJti: decodeBadgeJti(badgeJws),
        method: "POST",
        path: opts.path,
        body: utf8Encode(opts.body),
        x5c: [certPemToDerB64(deputyCertPem)],
      });

      const res = await fetch(`${opts.url}${opts.path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          nonce: ch.nonce,
          badgeJws,
          transcriptJws: pop.transcriptJws,
          encryptedBody: {
            iv: bytesToBase64Url(pop.encryptedBody.iv),
            ciphertext: bytesToBase64Url(pop.encryptedBody.ciphertext),
          },
        }),
      });
      if (!res.ok) {
        throw new Error(`Station rejected request (${res.status}): ${await res.text()}`);
      }
      const out = (await res.json()) as {
        encryptedResponse: { iv: string; ciphertext: string };
        receiptJws: string;
      };
      const plain = await decryptSessionResponse(
        pop.resKey,
        {
          iv: base64UrlToBytes(out.encryptedResponse.iv),
          ciphertext: base64UrlToBytes(out.encryptedResponse.ciphertext),
        },
        pop.transcriptJws,
      );
      outputJson({
        status: res.status,
        response: JSON.parse(utf8Decode(plain)),
        receiptJws: out.receiptJws,
      });
    });

  // -------------------------------------------------------------------------
  // Detached document signing
  // -------------------------------------------------------------------------
  const doc = program.command("doc").description("Detached document signing & verification");

  doc.command("sign")
    .requiredOption("--key <file>", "Deputy signing keystore (.key.json)")
    .requiredOption("--cert <file>", "Deputy signing certificate PEM")
    .option("--password <pw>")
    .option("--password-env <var>")
    .requiredOption("--sheriff-kid <kid>")
    .requiredOption("--badge-jti <jti>")
    .requiredOption("--action <action>")
    .requiredOption("--in <file>")
    .requiredOption("--out <file>")
    .option("--mime-type <mime>")
    .action(async (opts) => {
      const password = readPassword(opts);
      const deputyKey = await decryptKeystore(readFileSync(opts.key, "utf8"), password);
      const signed = await signDocument({
        deputySignPrivateKey: deputyKey.privateKey,
        deputySignKid: deputyKey.kid,
        sheriffKid: opts.sheriffKid,
        badgeJti: opts.badgeJti,
        action: opts.action,
        documentBytes: readFileSync(opts.in),
        filename: basename(opts.in),
        mimeType: opts.mimeType,
        x5c: [certPemToDerB64(readFileSync(opts.cert, "utf8"))],
      });
      writePublicFileAtomic(opts.out, signed.jws);
      outputJson({ docSha256: signed.docSha256, out: opts.out });
    });

  doc.command("verify")
    .requiredOption("--sig <file>", "Detached signature JWS file")
    .requiredOption("--in <file>", "Document file")
    .requiredOption("--deputy-cert <file>")
    .requiredOption("--root-cert <file>")
    .requiredOption("--root-pin <hex>")
    .requiredOption("--ca-crl <file>", "Static ca.crl PEM")
    .option("--min-crl-number <n>", "Minimum accepted CA CRL number", "0")
    .option("--sheriff-kid <kid>")
    .option("--badge-jti <jti>")
    .option("--action <action>")
    .action(async (opts) => {
      const minCrlNumber = parseMinCrlNumber(opts.minCrlNumber);
      const rootCertPem = readFileSync(opts.rootCert, "utf8");
      const verifiedCaCrl = await verifyRequiredCaCrl({
        caCrlPath: opts.caCrl,
        rootCertPem,
        rootPin: opts.rootPin,
        minCrlNumber,
      });
      const deputyCert = await verifyCertificate({
        cert: readFileSync(opts.deputyCert, "utf8"),
        rootCert: rootCertPem,
        expectedRootFingerprint: opts.rootPin,
        verifiedCrl: verifiedCaCrl,
        minCrlNumber,
        expectedRole: "deputy",
        expectedPurpose: "sign",
      });
      const verified = await verifyDocument({
        docJws: readFileSync(opts.sig, "utf8").trim(),
        documentBytes: readFileSync(opts.in),
        deputySignPublicKey: deputyCert.publicKey,
        expectedDeputyKid: deputyCert.kid,
        expectedSheriffKid: opts.sheriffKid,
        expectedBadgeJti: opts.badgeJti,
        expectedAction: opts.action,
      });
      outputJson({
        verified: true,
        docSha256: verified.docSha256,
        signerKid: deputyCert.kid,
        sheriffKid: verified.claims.sheriff_kid,
        badgeJti: verified.claims.badge_jti,
        action: verified.claims.action,
      });
    });

  // -------------------------------------------------------------------------
  // Hybrid file encryption
  // -------------------------------------------------------------------------
  const file = program.command("file").description("Hybrid .seal file encryption");

  file.command("seal")
    .requiredOption("--to <file>", "Recipient ECDH enc certificate PEM")
    .requiredOption("--in <file>")
    .requiredOption("--out <file>")
    .option("--sender-kid <kid>")
    .action(async (opts) => {
      const encCert = parseCertificate(readFileSync(opts.to, "utf8"));
      const encPub = await importAgreementPublicKeySpki(new Uint8Array(encCert.publicKey.rawData));
      const env = await sealData({
        plaintext: readFileSync(opts.in),
        kind: "file",
        recipientPublicKey: encPub,
        senderKid: opts.senderKid,
      });
      writePublicFileAtomic(opts.out, JSON.stringify(env, null, 2));
      outputJson({ recipientKid: env.recipient_kid, out: opts.out });
    });

  file.command("unseal")
    .requiredOption("--enc-key <file>")
    .requiredOption("--enc-cert <file>")
    .option("--password <pw>")
    .option("--password-env <var>")
    .requiredOption("--in <file>")
    .requiredOption("--out <file>")
    .action(async (opts) => {
      const password = readPassword(opts);
      const encKey = await decryptKeystore(readFileSync(opts.encKey, "utf8"), password);
      const encCert = parseCertificate(readFileSync(opts.encCert, "utf8"));
      const encPub = await importAgreementPublicKeySpki(new Uint8Array(encCert.publicKey.rawData));
      const opened = await unsealData({
        envelope: readFileSync(opts.in, "utf8"),
        recipientPrivateKey: encKey.privateKey,
        recipientPublicKey: encPub,
        expectedKind: "file",
      });
      writePublicFileAtomic(opts.out, opened.plaintext);
      outputJson({ bytes: opened.plaintext.byteLength, out: opts.out });
    });

  // -------------------------------------------------------------------------
  // Sheriff audit pull
  // -------------------------------------------------------------------------
  const audit = program.command("audit").description("Sheriff receipt audit commands");

  audit.command("pull")
    .requiredOption("--url <baseUrl>")
    .requiredOption("--key <file>", "Sheriff keystore (.key.json)")
    .requiredOption("--cert <file>", "Sheriff certificate PEM")
    .option("--password <pw>")
    .option("--password-env <var>")
    .requiredOption("--root-cert <file>")
    .requiredOption("--root-pin <hex>")
    .requiredOption("--ca-crl <file>", "Static ca.crl PEM")
    .option("--min-crl-number <n>", "Minimum accepted CA CRL number", "0")
    .option("--after-seq <n>", "Pull receipts after sequence number", "0")
    .option("--after-hash <hash>", "Receipt hash anchor matching --after-seq (required when --after-seq > 0)")
    .option("--pinned-seq <n>")
    .option("--pinned-hash <hash>")
    .action(async (opts) => {
      const minCrlNumber = parseMinCrlNumber(opts.minCrlNumber);
      const afterSeq = parseStrictNonNegInt(opts.afterSeq, "after-seq");
      let startAfter: { seq: number; hash: string } | undefined;
      if (afterSeq > 0) {
        if (typeof opts.afterHash !== "string" || opts.afterHash.length === 0) {
          throw new Error("--after-hash is required when --after-seq > 0");
        }
        startAfter = { seq: afterSeq, hash: opts.afterHash };
      } else if (opts.afterHash !== undefined) {
        throw new Error("--after-hash cannot be used when --after-seq is 0");
      }

      const hasPinnedSeq = opts.pinnedSeq !== undefined;
      const hasPinnedHash = opts.pinnedHash !== undefined;
      if (hasPinnedSeq !== hasPinnedHash) {
        throw new Error("--pinned-seq and --pinned-hash must be provided together");
      }
      let pinnedHead: { seq: number; hash: string } | undefined;
      if (hasPinnedSeq && hasPinnedHash) {
        const pinnedSeq = parseStrictPositiveInt(opts.pinnedSeq, "pinned-seq");
        if (typeof opts.pinnedHash !== "string" || opts.pinnedHash.length === 0) {
          throw new Error("--pinned-hash must be non-empty");
        }
        pinnedHead = { seq: pinnedSeq, hash: opts.pinnedHash };
      }

      const password = readPassword(opts);
      const sheriffKey = await decryptKeystore(readFileSync(opts.key, "utf8"), password);
      const sheriffCertPem = readFileSync(opts.cert, "utf8");
      const rootCertPem = readFileSync(opts.rootCert, "utf8");
      const verifiedCaCrl = await verifyRequiredCaCrl({
        caCrlPath: opts.caCrl,
        rootCertPem,
        rootPin: opts.rootPin,
        minCrlNumber,
      });

      const chRes = await fetch(`${opts.url}/deputy/audit/challenge`, { method: "POST" });
      if (!chRes.ok) {
        throw new Error(`Audit challenge failed (${chRes.status}): ${await chRes.text()}`);
      }
      const ch = (await chRes.json()) as { challengeJws: string; nonce: string };
      const chHdr = peekJwsHeader(ch.challengeJws);
      if (!chHdr.x5c || chHdr.x5c.length !== 1) {
        throw new Error("Station audit challenge must carry exactly one leaf cert in x5c");
      }
      const stationCert = await verifyCertificate({
        cert: base64ToBytes(chHdr.x5c[0]!),
        rootCert: rootCertPem,
        expectedRootFingerprint: opts.rootPin,
        verifiedCrl: verifiedCaCrl,
        minCrlNumber,
        expectedRole: "station",
        expectedPurpose: "sign",
      });
      const verifiedAuditChallenge = await verifyAuditChallenge({
        challengeJws: ch.challengeJws,
        stationPublicKey: stationCert.publicKey,
        expectedStationKid: stationCert.kid,
      });
      if (typeof ch.nonce !== "string" || ch.nonce !== verifiedAuditChallenge.nonce) {
        throw new Error(
          "Audit challenge nonce mismatch between outer envelope and signed challenge",
        );
      }

      const bodyHash = await sha256Base64Url(
        utf8Encode(JSON.stringify({ nonce: verifiedAuditChallenge.nonce, afterSeq })),
      );
      const proofJws = await signJws(
        {
          v: DEPUTY_PROTOCOL_VERSION,
          action: "audit:pull",
          nonce: verifiedAuditChallenge.nonce,
          station_kid: stationCert.kid,
          method: "POST",
          path: "/deputy/audit/receipts",
          body_sha256: bodyHash,
          iat: Math.floor(Date.now() / 1000),
        },
        sheriffKey.privateKey,
        {
          typ: JWS_TYPES.TRANSCRIPT,
          kid: sheriffKey.kid,
          x5c: [certPemToDerB64(sheriffCertPem)],
        },
      );
      const pullRes = await fetch(`${opts.url}/deputy/audit/receipts`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          nonce: verifiedAuditChallenge.nonce,
          proofJws,
          afterSeq,
        }),
      });
      if (!pullRes.ok) {
        throw new Error(`Audit pull failed (${pullRes.status}): ${await pullRes.text()}`);
      }
      const data = (await pullRes.json()) as {
        receipts: unknown;
        headSeq: unknown;
        headHash: unknown;
      };
      if (!data || typeof data !== "object" || !Array.isArray(data.receipts)) {
        throw new Error("Invalid audit receipts response: receipts must be an array");
      }

      const chain = await verifyReceiptChain({
        receiptJwsList: data.receipts as string[],
        stationPublicKey: stationCert.publicKey,
        expectedStationKid: stationCert.kid,
        expectedSheriffKid: sheriffKey.kid,
        startAfter,
        pinnedHead,
      });
      if (data.headSeq !== chain.headSeq || data.headHash !== chain.headHash) {
        throw new Error(
          `Audit response head mismatch: server reported (${String(data.headSeq)}, ${String(data.headHash)}), verified (${chain.headSeq}, ${String(chain.headHash)})`,
        );
      }
      outputJson({
        verified: true,
        count: chain.receipts.length,
        headSeq: chain.headSeq,
        headHash: chain.headHash,
      });
    });

  return program;
}

const isMain = process.argv[1]?.endsWith("index.ts") || process.argv[1]?.endsWith("deputy");
if (isMain) {
  void buildCli()
    .parseAsync(process.argv)
    .catch((err: unknown) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exit(1);
    });
}
